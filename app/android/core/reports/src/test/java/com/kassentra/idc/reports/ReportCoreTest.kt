package com.kassentra.idc.reports

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ReportCoreTest {
    private val info = DeviceInfo("0.2.0", 42, "Pixel 8", "14", "ru")

    private fun entry(now: Long = 1_700_000_000_000L, count: Int = 1, exception: String = "java.lang.IllegalStateException",
        frames: List<String> = listOf("com.kassentra.idc.Foo.bar:10", "android.os.Handler.dispatchMessage:106")) =
        JournalEntry(now, ReportKind.Crash, ReportScreen.Home, exception, listOf("java.io.IOException"),
            frames, "0.2.0", 42, "Pixel 8", "14", "ru", count)

    @Test fun recordHasOnlyWhitelistedFieldsAndNoSecrets() {
        val secret = "PASSWORD=hunter2 token=abcd1234 /home/user/.ssh/id_ed25519 10.0.0.12 user@host"
        val e = RuntimeException(secret, IllegalArgumentException(secret)).apply {
            stackTrace = arrayOf(
                StackTraceElement("com.kassentra.idc.Foo", "bar", "SecretFile.kt", 42),
                StackTraceElement("android.os.Handler", "dispatchMessage", "Handler.java", 106),
            )
        }
        val entry = ReportEntries.fromThrowable(e, ReportKind.Crash, ReportScreen.Settings, info, 1234L)
        val json = JournalCodec.encode(entry)
        val root = MiniJson.parse(json) as Map<*, *>
        val allowed = setOf("time", "kind", "screen", "exception", "causes", "frames",
            "app_version", "build", "model", "android", "lang", "count", "first_time", "last_time")
        assertEquals(allowed, root.keys)
        assertFalse(json.contains("hunter2"))
        assertFalse(json.contains("abcd1234"))
        assertFalse(json.contains("/home/user"))
        assertFalse(json.contains("10.0.0.12"))
        assertFalse(json.contains("user@host"))
        assertFalse(json.contains("SecretFile"))
        assertEquals("java.lang.RuntimeException", entry.exception)
        assertEquals(listOf("java.lang.IllegalArgumentException"), entry.causes)
        assertEquals(listOf("com.kassentra.idc.Foo.bar:42", "android.os.Handler.dispatchMessage:106"), entry.frames)
        assertFalse(json.contains("message"))
    }

    @Test fun decoderDropsUnknownFieldsIncludingMessage() {
        val line = "{\"time\":1,\"kind\":\"crash\",\"screen\":\"Home\",\"exception\":\"E\",\"causes\":[],\"frames\":[]," +
            "\"app_version\":\"1\",\"build\":1,\"model\":\"M\",\"android\":\"14\",\"lang\":\"ru\",\"message\":\"secret\"}"
        val e = JournalCodec.decode(line)
        assertNotNull(e)
        assertFalse(JournalCodec.encode(e!!).contains("secret"))
        assertNull(JournalCodec.decode("{\"kind\":\"nope\"}"))
        assertNull(JournalCodec.decode("not json"))
    }

    @Test fun ringKeepsNewestWithinCountBytesAndAge() {
        val ring = JournalRing(maxEntries = 200, maxBytes = 256 * 1024, maxAgeMs = 14L * 86_400_000)
        var list = emptyList<JournalEntry>()
        val t0 = 1_700_000_000_000L
        for (i in 0 until 250) {
            val e = entry(t0 + i * 120_000L, exception = "E$i", frames = listOf("com.kassentra.idc.Foo.m$i:1"))
            list = ring.add(list, e, t0 + i * 120_000L)
        }
        assertEquals(200, list.size)
        assertTrue(ring.bytesOf(list) <= 256 * 1024)
        assertEquals("E249", list.last().exception)
        val old = entry(t0 - 15L * 86_400_000, exception = "Old", frames = listOf("com.kassentra.idc.Foo.old:1"))
        val pruned = ring.add(list, old, t0)
        assertFalse(pruned.any { it.exception == "Old" })
    }

    @Test fun ringMergesSameErrorWithCounter() {
        val ring = JournalRing()
        val t = 1_700_000_000_000L
        var list = ring.add(emptyList(), entry(t), t)
        list = ring.add(list, entry(t + 10_000, count = 2), t + 10_000)
        assertEquals(1, list.size)
        assertEquals(3, list.first().count)
        assertEquals(t, list.first().firstTime)
        assertEquals(t + 10_000, list.first().lastTime)
        list = ring.add(list, entry(t + 120_000), t + 120_000)
        assertEquals(2, list.size)
    }

    @Test fun signatureUsesKindClassAndFirstThreeOwnFrames() {
        val frames = listOf(
            "android.os.Handler.dispatchMessage:106",
            "com.kassentra.idc.A.one:1",
            "com.kassentra.idc.B.two:2",
            "com.kassentra.idc.C.three:3",
            "com.kassentra.idc.D.four:4",
        )
        val sig = signatureOf(ReportKind.Crash, "E", frames)
        assertEquals("crash|E|com.kassentra.idc.A.one:1,com.kassentra.idc.B.two:2,com.kassentra.idc.C.three:3", sig)
        val noOwn = signatureOf(ReportKind.Files, "E", listOf("java.io.X.y:1", "java.io.X.z:2"))
        assertEquals("files|E|java.io.X.y:1,java.io.X.z:2", noOwn)
    }

    @Test fun payloadGroupsDuplicatesAndStaysUnderLimit() {
        val t = 1_700_000_000_000L
        val entries = listOf(
            entry(t, count = 2),
            entry(t + 100_000, count = 3),
            entry(t + 200_000, exception = "java.io.IOException", frames = listOf("com.kassentra.idc.Bar.baz:7")),
        )
        val built = ReportPayloads.buildAuto(entries, info)
        assertTrue(built.bytes <= ReportPayloads.MAX_BYTES)
        val root = MiniJson.parse(built.json) as Map<*, *>
        val wire = (root["entries"] as List<*>).map { it as Map<*, *> }
        assertEquals(2, wire.size)
        assertEquals(5, (wire[0]["count"] as Number).toInt())
        assertEquals(1, (wire[1]["count"] as Number).toInt())
        assertEquals(3, built.included.size)
        assertFalse(built.json.contains("message"))
    }

    @Test fun manualPayloadHasExactTextAndTrimsJournal() {
        val t = 1_700_000_000_000L
        val many = (0 until 200).map { i ->
            entry(t + i * 1000, exception = "E$i", frames = List(30) { "com.kassentra.idc.Clazz.method$it:${it + 1}" })
        }
        val built = ReportPayloads.buildManual("Не работает вход в настройки", "me@example.com", true, many, info)
        assertTrue(built.bytes <= ReportPayloads.MAX_BYTES)
        val root = MiniJson.parse(built.json) as Map<*, *>
        assertEquals("manual", root["type"])
        assertEquals("Не работает вход в настройки", root["message"])
        assertEquals("me@example.com", root["contact"])
        assertEquals("0.2.0", root["app_version"])
        assertEquals(42L, (root["build"] as Number).toLong())
        val without = ReportPayloads.buildManual("text", null, false, many, info)
        val root2 = MiniJson.parse(without.json) as Map<*, *>
        assertEquals(0, (root2["entries"] as List<*>).size)
        assertFalse(root2.containsKey("contact"))
    }

    @Test fun secretHintFindsKeysAndPasswords() {
        assertTrue(SecretHint.looksSensitive("мой пароль от сервера rot123"))
        assertTrue(SecretHint.looksSensitive("token: abcdefghijklmnopqrstuvwxyz123456"))
        assertTrue(SecretHint.looksSensitive("-----BEGIN OPENSSH PRIVATE KEY-----"))
        assertTrue(SecretHint.looksSensitive("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"))
        assertFalse(SecretHint.looksSensitive("После обновления не открывается файл"))
        assertFalse(SecretHint.looksSensitive("Экран пустой на телефоне"))
    }

    @Test fun jsonRoundTrip() {
        val map = mapOf("a" to "строка \"x\" \\ \n", "b" to listOf(1L, "два"), "c" to true, "d" to null)
        val parsed = MiniJson.parse(MiniJson.stringify(map)) as Map<*, *>
        assertEquals("строка \"x\" \\ \n", parsed["a"])
        assertEquals(listOf(1L, "два"), parsed["b"])
        assertEquals(true, parsed["c"])
        assertEquals(null, parsed["d"])
    }

    @Test fun ownFramesKnowTheNewPackageAndTheOldOne() {
        val system = "android.os.Handler.dispatchMessage:106"
        val frames = listOf(system, "com.kassentra.idc.A.one:1", "com.kassentra.idcx.B.two:2", "com.nova.C.three:3", "com.novax.D.four:4")
        assertEquals(listOf("com.kassentra.idc.A.one:1", "com.nova.C.three:3"), ownFrames(frames))
        assertEquals("crash|E|com.nova.C.three:3", signatureOf(ReportKind.Crash, "E", listOf(system, "com.nova.C.three:3")))
    }
}
