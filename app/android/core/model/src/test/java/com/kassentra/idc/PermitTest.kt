package com.kassentra.idc

import org.junit.Assert.*
import org.junit.Test
import java.security.MessageDigest

class PermitTest {
    private val now = 1700000000000L
    private val end = now + 3600000
    private val rules = DeviceRules(workspaceOnly = true)
    private val first = permit("HTTPS://Host.Example/", "pc-1", now, 60, rules)

    @Test fun clockAndSequence() {
        for (delta in listOf(-300_000L, 300_000L)) assertEquals(now + delta, trustedNow(now + delta, now))
        assertEquals(now, trustedNow(Long.MIN_VALUE, now))
        assertEquals(now, nextIssued(now, 0, null))
        assertEquals(now + 1, nextIssued(now, now, null))
        assertEquals(now + 3, nextIssued(now, now + 2, now))
        assertEquals(now + 240000, nextIssued(now, now, now + 239999))
        assertNull(nextIssued(now, now + 240000, null))
        assertNull(nextIssued(now, 0, Long.MAX_VALUE))
        val p = permit("https://h", "d", now, 60, rules, issued = now + 1)
        assertEquals(end, p.until)
        assertEquals((now + 1).toString(), p.text().substringAfterLast('\n'))
        assertEquals(now + 1, p.wire("k", "s")["issued"])
    }

    @Test fun canonicalEncoding() {
        val bytes = first.text().toByteArray()
        assertEquals("76c9bf9ed7fee498ba00f12b1abb0ee5ea41801e3763f0ef119b77a53514eb72",
            MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) })
        assertEquals("ba7816bf8f01cfea", ownerId("abc".toByteArray()))
        assertEquals("ba78 16bf 8f01 cfea", ownerCode("ba7816bf8f01cfea"))
        assertEquals(mapOf<String, Any>("key" to "id", "until" to end, "issued" to now,
            "phone_until" to 0L, "scope" to "terminal-session", "limits" to "0100", "sig" to "signature"),
            first.wire("id", "signature"))
    }

    @Test fun scopeAndWindow() {
        val p = permit("https://h", "d", now, 120, DeviceRules(filesHome = true, readonlyScreen = true),
            epoch = end, phone = true, phoneUntil = end)
        assertEquals("terminal-session-android", p.scope)
        assertEquals(end, p.epoch)
        assertEquals(end + 3600000, p.until)
        assertEquals(end, p.phoneUntil)
        assertEquals("0011", p.limits)
        assertEquals("phone-session", permit("https://h","d",now,60,rules,phoneOnly=true).scope)
        val read = permit("https://h","d",now,0,rules,epoch=end,currentEnd=end,readOnly=true)
        assertEquals("workspace-read", read.scope)
        assertEquals("1100", read.limits)
        assertEquals(end, read.until)
        assertTrue(rules.widenedBy(DeviceRules()))
        assertFalse(DeviceRules().widenedBy(rules))
        assertTrue(rules.widenedBy(rules.copy(readonlyScreen = true)))
    }

    @Test(expected = IllegalArgumentException::class)
    fun deviceIsOneLine() { permit("https://h", "x\ny", now, 60, rules) }

    @Test(expected = IllegalArgumentException::class)
    fun phoneDeadlineIsNonNegative() { permit("https://h", "d", now, 60, rules, phone = true, phoneUntil = -1) }

    @Test fun limitsAreIndependent() {
        assertFalse(DeviceRules().any)
        assertTrue(DeviceRules(readonlyScreen = true).any)
        assertTrue(DeviceRules(readonly = true).widenedBy(DeviceRules()))
        assertTrue(DeviceRules().widenedBy(DeviceRules(filesHome = true)))
        assertTrue(DeviceRules(deny = listOf("build")).widenedBy(DeviceRules()))
        assertFalse(DeviceRules(folders = listOf("a","b")).widenedBy(DeviceRules(folders = listOf("a"))))
    }

    @org.junit.Test fun thePhoneTrustsItsOwnClockAndItsOwnRecord() {
        val now = 1_700_000_000_000L; val hour = 3_600_000L
        org.junit.Assert.assertEquals(now + 1000, trustedNow(now + 1000, now))
        org.junit.Assert.assertEquals(now, trustedNow(now + hour, now))
        org.junit.Assert.assertEquals(now, trustedNow(now - hour, now))
        org.junit.Assert.assertTrue(endAllowed(now + 12 * hour, now, false))
        org.junit.Assert.assertFalse(endAllowed(now + 13 * hour, now, false))
        org.junit.Assert.assertTrue(endAllowed(now + 720 * hour, now, true))
        org.junit.Assert.assertFalse(endAllowed(now + 721 * hour, now, true))
        val told = DeviceRules(filesHome = true, readonlyScreen = true)
        val own = DeviceRules(readonly = true, workspaceOnly = true)
        val used = told.withOwn(own)
        org.junit.Assert.assertTrue(used.readonly && used.workspaceOnly && !used.filesHome && !used.readonlyScreen)
        org.junit.Assert.assertEquals(told, told.withOwn(null))
        val signed = Signed(5, "terminal-session", 0)
        org.junit.Assert.assertEquals(signed, Signed.parse(signed.text()))
        org.junit.Assert.assertNull(Signed.parse("x|y"))
        org.junit.Assert.assertNull(Signed.parse(null))
    }
}
