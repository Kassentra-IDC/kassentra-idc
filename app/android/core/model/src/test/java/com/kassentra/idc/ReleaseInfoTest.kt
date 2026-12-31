package com.kassentra.idc

import org.junit.Assert.*
import org.junit.Test

class ReleaseInfoTest {
    private val apk = "KassentraIDC-0.1.10.apk"
    private fun parse(tag: String, draft: Boolean = false, pre: Boolean = false) =
        ReleaseInfo.parse(tag, draft, pre, mapOf(apk to 12L), "")

    @Test fun versions() {
        val release = requireNotNull(parse("v0.1.10"))
        assertTrue(release.newerThan("0.1.9"))
        assertFalse(release.newerThan("0.1.10"))
        assertFalse(release.newerThan("0.2.0"))
        assertNull(parse("v0.1.11"))
        assertNull(parse("v0.1.10", draft = true))
        assertNull(parse("v0.1.10", pre = true))
        for (tag in listOf("0.1.10", "v1.2", "v1.2.3-beta", "v12345.0.0", "v0.1.10\n")) {
            assertNull(ReleaseInfo.parse(tag, false, false, mapOf("KassentraIDC-${tag.removePrefix("v")}.apk" to 1L), ""))
        }
    }

    @Test fun notes() {
        val body = "<details>\n<summary><b>Русская версия</b></summary>\n\n## **Тест**\n\n</details>\n\n- `Test`"
        for (lang in listOf("ru", "uk")) assertEquals("Тест", releaseNotes(body, lang))
        assertEquals("• Test", releaseNotes(body, "he"))
        assertEquals("Test", releaseNotes("# Test", "ru"))
        assertEquals(6000, releaseNotes("x".repeat(7000), "en").length)
    }

    @Test fun sums() {
        val hash = "AB".repeat(32)
        val row = "$hash  $apk"
        assertNull(apkChecksum("", apk))
        assertNull(apkChecksum("${row}x", apk))
        assertNull(apkChecksum("$row\n$row", apk))
        assertEquals(hash.lowercase(), apkChecksum("$hash  other\r\n$row", apk))
    }

    @Test fun commands() {
        assertEquals("claude mcp add --transport http kassentra-idc https://a.net/mcp", aiCommands("https://a.net", false).claude)
        assertEquals("codex mcp add kassentra-idc-cloud --url https://a.net:443/mcp", aiCommands("https://a.net:443", true).codex)
        for (bad in listOf("https://x;id", "https://x y", "http://x")) {
            val commands = aiCommands(bad, false)
            assertEquals("$bad/mcp", commands.address)
            assertNull(commands.claude)
            assertNull(commands.codex)
        }
    }
}
