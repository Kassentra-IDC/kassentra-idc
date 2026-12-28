package com.kassentra.idc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.Base64
import java.util.zip.GZIPInputStream

/** C345: "Update the service" on Windows — the script fits a cmd line, carries its placeholders, and unpacks to itself. */
class ServiceUpdateTest {
    private val script = File("src/main/res/raw/win_service_update.ps1").readText()

    @Test fun windowsScriptHasBothPlaceholdersAndTheSafetyRules() {
        assertTrue(script.contains("__NAME__") && script.contains("__SHA__"))
        assertTrue("checks the copy", script.contains("Get-FileHash"))
        assertTrue("skips a busy shift", script.contains("DEVICE_BUSY"))
        assertTrue("rolls back", script.contains("idc-agent-previous.exe"))
    }

    @Test fun encodedCommandFitsCmdAndUnpacksToTheScript() {
        val filled = script.replace("__NAME__", "idc-agent-new-123456.exe").replace("__SHA__", "A".repeat(64))
        val cmd = ServiceUpdate.encodedPowerShell(filled)
        assertTrue("cmd allows 8191 characters, got ${cmd.length}", cmd.length < 8000)
        val loader = String(Base64.getDecoder().decode(cmd.substringAfterLast(' ')), Charsets.UTF_16LE)
        val packed = Regex("""FromBase64String\('([^']+)'\)""").find(loader)!!.groupValues[1]
        val back = GZIPInputStream(Base64.getDecoder().decode(packed).inputStream()).readBytes().toString(Charsets.UTF_8)
        assertEquals(filled, back)
    }

    @Test fun versionOfBothBundleNames() {
        assertEquals("rust-a666872", ServiceUpdate.version("kassentra-idc-device-rust-a666872.tar.gz"))
        assertEquals("rust-a666872", ServiceUpdate.version("kassentra-idc-device-rust-a666872-windows-x86_64.exe"))
    }
}
