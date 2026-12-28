package com.kassentra.idc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ScreenCastTest {
    @Test fun osFromProbe() {
        assertEquals(ScreenCast.Os.Linux, ScreenCast.osOf("Linux\n"))
        assertEquals(ScreenCast.Os.Linux, ScreenCast.osOf("\n  linux  "))
        assertEquals(ScreenCast.Os.Windows, ScreenCast.osOf("'uname' is not recognized as an internal or external command"))
        assertEquals(ScreenCast.Os.Windows, ScreenCast.osOf("uname : The term 'uname' is not recognized"))
        assertEquals(ScreenCast.Os.Unsupported, ScreenCast.osOf("Darwin"))
    }

    @Test fun parseLines() {
        assertEquals(ScreenCast.Line.Frame(1700000000123, "AAAA"), ScreenCast.parse("F 1700000000123 AAAA\r"))
        assertEquals(ScreenCast.Line.Error("no_desktop"), ScreenCast.parse("E no_desktop"))
        assertNull(ScreenCast.parse("F x AAAA"))
        assertNull(ScreenCast.parse("F 12"))
        assertNull(ScreenCast.parse("bash: something"))
    }

    @Test fun limits() {
        assertEquals(320, ScreenCast.width(100))
        assertEquals(1280, ScreenCast.width(3000))
        assertEquals(500, ScreenCast.interval(10))
        assertEquals(5000, ScreenCast.interval(99999))
        assertNull(ScreenCast.fps(listOf(1000)))
        assertEquals(2.0, ScreenCast.fps(listOf(0, 500, 1000))!!, 0.001)
    }

    @Test fun scriptsAreViewOnly() {
        val linux = ScreenCast.linuxScript(1080, 1000)
        assertTrue(linux.contains("W=1080; I=1000"))
        assertFalse(linux.contains('§'))
        for (bad in listOf("xdotool", "ydotool", "sudo", "rm -rf /")) assertFalse(bad, linux.contains(bad))
        val win = ScreenCast.windowsScript(1080, 1000)
        for (bad in listOf("SendKeys", "mouse_event", "SetCursorPos")) assertFalse(bad, win.contains(bad))
        assertFalse(win.contains('§'))
        assertTrue(win.contains("\$W=1080; \$I=1000"))
        // The helper runs hidden in the user's session and is always removed again.
        assertTrue(win.contains("-LogonType Interactive"))
        assertTrue(win.contains("Unregister-ScheduledTask"))
        assertTrue(win.contains(", 0, False"))
        assertTrue(ScreenCast.windowsCommand(1080, 1000).startsWith("powershell -NoProfile"))
        assertTrue(ScreenCast.windowsCommand(1280, 5000).length < 8000)
    }
}
