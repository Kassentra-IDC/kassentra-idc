package com.kassentra.idc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class MachineAlertsTest {
    @Test fun parsesAndAlerts() {
        val h = MachineAlerts.parse("DISK 45 /\nDISK 93 /srv/my books\nTEMP 88\nFAILED 2\n")
        assertEquals(listOf("/" to 45, "/srv/my books" to 93), h.disks)
        assertEquals(88, h.temp)
        val a = MachineAlerts.alerts(h)
        assertEquals(listOf("disk:/srv/my books", "temp", "failed"), a.map { it.kind })
        assertTrue(MachineAlerts.alerts(MachineAlerts.parse("DISK 10 /\nTEMP 0\nFAILED 0")).isEmpty())
        assertTrue(MachineAlerts.SCRIPT.contains("\$5"))
    }

    @Test fun everyFactHasItsOwnColour() {
        val h = MachineAlerts.parse("DISK 69 /srv/books\nDISK 41 /mnt/work\nDISK 35 /\nTEMP 41\nFAILED 1\nUNITS preview.service\n")
        val f = MachineAlerts.findings(h)
        assertEquals(listOf("service", "disk", "disk", "disk", "temp"), f.map { it.kind })
        assertEquals(MachineAlerts.Level.Bad, f.first().level)
        assertTrue("the rest is fine", f.drop(1).all { it.level == MachineAlerts.Level.Ok })
        assertEquals(MachineAlerts.Level.Bad, MachineAlerts.worst(f))
        val disks = MachineAlerts.findings(MachineAlerts.parse("DISK 84 /a\nDISK 85 /b\nDISK 90 /c\nDISK 95 /d\nTEMP 85\nFAILED 0\nUNMOUNTED 953 Games\n"))
        assertEquals(listOf("Bad", "High", "High", "Note", "Ok", "Ok", "Off"), disks.map { it.level.name })
        assertEquals(listOf("service", "more"), MachineAlerts.findings(MachineAlerts.parse("FAILED 3\nUNITS a.service\n")).map { it.kind })
        assertEquals(MachineAlerts.Level.Ok, MachineAlerts.worst(MachineAlerts.findings(MachineAlerts.parse("DISK 10 /\nFAILED 0\nUNMOUNTED 9 X\n"))))
    }

    @Test fun failedServicesAreNamed() {
        val h = MachineAlerts.parse("FAILED 1\nUNITS shadow.service\n")
        assertEquals("1 (shadow.service)", MachineAlerts.failedText(h))
        assertEquals("1 (shadow.service)", MachineAlerts.alerts(h).single().detail)
        assertEquals("0", MachineAlerts.failedText(MachineAlerts.parse("FAILED 0\nUNITS\n")))
        assertEquals(listOf("a.service"), MachineAlerts.parse("FAILED 2\nUNITS a.service \$(evil) b;c\n").units)
        assertTrue(MachineAlerts.SCRIPT.contains("UNITS"))
    }

    @Test fun everyDataDiskAndTheUnmountedOne() {
        val h = MachineAlerts.parse("DISK 51 /home\nUNMOUNTED 953 Games\nDISK 69 /srv/my books\n")
        assertEquals(listOf("/srv/my books" to 69, "/home" to 51, "Games" to 953), MachineAlerts.findings(h).map { it.name to it.value })
        assertTrue("small system parts are left out", MachineAlerts.SCRIPT.contains("\$2>=8388608"))
    }
}
