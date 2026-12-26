package com.nova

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
        assertEquals("/srv/my books 69%, /home 51%, Games (953 GB) off", MachineAlerts.disksText(h) { n, gb -> "$n ($gb GB) off" })
        assertEquals("—", MachineAlerts.disksText(MachineAlerts.parse("TEMP 40")) { n, _ -> n })
        assertTrue("small system parts are left out", MachineAlerts.SCRIPT.contains("\$2>=8388608"))
    }
}
