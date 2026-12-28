package com.kassentra.idc

import org.junit.Assert.assertEquals
import org.junit.Test

class MachinesTest {
    @Test fun pairingSummaryOnlyAlertsForNewRequests() {
        val a = PendingDevice("pc", "E7JN-YEX9", 123L)
        val b = a.copy(id = "deck")
        assertEquals(true, shouldNotifyPairing(listOf(a, b), emptySet()))
        assertEquals(false, shouldNotifyPairing(listOf(b), setOf(a.key, b.key)))
        assertEquals(true, shouldNotifyPairing(listOf(a.copy(expires = 124L)), setOf(a.key)))
        assertEquals(false, shouldNotifyPairing(emptyList(), emptySet()))
    }
    @Test fun sshWinsAndRemoteNamesAreUnique() {
        val remote = listOf(" Windows PC ", "Steam OS", "steamos", "WINDOWSPC")
        assertEquals(listOf("Steam OS"), mergeMachines(listOf("Windows pc"), remote, { it }, { it }))
    }

    @Test fun retriesStopGrowingAtTwoMinutes() {
        assertEquals(listOf(2L, 4, 8, 16, 32, 64, 120, 120, 120),
            (0..8).map { retryDelayMs(it) / 1000 })
    }

    @Test fun newServerMachineAppearsOnceAndDisappearsAfterUnpairing() {
        val ssh = listOf("Windows PC")
        val home = listOf("pc" to "Windows pc")
        val steam = "deck" to "SteamOS"
        fun names(cloud: List<Pair<String, String>>) =
            ssh + mergeMachines(ssh, home + cloud, { it.first }, { it.second }).map { it.second }
        assertEquals(ssh, names(emptyList()))
        val expected = ssh + "SteamOS"
        assertEquals(expected, names(listOf(steam)))
        assertEquals(expected, names(listOf(steam, steam, "deck" to "Other label",
            "second" to "STEAM OS", "pc" to "Desktop")))
        assertEquals(ssh, names(emptyList()))
    }
}
