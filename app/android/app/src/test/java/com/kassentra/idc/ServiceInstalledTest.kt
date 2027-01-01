package com.kassentra.idc

import org.junit.Assert.*
import org.junit.Test

class ServiceInstalledTest {
    @Test fun answers() {
        assertEquals(ServiceUpdate.Installed("rust-dba0589", true), ServiceUpdate.parseInstalled("motd\r\nIDC rust-dba0589 active\r\n"))
        assertEquals(ServiceUpdate.Installed("0.1.8", false), ServiceUpdate.parseInstalled("IDC 0.1.8 inactive"))
        assertNull(ServiceUpdate.parseInstalled("IDC none"))
        assertTrue(runCatching { ServiceUpdate.parseInstalled("bash: error") }.isFailure)
    }
    @Test fun addressOfTheServer() {
        assertTrue(ServiceUpdate.firstServer("https://host.example:8443").contains("echo 'https://host.example:8443'"))
        for (bad in listOf("http://host", "https://a'; rm x", "https://a/b", "https://a b")) assertTrue(bad, runCatching { ServiceUpdate.firstServer(bad) }.isFailure)
    }
}
