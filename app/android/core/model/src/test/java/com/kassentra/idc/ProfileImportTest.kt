package com.kassentra.idc

import org.junit.Assert.*
import org.junit.Test

class ProfileImportTest {
    @Test fun onlyHttpsOrigins() {
        assertEquals("https://host.example:8443", importedOrigin("HTTPS://Host.Example:8443/"))
        assertEquals("https://[::1]", importedOrigin("https://[::1]"))
        for (raw in listOf("http://host", "host", "https://", "https://user@host", "https://@host",
            "https://bad host", "https://-bad", "https://host:", "https://h:65536", "https://h:0",
            "https://h/x", "https://h?q", "https://h#fragment")) assertNull(raw, importedOrigin(raw))
    }

    @Test fun profileCollision() {
        val saved = Device("id", "pc", "user", 22, "lan", "vpn", "", 0, "pin", "key")
        val copy = saved.copy(hostPin = null, keyId = null, name = "renamed")
        assertTrue(saved.sameEndpoint(copy))
        assertFalse(saved.sameEndpoint(copy.copy(port = 2222)))
        assertFalse(saved.sameEndpoint(copy.copy(lanHost = "other")))
        assertFalse(saved.sameEndpoint(copy.copy(tailscaleHost = "")))
        assertFalse(saved.sameEndpoint(copy.copy(user = "other")))
    }
}
