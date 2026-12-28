package com.kassentra.idc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** C366: device type guesses and random addresses in the network tab. */
class NetScanTest {
    @Test fun randomAddresses() {
        assertTrue(NetScan.randomMac("a6:2f:0d:00:00:01"))
        assertTrue(NetScan.randomMac("fe:8e:35:00:00:01"))
        assertFalse(NetScan.randomMac("ac:45:ef:85:17:3b"))
        assertFalse(NetScan.randomMac("b8:27:eb:00:00:01"))
    }

    @Test fun guesses() {
        assertEquals(NetKind.Router, NetScan.guess("Heights", "", gateway = true, random = false))
        assertEquals(NetKind.Console, NetScan.guess("steamdeck", "Intel Corporate", false, false))
        assertEquals(NetKind.Phone, NetScan.guess("Galaxy-A54", "", false, true))
        assertEquals(NetKind.Phone, NetScan.guess("", "", false, true))
        assertEquals(NetKind.Smart, NetScan.guess("roborock_vacuum_s7x", "", false, false))
        assertEquals(NetKind.Computer, NetScan.guess("DESKTOP-OFFICE", "Micro-Star INTL", false, false))
        assertEquals(NetKind.Computer, NetScan.guess("", "Raspberry Pi Foundation", false, false))
        assertEquals(NetKind.Unknown, NetScan.guess("", "", false, false))
    }

    @org.junit.Test fun c382_names() {
        org.junit.Assert.assertTrue(NetScan.junkName("68WFA0Z8"))
        org.junit.Assert.assertTrue(NetScan.junkName("Android"))
        org.junit.Assert.assertTrue(NetScan.junkName("lwip0"))
        org.junit.Assert.assertFalse(NetScan.junkName("Galaxy-A54"))
        org.junit.Assert.assertFalse(NetScan.junkName("steamdeck"))
        org.junit.Assert.assertFalse(NetScan.junkName("Mesh1x-Pro"))
        org.junit.Assert.assertFalse(NetScan.junkName("QRTVM7KD2"))
        org.junit.Assert.assertEquals("Galaxy S24 Ultra", NetScan.prettyName("Galaxy-S24-Ultra"))
        org.junit.Assert.assertEquals("Roborock vacuum s7x", NetScan.prettyName("roborock_vacuum_s7x"))
        org.junit.Assert.assertEquals("Galaxy A54", NetScan.prettyName("Galaxy-A54"))
    }
}
