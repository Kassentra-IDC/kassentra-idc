package com.kassentra.idc

import org.junit.Assert.assertEquals
import org.junit.Test

class OpenMachinesTest {
    private fun link(o: String) = IdcLink(o, "t")
    private fun device(id: String, label: String) = IdcDevice(id, label, true, 1L, false)

    @Test fun oneComputerOnTwoServersIsOneLine() {
        val a = link("https://a.example"); val b = link("https://b.example")
        val list = openMachines(listOf(a to device("2", "SteamOS"), a to device("1", "OPDS"), b to device("2", "SteamOS")))
        assertEquals(listOf("OPDS", "SteamOS"), list.map { it.label })
        assertEquals(listOf(1, 2), list.map { it.at.size })
        assertEquals(listOf(a.origin, b.origin), list[1].at.map { it.first.origin })
    }
    @Test fun nothingOpen() = assertEquals(0, openMachines(emptyList()).size)
}
