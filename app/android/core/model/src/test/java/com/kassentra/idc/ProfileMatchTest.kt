package com.kassentra.idc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** The SSH profile of a machine is found by its name, without spaces and without capital letters. */
class ProfileMatchTest {
    private fun device(id: String, name: String) = Device(id, name, "user", 22, "10.0.0.1", "", "", 0L, null)

    @Test fun theProfileOfTheSameMachineIsFound() {
        val devices = listOf(device("1", "MY-SERVER"), device("2", "Steam OS"))
        assertEquals("2", sshProfileFor("steam os", devices)?.id)
        assertEquals("2", sshProfileFor("SteamOS", devices)?.id)
        assertEquals("1", sshProfileFor(" my-server ", devices)?.id)
    }

    @Test fun anotherProfileIsNotTouched() {
        val devices = listOf(device("1", "MY-SERVER"), device("2", "Steam OS"))
        assertNull(sshProfileFor("Office PC", devices))
        assertNull(sshProfileFor("", devices))
    }

    @Test fun onlyOneProfileIsTaken() {
        val devices = listOf(device("1", "Windows PC"), device("2", "windows pc"))
        assertEquals("1", sshProfileFor("WINDOWS PC", devices)?.id)
    }
}
