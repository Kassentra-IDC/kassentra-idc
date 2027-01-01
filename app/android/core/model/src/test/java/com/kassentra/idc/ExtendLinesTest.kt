package com.kassentra.idc

import org.junit.Assert.assertEquals
import org.junit.Test

class ExtendLinesTest {
    @Test fun oneLineForAComputer() {
        val t = { n: Long -> n.toString() }
        assertEquals(listOf("OPDS-HOME" to "9", "SteamOS" to "7"),
            extendLines(listOf("OPDS-HOME" to 9L, "SteamOS" to 7L, "Opds-Home" to 5L, "Steam OS" to 6L), t))
        assertEquals(listOf(null to "7"), extendLines(listOf("A" to 7L, "B" to 7L, "a" to 6L), t))
        assertEquals(emptyList<Pair<String?, String>>(), extendLines(emptyList(), t))
    }
}
