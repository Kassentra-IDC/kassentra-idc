package com.kassentra.idc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class TermWindowTest {
    @Test fun windowsAreAddedNamedAndKept() {
        assertEquals("pc", TermWindow.key("pc", 1))
        assertEquals("pc#window#3", TermWindow.key("pc", 3))
        var list = TermWindow.read(null)
        assertEquals(listOf(TermWindow(1)), list)
        list = TermWindow.add(TermWindow.add(list)!!)!!
        list = TermWindow.rename(list, 2, "  logs\n of the server that is far too long  ")
        assertEquals("logs of the server that", list[1].name)
        assertEquals(list, TermWindow.read(TermWindow.write(list)))
        // A closed number is given again, the others keep theirs.
        assertEquals(listOf(1, 3, 2), TermWindow.add(list.filter { it.id != 2 })!!.map { it.id })
        while (list.size < TermWindow.MAX) list = TermWindow.add(list)!!
        assertNull(TermWindow.add(list))
        assertEquals(listOf(TermWindow(1)), TermWindow.read("broken"))
        assertEquals(listOf(TermWindow(1)), TermWindow.read("99 x"))
    }
}
