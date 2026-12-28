package com.kassentra.idc

import org.junit.Assert.assertEquals
import org.junit.Test

class CommandSelectionTest {
    @Test fun onlyExplicitUneditedCommandsEnterHistory() {
        val selection = CommandSelection()
        val history = mutableListOf<String>()
        fun send(text: String, picked: Boolean = false) {
            selection.sent(text, picked)?.let { history.add(it) }
        }
        "Synthetic-Pass42!\r".forEach { send(it.toString()) }
        send("echo ", true)
        send("private")
        send("\r")
        send("pwd", true)
        send("\r")
        send("\r")
        assertEquals(listOf("pwd"), history)
    }
}
