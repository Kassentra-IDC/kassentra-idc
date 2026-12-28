package com.kassentra.idc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The format of a help answer: the line says what it is, so the app can colour the steps, show
 * the commands in a block with a copy button and mark what must appear and what to do if it did
 * not work.
 */
class HelpTextTest {
    @Test fun aStepKeepsItsNumberAndItsText() {
        val answer = parseHelpAnswer("1) Open the terminal.\n2) Check the answer.")
        assertEquals(listOf(HelpLineKind.Step, HelpLineKind.Step), answer.kinds)
        assertEquals("1) ", answer.lines[0].marker)
        assertEquals("Open the terminal.", answer.lines[0].text)
        assertEquals("2) ", answer.lines[1].marker)
        assertEquals("Check the answer.", answer.lines[1].text)
        assertTrue(answer.hasSteps)
    }

    @Test fun aCommandKeepsTheCommandWithoutTheMarker() {
        val answer = parseHelpAnswer("1) Check the service.\n\$ systemctl is-active ssh")
        assertEquals(HelpLineKind.Step, answer.lines[0].kind)
        assertEquals(HelpLineKind.Command, answer.lines[1].kind)
        assertEquals("\$ ", answer.lines[1].marker)
        assertEquals("systemctl is-active ssh", answer.lines[1].text)
        assertEquals(listOf("systemctl is-active ssh"), answer.commands)
    }

    @Test fun theExpectationTheWarningAndTheProblemHaveTheirKinds() {
        val answer = parseHelpAnswer("= active\n! The password is not shown.\n? Run it again.")
        assertEquals(
            listOf(HelpLineKind.Expected, HelpLineKind.Warning, HelpLineKind.Problem),
            answer.kinds,
        )
        assertEquals("active", answer.lines[0].text)
        assertEquals("The password is not shown.", answer.lines[1].text)
        assertEquals("Run it again.", answer.lines[2].text)
    }

    @Test fun everyOtherLineIsPlainText() {
        val answer = parseHelpAnswer("The service runs as your own user.\nNote the port 22)")
        assertEquals(listOf(HelpLineKind.Text, HelpLineKind.Text), answer.kinds)
        assertFalse(answer.hasSteps)
        assertTrue(answer.commands.isEmpty())
    }

    @Test fun anEmptyLineStaysAPlainLine() {
        val answer = parseHelpAnswer("1) First step.\n\n2) Second step.")
        assertEquals(
            listOf(HelpLineKind.Step, HelpLineKind.Text, HelpLineKind.Step),
            answer.kinds,
        )
    }

    @Test fun aCommandKeepsItsSpacesAndItsQuotes() {
        val answer = parseHelpAnswer("\$ Add-Content -Path \"\$HOME/.ssh/authorized_keys\" -Value \"x\"")
        assertEquals(
            listOf("Add-Content -Path \"\$HOME/.ssh/authorized_keys\" -Value \"x\""),
            answer.commands,
        )
    }

    @Test fun aMarkerInsideTheLineDoesNotMakeItSpecial() {
        val answer = parseHelpAnswer("The window shows the prompt PS C:\\Users\\you> and nothing else")
        assertEquals(HelpLineKind.Text, answer.lines[0].kind)
        assertEquals("The window shows the prompt PS C:\\Users\\you> and nothing else", answer.lines[0].text)
    }

    @Test fun aLineThatStartsWithAMarkerIsThatKindEvenWhenItIsASentence() {
        val answer = parseHelpAnswer("= the word active")
        assertEquals(HelpLineKind.Expected, answer.lines[0].kind)
        assertEquals("the word active", answer.lines[0].text)
    }
}
