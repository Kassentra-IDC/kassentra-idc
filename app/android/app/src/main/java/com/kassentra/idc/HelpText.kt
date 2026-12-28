package com.kassentra.idc

/**
 * The format of a help answer. Every line of the text says what it is, so the app can show it
 * the way it should be read:
 *
 *  "1) "  a step: one action, in the order the steps are done;
 *  "$ "   a command to type in the terminal;
 *  "= "   what must appear in the answer of the command;
 *  "! "   a warning;
 *  "? "   what to do when it did not work.
 *
 * The parsing is a plain function without Android: the app and the unit tests read the same text
 * the same way, and the check of the string resources can repeat it.
 */
enum class HelpLineKind { Text, Step, Command, Expected, Warning, Problem }

/** One line of an answer: its kind, the marker as it is written and the text without the marker. */
data class HelpLine(val kind: HelpLineKind, val marker: String, val text: String)

/** A parsed answer: the lines in the order they are written. */
class HelpAnswer(val lines: List<HelpLine>) {
    /** The commands of the answer, without the marker: this is what the user types and copies. */
    val commands: List<String> get() = lines.filter { it.kind == HelpLineKind.Command }.map { it.text }

    /** The kinds of the lines, in order: the same in every language of the answer. */
    val kinds: List<HelpLineKind> get() = lines.map { it.kind }

    /** Whether the answer is a list of steps and not a plain explanation. */
    val hasSteps: Boolean get() = lines.any { it.kind == HelpLineKind.Step }
}

private val STEP = Regex("^(\\d+)\\)(.*)$")

/**
 * Splits the text of an answer into its lines. A line that starts with a number and a bracket is
 * a step, a line that starts with a marker is a command, an expectation, a warning or a problem,
 * and every other line is plain text.
 */
fun parseHelpAnswer(text: String): HelpAnswer {
    val lines = text.split('\n').map { raw ->
        val step = STEP.matchEntire(raw)
        when {
            step != null -> HelpLine(HelpLineKind.Step, step.groupValues[1] + ") ", step.groupValues[2].trimStart())
            raw.startsWith("\$ ") -> HelpLine(HelpLineKind.Command, "\$ ", raw.substring(2))
            raw.startsWith("= ") -> HelpLine(HelpLineKind.Expected, "= ", raw.substring(2))
            raw.startsWith("! ") -> HelpLine(HelpLineKind.Warning, "! ", raw.substring(2))
            raw.startsWith("? ") -> HelpLine(HelpLineKind.Problem, "? ", raw.substring(2))
            else -> HelpLine(HelpLineKind.Text, "", raw)
        }
    }
    return HelpAnswer(lines)
}
