package com.kassentra.idc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** The blocks of a file: the text comes back sign for sign, the parts are split and joined, the search finds. */
class TextBlocksTest {
    @Test fun theTextComesBackSignForSign() {
        val texts = listOf(
            "",
            "one line",
            "one\ntwo\nthree\n",
            "one\r\ntwo\r\nthree\r\n",
            "mixed\r\nends\nwith\r\n",
            "no last line end\r\nsecond",
        )
        for (t in texts) {
            val b = TextBlocks.of(t)
            assertEquals(t, b.join())
            assertEquals(1, b.size)
        }
    }

    @Test fun aBigFileComesBackSignForSign() {
        val t = buildString { for (i in 1..60000) append("line \$i\n") }
        val b = TextBlocks.of(t)
        assertEquals(t, b.join())
        assertTrue("the file must be cut into blocks", b.size > 1)
        assertEquals(60000, b.lineCount)
    }

    @Test fun oneLongLineIsCutWithoutANewLine() {
        val t = "x".repeat(2_000_000)
        val b = TextBlocks.of(t)
        assertEquals(t, b.join())
        assertTrue(b.size > 1)
        assertEquals(1, b.lineCount)
        assertTrue(b.blocks.all { it.length <= TextBlocks.MAX_CHARS })
    }

    @Test fun theBlocksHoldSixtyLinesOrFourThousandSigns() {
        val t = buildString { for (i in 1..200) append("line \$i\n") }
        val b = TextBlocks.of(t)
        assertTrue(b.blocks.all { it.count { c -> c == '\n' } <= TextBlocks.MAX_LINES })
        assertTrue(b.blocks.all { it.length <= TextBlocks.MAX_CHARS })
        assertEquals(t, b.join())
        // The place of every block in the file is known.
        assertEquals(1, b.lineStart(0))
        assertEquals(61, b.lineStart(1))
    }

    private val lines = buildString { for (i in 1..150) append("line $i\n") }

    @Test fun movingTheCursorIsNoChange() {
        val b = TextBlocks.of(lines)
        for (i in 0 until b.size) assertEquals(null, b.write(i, b.visible(i), 3))
    }

    @Test fun theFieldDoesNotShowTheLineEndOfABlock() {
        val b = TextBlocks.of(lines)
        assertEquals("line 60", b.visible(0).substringAfterLast('\n'))
        assertEquals("\n", b.tail(0))
        // What is written at the end of a block stays on its own line.
        val c = b.write(0, b.visible(0) + "!", b.visible(0).length + 1)!!
        assertEquals(lines.replace("line 60\n", "line 60!\n"), c.text.join())
        assertEquals(150, c.text.lineCount)
        assertEquals(61, c.text.lineStart(1))
    }

    @Test fun aChangedBlockIsSplitWhenItIsTooBigAndTheCursorStays() {
        val b = TextBlocks.of("short\n")
        val t = "a\n".repeat(200)
        val c = b.write(0, t, 300)!!
        assertTrue(c.text.size > 1)
        assertEquals(t, c.text.join())
        // Sign 300 is the start of line 151.
        assertEquals(151, c.text.lineStart(c.block) + c.text.visible(c.block).take(c.cursor).count { it == '\n' })
    }

    @Test fun oneEnterDoesNotCutABlock() {
        val b = TextBlocks.of(lines)
        assertEquals(b.size, b.write(0, b.visible(0) + "\n", b.visible(0).length + 1)!!.text.size)
    }

    @Test fun backspaceAtTheStartOfABlockJoinsTheLines() {
        val b = TextBlocks.of(lines)
        val c = b.backspace(1)!!
        assertEquals(lines.replace("line 60\nline 61", "line 60line 61"), c.text.join())
        assertTrue(c.text.visible(c.block).substring(0, c.cursor).endsWith("line 60"))
        assertEquals(null, b.backspace(0))
    }

    @Test fun backspaceInsideACutLineTakesOneSign() {
        val b = TextBlocks.of("x".repeat(9000))
        assertEquals(8999, b.backspace(1)!!.text.join().length)
    }

    @Test fun manyRandomChangesMatchAPlainText() {
        val r = java.util.Random(7)
        var b = TextBlocks.of(lines + "y".repeat(9000) + "\n" + lines)
        repeat(3000) {
            val i = r.nextInt(b.size)
            val start = b.blocks.take(i).sumOf { it.length }
            val whole = b.join()
            val v = b.visible(i)
            val expected: String
            val c: TextBlocks.Change?
            if (r.nextInt(4) == 0) {
                c = b.backspace(i)
                expected = if (i == 0) whole else whole.removeRange(start - 1, start)
            } else {
                val at = r.nextInt(v.length + 1)
                val add = if (r.nextInt(40) == 0) "p\n".repeat(150) else if (r.nextBoolean()) "\n" else "z"
                c = b.write(i, v.substring(0, at) + add + v.substring(at), at + add.length)
                expected = whole.substring(0, start + at) + add + whole.substring(start + at)
                val place = c!!.text.blocks.take(c.block).sumOf { it.length } + c.cursor
                assertEquals(start + at + add.length, place)
            }
            if (c != null) b = c.text
            assertEquals(expected, b.join())
            assertEquals(expected.count { it == '\n' }, b.lineStart(b.size - 1) - 1 + b.blocks.last().count { it == '\n' })
        }
    }

    @Test fun theSearchFindsEveryPlace() {
        val b = TextBlocks.of("alpha beta\ngamma beta\n")
        assertEquals(listOf(TextBlocks.Match(0, 6), TextBlocks.Match(0, 17)), b.findAll("beta"))
        assertEquals(emptyList<TextBlocks.Match>(), b.findAll("zzz"))
        assertEquals(emptyList<TextBlocks.Match>(), b.findAll(""))
    }

    @Test fun theSearchFindsAWordOnTheBorderOfTwoBlocks() {
        // The long line is cut, so the word "\nbar" lies on the border of two blocks.
        val t = "x".repeat(5000) + "\nbar\n"
        val b = TextBlocks.of(t)
        assertTrue(b.size > 1)
        val m = b.findAll("\nbar")
        assertEquals(1, m.size)
        assertEquals(1, m[0].block)
        assertEquals(1000, m[0].offset)
    }

    @Test fun theLinesAreCountedWithoutTheLastLineEnd() {
        assertEquals(0, TextBlocks.of("").lineCount)
        assertEquals(1, TextBlocks.of("one").lineCount)
        assertEquals(1, TextBlocks.of("one\n").lineCount)
        assertEquals(2, TextBlocks.of("one\ntwo").lineCount)
        assertEquals(2, TextBlocks.of("one\ntwo\n").lineCount)
    }
}
