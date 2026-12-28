package com.kassentra.idc

/**
 * The text of a file as a list of blocks. Pure Kotlin, without Android, so it can be tried on the JVM.
 *
 * A block holds about 60 lines or 4000 signs; a very long line is cut into pieces without a line break being
 * added. The blocks of a file joined one after the other give the file back sign for sign: the line ends
 * (LF or CRLF) and the absence of a last line end stay as they were.
 *
 * The number of lines and the place of every block are kept as the text changes, so the screen does not have to
 * build the whole text again after every letter.
 */
class TextBlocks private constructor(
    val blocks: List<String>,
    private val counts: IntArray,
) {
    private val starts = IntArray(blocks.size)
    private val newlines: Int
    init {
        var nl = 0
        for (i in counts.indices) { starts[i] = nl + 1; nl += counts[i] }
        newlines = nl
    }

    companion object {
        const val MAX_LINES = 60
        const val MAX_CHARS = 4000

        /** The text as blocks. */
        fun of(text: String): TextBlocks = build(splitAll(text))

        private fun breaks(b: String) = b.count { it == '\n' }
        private fun build(blocks: List<String>) = TextBlocks(blocks, IntArray(blocks.size) { breaks(blocks[it]) })

        /** More places than this are not counted: nobody walks through them by hand. */
        const val MAX_MATCHES = 5000

        /**
         * Splits a text into blocks: 60 lines or 4000 signs per block. A line that is longer than that is cut
         * into pieces; no line break is added, so the pieces joined give the line back.
         */
        fun splitAll(text: String): List<String> {
            if (text.isEmpty()) return listOf("")
            val out = ArrayList<String>()
            var cur = StringBuilder()
            var lines = 0
            for (line in splitLines(text)) {
                if (line.length > MAX_CHARS) {
                    if (cur.isNotEmpty()) { out.add(cur.toString()); cur = StringBuilder(); lines = 0 }
                    var off = 0
                    while (off < line.length) {
                        val end = minOf(off + MAX_CHARS, line.length)
                        out.add(line.substring(off, end))
                        off = end
                    }
                    continue
                }
                if (lines >= MAX_LINES || cur.length + line.length > MAX_CHARS) {
                    out.add(cur.toString()); cur = StringBuilder(); lines = 0
                }
                cur.append(line); lines++
            }
            if (cur.isNotEmpty() || out.isEmpty()) out.add(cur.toString())
            return out
        }

        /** The lines of a text with their line end (\n or \r\n); the last line may have none. */
        private fun splitLines(text: String): List<String> {
            val out = ArrayList<String>()
            var start = 0
            var i = 0
            while (i < text.length) {
                if (text[i] == '\n') { out.add(text.substring(start, i + 1)); start = i + 1 }
                i++
            }
            if (start < text.length) out.add(text.substring(start))
            return out
        }
    }

    /** The number of blocks. */
    val size: Int get() = blocks.size

    /** The number of lines of the whole text. */
    val lineCount: Int
        get() = newlines + if (blocks.isNotEmpty() && blocks.last().isNotEmpty() && !blocks.last().endsWith("\n")) 1 else 0

    /** The number of signs of the whole text. */
    val charCount: Int get() = blocks.sumOf { it.length }

    /** The first line of a block (1 is the first line of the file). */
    fun lineStart(index: Int): Int = if (index in starts.indices) starts[index] else 1

    /** The text of the whole file: the blocks one after the other. */
    fun join(): String = blocks.joinToString("")

    /**
     * The line end that closes a block. The field of a block does not show it: otherwise every block would end with
     * an empty line that is not in the file, and what is written there would stick to the next line.
     */
    fun tail(index: Int): String {
        val b = blocks[index]
        return if (index == blocks.size - 1) "" else if (b.endsWith("\r\n")) "\r\n" else if (b.endsWith("\n")) "\n" else ""
    }

    /** The text of a block as its field shows it. */
    fun visible(index: Int): String = blocks[index].let { it.substring(0, it.length - tail(index).length) }

    /** A change: the new text, which blocks were replaced, how many stand there now, and the place of the cursor. */
    class Change(val text: TextBlocks, val from: Int, val removed: Int, val added: Int, val block: Int, val cursor: Int)

    /** Only the counts of the new parts are made: a letter in a big file does not walk through the whole file. */
    private fun replaced(from: Int, removed: Int, parts: List<String>, cursor: Int): Change {
        val out = ArrayList<String>(blocks.size - removed + parts.size)
        out.addAll(blocks.subList(0, from)); out.addAll(parts); out.addAll(blocks.subList(from + removed, blocks.size))
        val nl = IntArray(out.size) { i ->
            if (i < from) counts[i] else if (i < from + parts.size) breaks(parts[i - from]) else counts[i - parts.size + removed]
        }
        val next = TextBlocks(out, nl)
        var at = cursor
        var k = from
        while (k < from + parts.size - 1 && at > next.visible(k).length) { at = maxOf(0, at - parts[k - from].length); k++ }
        return Change(next, from, removed, parts.size, k, at.coerceIn(0, next.visible(k).length))
    }

    /**
     * A block is cut only when it is twice too big: otherwise every Enter in a full block would make a block of one
     * line and the cursor would jump from field to field.
     */
    private fun partsOf(text: String): List<String> =
        if (text.length > 2 * MAX_CHARS || breaks(text) > 2 * MAX_LINES) splitAll(text) else listOf(text)

    /** The owner wrote in the field of a block. Null: the text is the same (only the cursor moved). */
    fun write(index: Int, shown: String, cursor: Int): Change? {
        if (index !in blocks.indices || visible(index) == shown) return null
        return replaced(index, 1, partsOf(shown + tail(index)), cursor)
    }

    /** Backspace at the start of a block: the line end (or the sign) before it goes and the two blocks become one. */
    fun backspace(index: Int): Change? {
        if (index <= 0 || index >= blocks.size) return null
        var before = visible(index - 1)
        if (tail(index - 1).isEmpty() && before.isNotEmpty()) {
            val pair = before.length > 1 && before.last().isLowSurrogate() && before[before.length - 2].isHighSurrogate()
            before = before.dropLast(if (pair) 2 else 1)
        }
        return replaced(index - 1, 2, partsOf(before + blocks[index]), before.length)
    }

    /** A found place: the block and the offset inside it. */
    data class Match(val block: Int, val offset: Int)

    /** Every place where the word stands, capital letters or not. */
    fun findAll(query: String): List<Match> {
        if (query.isEmpty()) return emptyList()
        val out = ArrayList<Match>()
        blocks.forEachIndexed { i, b ->
            var at = b.indexOf(query, 0, true)
            while (at >= 0 && out.size < MAX_MATCHES) { out.add(Match(i, at)); at = b.indexOf(query, at + 1, true) }
        }
        // A word may lie on the border of two blocks.
        for (i in 0 until blocks.size - 1) {
            val tail = blocks[i].takeLast(query.length - 1)
            val head = blocks[i + 1].take(query.length - 1)
            val joint = tail + head
            var at = joint.indexOf(query, 0, true)
            while (at >= 0) {
                // A match that reaches over the border: its place is counted in the block itself.
                if (at + query.length > tail.length) out.add(Match(i, blocks[i].length - tail.length + at))
                at = joint.indexOf(query, at + 1, true)
            }
        }
        out.sortWith(compareBy({ it.block }, { it.offset }))
        return out
    }
}
