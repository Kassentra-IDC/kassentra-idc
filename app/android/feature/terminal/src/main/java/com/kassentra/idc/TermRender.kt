package com.kassentra.idc

import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Typeface
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.kassentra.idc.core.terminal.emulator.TextStyle
import com.kassentra.idc.core.terminal.emulator.TranscriptScreen

/** Scroll position (rows above the live screen) and cell selection of one terminal view. */
class TermViewState {
    var offset by mutableIntStateOf(0)
    var drag = 0f
    var selA by mutableStateOf<IntArray?>(null)   // [row, col], row screen-relative (negative = scrollback)
    var selB by mutableStateOf<IntArray?>(null)
    /** Emulator scroll counter when the selection was last aligned (output scrolls the selection with the text). */
    var mark = 0
    fun clearSel() { selA = null; selB = null }
    /** Normalised selection [r1, c1, r2, c2] in reading order, or null. */
    fun range(): IntArray? {
        val a = selA ?: return null; val b = selB ?: a
        return if (a[0] < b[0] || (a[0] == b[0] && a[1] <= b[1])) intArrayOf(a[0], a[1], b[0], b[1])
        else intArrayOf(b[0], b[1], a[0], a[1])
    }
}

/** Code point per column of a row (0 = second half of a wide character, ' ' = blank). */
fun rowCells(s: TermSession, row: Int): IntArray = synchronized(s.lock) {
    val cols = s.cols; val out = IntArray(cols) { ' '.code }
    val scr = s.emu.screen
    if (row < -scr.activeTranscriptRows || row >= s.rows) return out
    val chars = scr.getRowChars(row) ?: return out
    var i = 0; var col = 0
    while (col < cols && i < chars.size && chars[i] != '\u0000') {
        val cp = Character.codePointAt(chars, i); i += Character.charCount(cp)
        val w = TranscriptScreen.charWidth(cp)
        if (w == 0) continue
        out[col] = cp; if (w == 2 && col + 1 < cols) out[col + 1] = 0
        col += w
    }
    out
}

/** Theme defaults + xterm 256-colour palette (16 base colours tuned for dark or light backgrounds). */
class TermColors(val fg: Int, val bg: Int, val accent: Int, light: Boolean) {
    val sel = (accent and 0x00ffffff) or 0x66000000
    private val table = IntArray(256) { xterm(it, light) }
    fun color(i: Int, foreground: Boolean): Int = when {
        i in 0..255 -> table[i]
        i == 256 -> fg
        i == 257 -> bg
        else -> if (foreground) fg else bg
    }

    companion object {
        private val DARK = intArrayOf(0x000000, 0xcd3131, 0x0dbc79, 0xe5e510, 0x2472c8, 0xbc3fbc, 0x11a8cd, 0xe5e5e5,
            0x767676, 0xf14c4c, 0x23d18b, 0xf5f543, 0x3b8eea, 0xd670d6, 0x29b8db, 0xffffff)
        private val LIGHT = intArrayOf(0x000000, 0xc91b00, 0x00a600, 0x8a7a00, 0x0037da, 0xb000b0, 0x007f8a, 0x6e6e6e,
            0x4d4d4d, 0xe0331a, 0x1a9e1a, 0x9e8c00, 0x2a5ce0, 0xc23fc2, 0x00909c, 0x3a3a3a)
        private val CUBE = intArrayOf(0, 95, 135, 175, 215, 255)
        fun xterm(i: Int, light: Boolean): Int {
            val rgb = when {
                i < 16 -> (if (light) LIGHT else DARK)[i]
                i < 232 -> { val n = i - 16; (CUBE[n / 36] shl 16) or (CUBE[(n / 6) % 6] shl 8) or CUBE[n % 6] }
                else -> { val v = 8 + 10 * (i - 232); (v shl 16) or (v shl 8) or v }
            }
            return rgb or (0xff shl 24)
        }
    }
}

/** Cell metrics of the monospace font at the current size. */
class TermMetrics(val paint: Paint, val regular: Typeface, val bold: Typeface, pad: Float) {
    val cellW = paint.measureText("M")
    val cellH: Float
    val base: Float
    init {
        val fm = paint.fontMetrics
        cellH = kotlin.math.ceil(fm.descent - fm.ascent + pad)
        base = -fm.ascent + pad / 2
    }
}

/** Plain text of the visible rows: the selectable text layer, accessibility and UI-dump checks. */
fun visibleText(s: TermSession, offset: Int): String = synchronized(s.lock) {
    val scr = s.emu.screen; val hist = scr.activeTranscriptRows; val off = offset.coerceIn(0, hist)
    val sb = StringBuilder()
    for (vr in 0 until s.rows) {
        val r = vr - off
        if (r >= -hist) scr.getRowChars(r)?.let { c -> var n = 0; while (n < c.size && c[n] != '\u0000') n++; sb.append(String(c, 0, n).trimEnd()) }
        sb.append('\n')
    }
    sb.toString().trimEnd()
}

/**
 * Draws the emulator grid onto an Android canvas: per-cell background, ASCII runs in one call,
 * other characters (Cyrillic, box drawing, CJK, emoji) one by one at their exact column.
 */
class TermPainter {
    /** 0 = line under the letter, 1 = block, 2 = bar. */
    var cursorShape = 0
    private val bgPaint = Paint()
    private val curPaint = Paint().apply { style = Paint.Style.STROKE }
    private val run = CharArray(1024)
    private var runLen = 0; private var runX = 0f; private var runFg = 0; private var runFx = 0; private var runCol = -1

    fun draw(c: Canvas, s: TermSession, v: TermViewState, m: TermMetrics, k: TermColors, focused: Boolean) {
        val p = m.paint; val cw = m.cellW; val ch = m.cellH
        curPaint.strokeWidth = maxOf(1f, cw / 8); curPaint.color = k.accent
        synchronized(s.lock) {
            val emu = s.emu; val scr = emu.screen; val cols = s.cols; val rows = s.rows
            val hist = scr.activeTranscriptRows
            val off = v.offset.coerceIn(0, hist)
            val curRow = emu.cursorRow; val curCol = emu.cursorCol
            val showCur = emu.showCursor && off == 0
            val reverse = emu.reverseVideo
            val sel = v.range()
            for (vr in 0 until rows) {
                val row = vr - off
                if (row < -hist) continue
                val chars = scr.getRowChars(row)
                val y = vr * ch
                var col = 0; var i = 0
                runLen = 0; runCol = -1
                var outline = -1
                var curCell = -1; var curW = 1
                while (col < cols) {
                    val style = scr.getStyleAt(row, col)
                    var start = i; var len = 0; var cp = ' '.code; var w = 1
                    if (chars != null && i < chars.size && chars[i] != '\u0000') {
                        cp = Character.codePointAt(chars, i)
                        var j = i + Character.charCount(cp)
                        w = TranscriptScreen.charWidth(cp).coerceIn(1, 2)
                        while (j < chars.size && chars[j] != '\u0000') {   // combining marks join the cell
                            val c2 = Character.codePointAt(chars, j)
                            if (TranscriptScreen.charWidth(c2) != 0) break
                            j += Character.charCount(c2)
                        }
                        len = j - i; i = j
                    } else start = -1
                    val fx = TextStyle.decodeEffect(style)
                    var fg = k.color(TextStyle.decodeForeColor(style), true)
                    var bg = k.color(TextStyle.decodeBackColor(style), false)
                    if (((fx and TextStyle.fxInverse) != 0) != reverse) { val t = fg; fg = bg; bg = t }
                    val isCur = showCur && row == curRow && curCol >= col && curCol < col + w
                    if (sel != null && inSel(sel, row, col)) bg = k.sel
                    if (isCur && focused && cursorShape == 1) { bg = k.accent; fg = k.bg }
                    if (isCur && focused && cursorShape != 1) { curCell = col; curW = w }
                    if (bg != k.bg) {
                        flush(c, p, m, y)
                        bgPaint.color = bg
                        c.drawRect(col * cw, y, (col + w) * cw, y + ch, bgPaint)
                    }
                    val visible = (fx and TextStyle.fxInvisible) == 0 && start >= 0 && cp != ' '.code
                    if (visible) {
                        val ascii = cp < 0x80 && len == 1 && w == 1
                        if (!ascii || runLen == 0 || runCol + runLen != col || fg != runFg || fx != runFx || runLen + 1 >= run.size) flush(c, p, m, y)
                        if (runLen == 0) { runX = col * cw; runCol = col; runFg = fg; runFx = fx }
                        System.arraycopy(chars!!, start, run, runLen, minOf(len, run.size - runLen))
                        runLen += minOf(len, run.size - runLen)
                        if (!ascii) flush(c, p, m, y)
                    }
                    col += w
                }
                flush(c, p, m, y)
                if (curCell >= 0) {
                    bgPaint.color = k.accent
                    if (cursorShape == 2) c.drawRect(curCell * cw, y + 1, curCell * cw + maxOf(2f, cw / 7), y + ch - 1, bgPaint)
                    else c.drawRect(curCell * cw, y + ch - maxOf(2f, ch / 9), (curCell + curW) * cw, y + ch, bgPaint)
                }
                if (outline >= 0) c.drawRect(outline * cw + 1, y + 1, (outline + 1) * cw - 1, y + ch - 1, curPaint)
            }
        }
    }

    private fun inSel(r: IntArray, row: Int, col: Int): Boolean =
        (row > r[0] || (row == r[0] && col >= r[1])) && (row < r[2] || (row == r[2] && col <= r[3]))

    private fun flush(c: Canvas, p: Paint, m: TermMetrics, y: Float) {
        if (runLen == 0) return
        p.color = runFg
        p.typeface = if ((runFx and TextStyle.fxBold) != 0) m.bold else m.regular
        p.isUnderlineText = (runFx and TextStyle.fxUnderline) != 0
        p.textSkewX = if ((runFx and TextStyle.fxItalic) != 0) -0.2f else 0f
        c.drawText(run, 0, runLen, runX, y + m.base, p)
        runLen = 0; runCol = -1
    }
}
