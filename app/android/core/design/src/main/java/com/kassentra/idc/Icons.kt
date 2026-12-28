package com.kassentra.idc

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.draw.scale
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/** One consistent line-icon set (24-unit grid, round caps), drawn in code: no icon library needed. */
enum class Glyph { Back, Chevron, Home, Shield, Terminal, Server, Dots, Key, Gear, Code, Folder, Pulse, Tasks, Plus, Help, Down, Info, Exit, Refresh }

/** Icons that point to a side of the screen: they turn around in a right to left language. */
private val MIRRORED = setOf(Glyph.Back, Glyph.Chevron)

@Composable
fun Icon(g: Glyph, tint: Color, size: Dp = 22.dp, modifier: Modifier = Modifier) {
    val rtl = LocalLayoutDirection.current == LayoutDirection.Rtl
    val flip = rtl && g in MIRRORED
    Canvas(modifier.size(size).then(if (flip) Modifier.scale(-1f, 1f) else Modifier)) {
        val u = this.size.minDimension / 24f
        val st = Stroke(1.9f * u * (24f / 22f), cap = StrokeCap.Round, join = StrokeJoin.Round)
        fun o(x: Float, y: Float) = Offset(x * u, y * u)
        fun path(vararg pts: Pair<Float, Float>, close: Boolean = false) {
            val p = Path(); pts.forEachIndexed { i, (x, y) -> if (i == 0) p.moveTo(x * u, y * u) else p.lineTo(x * u, y * u) }
            if (close) p.close(); drawPath(p, tint, style = st)
        }
        fun line(a: Float, b: Float, c: Float, d: Float) = drawLine(tint, o(a, b), o(c, d), st.width, StrokeCap.Round)
        fun rect(x: Float, y: Float, w: Float, h: Float, r: Float) =
            drawRoundRect(tint, o(x, y), Size(w * u, h * u), CornerRadius(r * u), style = st)
        when (g) {
            Glyph.Back -> { line(4f, 12f, 20f, 12f); path(10f to 6f, 4f to 12f, 10f to 18f) }
            Glyph.Chevron -> path(9f to 5f, 16f to 12f, 9f to 19f)
            Glyph.Down -> path(6f to 9f, 12f to 15f, 18f to 9f)
            Glyph.Home -> { path(3.5f to 11f, 12f to 4f, 20.5f to 11f); path(6f to 9.5f, 6f to 20f, 18f to 20f, 18f to 9.5f); rect(10f, 14f, 4f, 6f, 1f) }
            Glyph.Shield -> {
                val p = Path().apply {
                    moveTo(12f * u, 3f * u); lineTo(19.5f * u, 6f * u); lineTo(19.5f * u, 11.5f * u)
                    cubicTo(19.5f * u, 16f * u, 16.5f * u, 19.5f * u, 12f * u, 21f * u)
                    cubicTo(7.5f * u, 19.5f * u, 4.5f * u, 16f * u, 4.5f * u, 11.5f * u); lineTo(4.5f * u, 6f * u); close()
                }
                drawPath(p, tint, style = st); path(8.5f to 12f, 11f to 14.5f, 15.5f to 9.5f)
            }
            Glyph.Terminal -> { rect(3f, 4.5f, 18f, 15f, 3f); path(7f to 9.5f, 10f to 12f, 7f to 14.5f); line(12.5f, 15f, 17f, 15f) }
            Glyph.Server -> { rect(3.5f, 4f, 17f, 7f, 2f); rect(3.5f, 13f, 17f, 7f, 2f)
                drawCircle(tint, 1.2f * u, o(7.5f, 7.5f)); drawCircle(tint, 1.2f * u, o(7.5f, 16.5f)); line(11f, 7.5f, 16.5f, 7.5f); line(11f, 16.5f, 16.5f, 16.5f) }
            Glyph.Dots -> for (x in listOf(6f, 12f, 18f)) drawCircle(tint, 1.7f * u, o(x, 12f))
            Glyph.Key -> { drawCircle(tint, 4f * u, o(8f, 12f), style = st); line(12f, 12f, 21f, 12f); line(18f, 12f, 18f, 15.5f); line(15f, 12f, 15f, 14.5f) }
            Glyph.Gear -> {
                drawCircle(tint, 3f * u, o(12f, 12f), style = st)
                for (i in 0 until 8) {
                    val a = Math.toRadians(i * 45.0)
                    val c = Math.cos(a).toFloat(); val s = Math.sin(a).toFloat()
                    line(12f + c * 6.5f, 12f + s * 6.5f, 12f + c * 9f, 12f + s * 9f)
                }
                drawCircle(tint, 6.5f * u, o(12f, 12f), style = st)
            }
            Glyph.Code -> { path(8f to 7f, 3f to 12f, 8f to 17f); path(16f to 7f, 21f to 12f, 16f to 17f); line(13.5f, 5f, 10.5f, 19f) }
            Glyph.Folder -> path(3f to 19f, 3f to 5.5f, 9.5f to 5.5f, 11.5f to 8f, 21f to 8f, 21f to 19f, close = true)
            Glyph.Pulse -> path(2.5f to 13f, 7f to 13f, 9.5f to 6f, 14f to 19f, 16.5f to 11f, 21.5f to 11f)
            Glyph.Tasks -> { for (y in listOf(6f, 12f, 18f)) { drawCircle(tint, 1.3f * u, o(5f, y)); line(9f, y, 20f, y) } }
            Glyph.Plus -> { line(12f, 5f, 12f, 19f); line(5f, 12f, 19f, 12f) }
            Glyph.Refresh -> {
                drawArc(tint, 40f, 288f, false, o(4.5f, 4.5f), Size(15f * u, 15f * u), style = st)
                path(19.6f to 3.8f, 19.6f to 8.6f, 14.8f to 8.6f)
            }
            Glyph.Info -> { drawCircle(tint, 9f * u, o(12f, 12f), style = st); line(12f, 11f, 12f, 16.5f); drawCircle(tint, 1.1f * u, o(12f, 7.6f)) }
            Glyph.Exit -> { path(14f to 5f, 19f to 5f, 19f to 19f, 14f to 19f); line(10f, 12f, 16.5f, 12f); path(13.5f to 9f, 16.5f to 12f, 13.5f to 15f) }
            Glyph.Help -> { drawCircle(tint, 9f * u, o(12f, 12f), style = st)
                val p = Path().apply { moveTo(9.3f * u, 9.5f * u); cubicTo(9.3f * u, 6.5f * u, 14.8f * u, 6.5f * u, 14.8f * u, 9.5f * u)
                    cubicTo(14.8f * u, 11.5f * u, 12f * u, 11.8f * u, 12f * u, 13.8f * u) }
                drawPath(p, tint, style = st); drawCircle(tint, 1.1f * u, o(12f, 17.2f)) }
        }
    }
}
