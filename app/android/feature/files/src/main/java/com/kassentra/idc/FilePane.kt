package com.kassentra.idc

import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectVerticalDragGestures
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import com.kassentra.idc.core.design.R
import kotlinx.coroutines.launch
import kotlin.math.roundToInt

/**
 * C351: a file list with one scroll. [header] stays on top (path, Up, Home, the "more" panel, search);
 * [body] scrolls under it. A long list has a thumb on the right to drag through it and "To the top".
 */
@Composable
fun FilePane(modifier: Modifier, scroll: ScrollState, header: @Composable ColumnScope.() -> Unit, body: @Composable ColumnScope.() -> Unit) {
    val p = LocalPalette.current
    val scope = rememberCoroutineScope()
    val density = LocalDensity.current
    Column(modifier, verticalArrangement = Arrangement.spacedBy(10.dp)) {
        header()
        Box(Modifier.weight(1f).fillMaxWidth()) {
            var viewport by remember { mutableIntStateOf(0) }
            val long = scroll.maxValue > 0 && viewport > 0
            Column(
                Modifier.fillMaxSize().onSizeChanged { viewport = it.height }.verticalScroll(scroll)
                    .padding(end = if (long) Thumb.Track else 0.dp, bottom = if (long) 64.dp else 0.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp), content = body
            )
            if (long) {
                // A tiny viewport (tools panel open, huge font) can be shorter than the minimum thumb.
                val minThumb = minOf(with(density) { 48.dp.toPx() }, viewport.toFloat())
                val thumb = (viewport.toFloat() * viewport / (scroll.maxValue + viewport)).coerceIn(minThumb, viewport.toFloat())
                val track = (viewport - thumb).coerceAtLeast(1f)
                // The finger's place on the track is the place in the list: drag or tap anywhere on it.
                fun jump(y: Float) {
                    val target = ((y - thumb / 2) / track).coerceIn(0f, 1f) * scroll.maxValue
                    scroll.dispatchRawDelta(target - scroll.value)
                }
                Box(Modifier.align(Alignment.TopEnd).width(Thumb.Track).fillMaxHeight()
                    .pointerInput(scroll.maxValue, viewport) { detectTapGestures { jump(it.y) } }
                    .pointerInput(scroll.maxValue, viewport) {
                        detectVerticalDragGestures(onDragStart = { jump(it.y) }) { change, _ -> change.consume(); jump(change.position.y) }
                    }) {
                    val y = track * scroll.value / scroll.maxValue
                    Box(Modifier.align(Alignment.TopCenter).offset { IntOffset(0, y.roundToInt()) }
                        .width(6.dp).height(with(density) { thumb.toDp() })
                        .clip(RoundedCornerShape(3.dp)).background(p.muted.copy(alpha = .7f)))
                }
            }
            if (long && scroll.value > viewport) {
                Action(tr(R.string.file_action_to_top), Modifier.align(Alignment.BottomCenter).padding(bottom = 8.dp)) {
                    scope.launch { scroll.animateScrollTo(0) }
                }
            }
        }
    }
}

private object Thumb { val Track = 22.dp }
