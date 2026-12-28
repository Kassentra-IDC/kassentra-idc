package com.kassentra.idc

import android.graphics.BitmapFactory
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.compose.ui.platform.LocalLifecycleOwner
import com.kassentra.idc.core.design.R
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

/** The "Watch the screen" button; the live view opens over everything and closes with Back. */
@Composable
fun ScreenWatchButton(deviceId: String, title: String, modifier: Modifier = Modifier, short: Boolean = false) {
    var open by remember { mutableStateOf(false) }
    Action(tr(if (short) R.string.screen_short else R.string.screen_watch), modifier) { open = true }
    if (open) ScreenViewer(deviceId, title) { open = false }
}

/** "Watch the screen": a full-screen live view of a machine's desktop. View only, nothing is sent to the machine. */
@Composable
fun ScreenViewer(deviceId: String, title: String, onClose: () -> Unit) {
    val lang = LocalAppLanguage.current; val palette = LocalPalette.current; val mono = LocalMonoSize.current
    val ui = LocalUiScale.current; val density = LocalDensity.current; val direction = LocalLayoutDirection.current
    Dialog(onDismissRequest = onClose, properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false)) {
        CompositionLocalProvider(LocalAppLanguage provides lang, LocalPalette provides palette, LocalMonoSize provides mono,
            LocalUiScale provides ui, LocalDensity provides density, LocalLayoutDirection provides direction) {
            ScreenViewerBody(deviceId, title, onClose)
        }
    }
}

@Composable
private fun ScreenViewerBody(deviceId: String, title: String, onClose: () -> Unit) {
    val context = LocalContext.current
    val p = LocalPalette.current
    val widthPx = with(LocalDensity.current) { LocalConfiguration.current.screenWidthDp.dp.roundToPx() }
    var frame by remember { mutableStateOf<ImageBitmap?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var fps by remember { mutableStateOf<Double?>(null) }
    var paused by remember { mutableStateOf(false) }
    var visible by remember { mutableStateOf(true) }
    var round by remember { mutableIntStateOf(0) }
    var scale by remember { mutableStateOf(1f) }
    var pan by remember { mutableStateOf(Offset.Zero) }

    // Only while the app is on screen: a phone in the pocket must not keep pulling frames.
    val owner = LocalLifecycleOwner.current
    DisposableEffect(owner) {
        val obs = LifecycleEventObserver { _, e ->
            if (e == Lifecycle.Event.ON_STOP) visible = false else if (e == Lifecycle.Event.ON_START) visible = true
        }
        owner.lifecycle.addObserver(obs)
        onDispose { owner.lifecycle.removeObserver(obs) }
    }

    LaunchedEffect(deviceId, paused, visible, round) {
        if (paused || !visible) return@LaunchedEffect
        error = null
        val arrivals = ArrayDeque<Long>()
        try {
            val os = ScreenCast.osOf(ShellChannel.run(context, deviceId, ScreenCast.PROBE + " 2>&1", max = 4096, timeoutSec = 10))
            val cmd = when (os) {
                ScreenCast.Os.Linux -> ScreenCast.linuxScript(ScreenCast.width(widthPx), 1000)
                ScreenCast.Os.Windows -> ScreenCast.windowsCommand(ScreenCast.width(widthPx), 1000)
                ScreenCast.Os.Unsupported -> { error = "os"; return@LaunchedEffect }
            }
            while (true) {
                var restart = false
                ShellChannel.stream(context, deviceId, cmd) { line ->
                    when (val l = ScreenCast.parse(line)) {
                        is ScreenCast.Line.Frame -> {
                            val bmp = withContext(Dispatchers.Default) {
                                runCatching {
                                    val bytes = java.util.Base64.getDecoder().decode(l.jpegBase64)
                                    BitmapFactory.decodeByteArray(bytes, 0, bytes.size)?.asImageBitmap()
                                }.getOrNull()
                            }
                            if (bmp != null) {
                                frame = bmp
                                arrivals.addLast(System.currentTimeMillis()); while (arrivals.size > 6) arrivals.removeFirst()
                                fps = ScreenCast.fps(arrivals.toList())
                            }
                        }
                        is ScreenCast.Line.Error -> if (l.code == "timeout") restart = true else error = l.code
                        null -> Unit
                    }
                }
                if (!restart || error != null) break
            }
            if (error == null && frame == null) error = "capture_failed"
        } catch (e: CancellationException) { throw e
        } catch (e: Exception) { error = "net:" + (e.message ?: e.javaClass.simpleName).take(120) }
    }

    Box(Modifier.fillMaxSize().background(p.console)) {
        val f = frame
        if (f != null) Image(f, null, Modifier.fillMaxSize()
            .pointerInput(Unit) {
                detectTransformGestures { _, move, zoom, _ ->
                    scale = (scale * zoom).coerceIn(1f, 6f)
                    pan = if (scale == 1f) Offset.Zero else pan + move
                }
            }
            .pointerInput(Unit) { detectTapGestures(onDoubleTap = { scale = 1f; pan = Offset.Zero }) }
            .graphicsLayer(scaleX = scale, scaleY = scale, translationX = pan.x, translationY = pan.y),
            contentScale = ContentScale.Fit)
        Column(Modifier.fillMaxWidth().background(p.surface.copy(alpha = .88f)).padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Txt(tr(R.string.screen_title, title), 16, bold = true, modifier = Modifier.weight(1f), maxLines = 1)
                Action(tr(if (paused) R.string.screen_resume else R.string.screen_pause)) { paused = !paused }
                Action(tr(R.string.screen_close)) { onClose() }
            }
            val e = error
            when {
                e != null -> {
                    Txt(screenError(e), 13, p.bad)
                    Action(tr(R.string.screen_retry)) { round++ }
                }
                paused -> Caption(tr(R.string.screen_paused))
                f == null -> Caption(tr(R.string.screen_waiting))
                else -> Caption(fps?.let { tr(R.string.screen_fps, String.format(java.util.Locale.ROOT, "%.1f", it)) + " · " + tr(R.string.screen_hint) }
                    ?: tr(R.string.screen_hint))
            }
        }
    }
}

@Composable
private fun screenError(code: String): String = when {
    code.startsWith("net:") -> tr(R.string.screen_err_connect, code.removePrefix("net:"))
    code == "os" -> tr(R.string.screen_err_os)
    code == "no_desktop" -> tr(R.string.screen_err_no_desktop)
    code == "no_tool" -> tr(R.string.screen_err_no_tool)
    code == "no_ffmpeg" -> tr(R.string.screen_err_no_ffmpeg)
    code == "windows_session" -> tr(R.string.screen_err_windows)
    else -> tr(R.string.screen_err_capture)
}
