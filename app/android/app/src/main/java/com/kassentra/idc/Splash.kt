package com.kassentra.idc

import android.graphics.ColorMatrix
import android.graphics.ColorMatrixColorFilter
import android.graphics.Paint
import android.graphics.PorterDuff
import android.graphics.PorterDuffXfermode
import android.graphics.SurfaceTexture
import android.media.MediaPlayer
import android.net.Uri
import android.util.Log
import android.view.Surface
import android.view.TextureView
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.viewinterop.AndroidView
import kotlinx.coroutines.delay

/** Brand splash (C180): the owner's 4-second logo film on its own background colour, once per cold start; a tap skips it. */
val SplashBg = Color(0xFF010B16)
private const val TAG = "IdcSplash"

@Composable
fun IdcSplash(onDone: () -> Unit) {
    val done by rememberUpdatedState(onDone)
    var started by remember { mutableStateOf(false) }
    var finished by remember { mutableStateOf(false) }
    fun finish(why: String) { if (!finished) { finished = true; Log.i(TAG, "done: $why"); done() } }
    // Safety net: the film is 4 s; if the decoder never shows a frame, leave after 1.5 s; never hold the app past 4.8 s.
    LaunchedEffect(started) { if (!started) { delay(1500); if (!started) finish("no frame") } else { delay(4300); finish("timeout") } }
    val player = remember { MediaPlayer() }
    Box(
        Modifier.fillMaxSize().background(SplashBg)
            .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null) { finish("tap") },
        contentAlignment = Alignment.Center,
    ) {
        AndroidView(
            modifier = Modifier.fillMaxWidth().aspectRatio(16f / 9f),
            factory = { ctx ->
                TextureView(ctx).apply {
                    isOpaque = false
                    // The film has a faint dark-blue glow that ends at the frame edges and shows as a band on a tall
                    // screen (owner C181). Its pixels never exceed R 6 / G 22 / B 42, while the logo is white or cyan,
                    // so: subtract the glow level per channel (clamps it to 0) and ADD the result onto the background.
                    setLayerPaint(Paint().apply {
                        colorFilter = ColorMatrixColorFilter(ColorMatrix(floatArrayOf(
                            1.05f, 0f, 0f, 0f, -5f,
                            0f, 1.15f, 0f, 0f, -23f,
                            0f, 0f, 1.12f, 0f, -45f,
                            0f, 0f, 0f, 1f, 0f,
                        )))
                        xfermode = PorterDuffXfermode(PorterDuff.Mode.ADD)
                    })
                    surfaceTextureListener = object : TextureView.SurfaceTextureListener {
                        override fun onSurfaceTextureAvailable(st: SurfaceTexture, w: Int, h: Int) {
                            try {
                                player.setSurface(Surface(st))
                                player.setDataSource(ctx, Uri.parse("android.resource://${ctx.packageName}/${com.kassentra.idc.app.R.raw.splash}"))
                                player.setVolume(0f, 0f)
                                player.setOnInfoListener { _, what, _ ->
                                    if (what == MediaPlayer.MEDIA_INFO_VIDEO_RENDERING_START) { started = true; Log.i(TAG, "first frame") }
                                    false
                                }
                                player.setOnCompletionListener { finish("end") }
                                player.setOnErrorListener { _, a, b -> finish("error $a/$b"); true }
                                player.setOnPreparedListener { it.start() }
                                player.prepareAsync()
                            } catch (e: Exception) { finish("open failed: ${e.javaClass.simpleName}") }
                        }
                        override fun onSurfaceTextureSizeChanged(st: SurfaceTexture, w: Int, h: Int) {}
                        override fun onSurfaceTextureDestroyed(st: SurfaceTexture): Boolean = true
                        override fun onSurfaceTextureUpdated(st: SurfaceTexture) {}
                    }
                }
            },
            onRelease = { runCatching { player.release() } },
        )
        // Cover the video until its first frame, so nothing flashes before the film.
        if (!started) Box(Modifier.fillMaxSize().background(SplashBg))
    }
}
