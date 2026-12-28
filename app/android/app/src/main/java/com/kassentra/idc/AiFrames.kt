package com.kassentra.idc

import android.graphics.BitmapFactory
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.kassentra.idc.core.design.R
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * C326: the images the AI looked at during its accesses (kept by the device service for 7 days),
 * shown one by one with their time and tool. Read over the machine's SSH profile.
 */
private const val LIST = """D="${'$'}{XDG_STATE_HOME:-${'$'}HOME/.local/state}/kassentra-idc/device/recordings"; ls -1 "${'$'}D"/*/* 2>/dev/null | sort | tail -n 120"""

private val FRAME = Regex("""/recordings/\d+/(\d{13})-([a-z_]+)\.(jpg|png)$""")

@Composable
fun AiFramesButton(device: Device) {
    var open by remember(device.id) { mutableStateOf(false) }
    Action(tr(R.string.idc_frames_open), Modifier.fillMaxWidth()) { open = true }
    if (open) AiFramesDialog(device) { open = false }
}

@Composable
private fun AiFramesDialog(device: Device, onClose: () -> Unit) {
    val c = LocalContext.current
    val p = LocalPalette.current
    var paths by remember { mutableStateOf<List<String>?>(null) }
    var err by remember { mutableStateOf<String?>(null) }
    var index by remember { mutableIntStateOf(0) }
    var image by remember { mutableStateOf<ImageBitmap?>(null) }
    LaunchedEffect(device.id) {
        runCatching { ShellChannel.run(c, device.id, LIST, max = 64 * 1024, timeoutSec = 20) }
            .onSuccess { out -> paths = out.lines().map { it.trim() }.filter { FRAME.containsMatchIn(it) }; index = (paths!!.size - 1).coerceAtLeast(0) }
            .onFailure { err = it.message ?: it.javaClass.simpleName }
    }
    val list = paths
    LaunchedEffect(list, index) {
        image = null
        val path = list?.getOrNull(index) ?: return@LaunchedEffect
        // The path came from the listing above and matches FRAME, so it has no quotes or spaces.
        val b64 = runCatching { ShellChannel.run(c, device.id, "base64 -w0 '$path'", max = 4 * 1024 * 1024, timeoutSec = 30) }.getOrNull()
        image = withContext(Dispatchers.Default) {
            b64?.let { runCatching { android.util.Base64.decode(it.trim(), android.util.Base64.DEFAULT) }.getOrNull() }
                ?.let { BitmapFactory.decodeByteArray(it, 0, it.size)?.asImageBitmap() }
        }
    }
    AppDialog(onDismissRequest = onClose, wide = true) {
        val shape = RoundedCornerShape(22.dp)
        Column(Modifier.fillMaxSize().padding(12.dp).clip(shape).background(p.surface).border(1.dp, p.line, shape).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Txt(tr(R.string.idc_frames_title, device.name), 18, display = true, bold = true)
            Caption(tr(R.string.idc_frames_note))
            when {
                err != null -> Txt(tr(R.string.idc_journal_restore_failed, err!!), 13, p.bad)
                list == null -> Caption(tr(R.string.common_state_loading))
                list.isEmpty() -> Caption(tr(R.string.idc_frames_empty))
                else -> {
                    val m = FRAME.find(list[index])
                    Caption(tr(R.string.idc_frames_caption, index + 1, list.size,
                        m?.groupValues?.get(1)?.toLongOrNull()?.let { L10n.dateTime(it) } ?: "", m?.groupValues?.get(2) ?: ""))
                    Box(Modifier.fillMaxWidth().weight(1f)) {
                        image?.let { Image(it, null, Modifier.fillMaxSize(), contentScale = ContentScale.Fit) }
                            ?: Caption(tr(R.string.common_state_loading))
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Action(tr(R.string.idc_frames_prev), Modifier.weight(1f), enabled = index > 0) { index-- }
                        Action(tr(R.string.idc_frames_next), Modifier.weight(1f), enabled = index < list.size - 1) { index++ }
                    }
                }
            }
            Action(tr(R.string.common_action_close), Modifier.fillMaxWidth()) { onClose() }
        }
    }
}
