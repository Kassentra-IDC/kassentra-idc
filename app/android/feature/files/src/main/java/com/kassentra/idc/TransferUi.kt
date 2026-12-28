package com.kassentra.idc

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.kassentra.idc.core.design.R
import kotlinx.coroutines.flow.collectLatest

/** Starts a transfer: asks for the notification permission once if needed, then hands the work to the service. */
@Composable
fun rememberTransferStarter(onError: (String) -> Unit): (TransferRequest) -> Unit {
    val c = LocalContext.current
    val busyMsg = tr(R.string.file_transfer_busy)
    var pending by remember { mutableStateOf<TransferRequest?>(null) }
    fun start(req: TransferRequest) {
        if (!TransferEngine.start(c.applicationContext, req)) onError(busyMsg)
    }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { _ ->
        pending?.let { start(it) }
        pending = null
    }
    return { req ->
        if (TransferHub.activeId != null) onError(busyMsg)
        else if (android.os.Build.VERSION.SDK_INT >= 33 &&
            c.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            pending = req
            ask.launch(android.Manifest.permission.POST_NOTIFICATIONS)
        } else start(req)
    }
}

@Composable
fun ScanProgress(label: String?, onCancel: () -> Unit) {
    if (label == null) return
    val p = LocalPalette.current
    Panel {
        Caption(label, p.info)
        Action(tr(R.string.common_action_cancel), Modifier.fillMaxWidth()) { onCancel() }
    }
}

/** Asks before a whole folder is transferred: size, counts, links and a warning for a large folder. */
@Composable
fun FolderConfirmDialog(download: Boolean, name: String, stats: FolderStats, onCancel: () -> Unit, onConfirm: () -> Unit) {
    val p = LocalPalette.current
    AppDialog(onDismissRequest = onCancel) {
        val shape = RoundedCornerShape(22.dp)
        Column(Modifier.fillMaxWidth().heightIn(max = 640.dp).clip(shape).background(p.surface).border(1.dp, p.line, shape).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Txt(tr(if (download) R.string.file_folder_download_title else R.string.file_folder_send_title), 18, display = true, bold = true)
            Ltr { Txt(name, 16, bold = true) }
            Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                val summary = if (stats.limited)
                    tr(R.string.file_folder_scan_summary_limited, stats.files, stats.folders, formatBytes(stats.bytes))
                else tr(R.string.file_folder_scan_summary, stats.files, stats.folders, formatBytes(stats.bytes))
                Txt(summary, 14)
                if (stats.links > 0) Txt(tr(R.string.file_folder_links, stats.links), 13, p.muted)
                if (FolderRules.isLarge(stats)) Txt(tr(R.string.file_folder_large), 14, p.warn)
                if (stats.limited) Txt(tr(R.string.file_folder_scan_limit, FolderRules.SCAN_LIMIT), 13, p.warn)
                Caption(tr(R.string.file_folder_deep_note, FolderRules.MAX_DEPTH), p.muted)
                Caption(tr(R.string.file_folder_conflict), p.muted)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action(tr(R.string.common_action_cancel), Modifier.weight(1f)) { onCancel() }
                Action(tr(if (download) R.string.file_action_download else R.string.file_action_send), Modifier.weight(1f), kind = Kind.Primary) { onConfirm() }
            }
        }
    }
}

/** Shows what was not transferred at the end of a transfer, or that it was cancelled or failed. */
@Composable
fun TransferOutcomeHost() {
    val outcome by TransferHub.outcome.collectAsState()
    val o = outcome ?: return
    if (o.failed.isEmpty() && o.skipped.isEmpty() && !o.canceled && o.error == null) return
    val p = LocalPalette.current
    AppDialog(onDismissRequest = { TransferHub.clearOutcome() }) {
        val shape = RoundedCornerShape(22.dp)
        Column(Modifier.fillMaxWidth().heightIn(max = 600.dp).clip(shape).background(p.surface).border(1.dp, p.line, shape).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Txt(tr(R.string.file_result_title), 18, display = true, bold = true)
            Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (o.canceled) Txt(tr(R.string.file_transfer_canceled), 14, p.warn)
                o.error?.let { Txt(it, 14, p.bad) }
                if (!o.canceled && o.error == null) {
                    Txt(tr(R.string.file_result_counts, o.doneFiles, o.totalFiles), 14, if (o.failed.isEmpty()) p.ok else p.warn)
                }
                if (o.failed.isNotEmpty()) {
                    Txt(tr(R.string.file_result_failed, o.failed.size), 14, p.bad, bold = true)
                    o.failed.forEach { item -> Ltr { Txt(item, 13, p.ink) } }
                }
                if (o.skipped.isNotEmpty()) {
                    Txt(tr(R.string.file_result_skipped, o.skipped.size), 14, p.warn, bold = true)
                    o.skipped.forEach { item -> Ltr { Txt(item, 13, p.ink) } }
                }
            }
            Action(tr(R.string.file_action_close), Modifier.fillMaxWidth(), kind = Kind.Primary) { TransferHub.clearOutcome() }
        }
    }
}
