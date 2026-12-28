package com.kassentra.idc

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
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
import com.kassentra.idc.reports.ErrorCapture
import com.kassentra.idc.reports.ReportKind
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.io.File

enum class PropsKind { File, Folder, Link, Other }

/** What the Properties dialog describes: an item on the computer, in phone storage or in a system folder. */
sealed class PropsTarget {
    data class Remote(val deviceId: String, val path: String, val name: String) : PropsTarget()
    data class Disk(val file: File) : PropsTarget()
    data class Saf(val tree: Uri, val id: String, val name: String, val size: Long, val mtime: Long, val dir: Boolean) : PropsTarget()
}

data class FileProps(
    val name: String,
    val path: String,
    val kind: PropsKind,
    val size: Long,
    val mtime: Long,
    val atime: Long?,
    val permsRwx: String?,
    val permsOctal: String?,
    val owner: String?,
    val group: String?,
    val linkTarget: String?,
    val hidden: Boolean,
)

suspend fun loadBaseProps(c: Context, target: PropsTarget): FileProps = when (target) {
    is PropsTarget.Remote -> {
        val info = RemoteFs.info(c, target.deviceId, target.path)
        val kind = when {
            info.link -> PropsKind.Link
            info.dir -> PropsKind.Folder
            else -> PropsKind.File
        }
        FileProps(
            name = info.name,
            path = info.path,
            kind = kind,
            size = info.size,
            mtime = info.mtime,
            atime = info.atime,
            permsRwx = FilePerms.rwx(info.perms),
            permsOctal = FilePerms.octal(info.perms),
            owner = info.owner,
            group = info.group,
            linkTarget = info.linkTarget,
            hidden = info.name.startsWith("."),
        )
    }
    is PropsTarget.Disk -> withContext(Dispatchers.IO) {
        val f = target.file
        val st = runCatching { android.system.Os.lstat(f.path) }.getOrNull()
        val mode = st?.st_mode ?: 0
        val hasStat = st != null
        val link = if (hasStat) (mode and 0xF000) == 0xA000 else isSymlinkLocal(f)
        val kind = when {
            link -> PropsKind.Link
            hasStat && (mode and 0xF000) == 0x4000 -> PropsKind.Folder
            hasStat && (mode and 0xF000) == 0x8000 -> PropsKind.File
            !link && f.isDirectory -> PropsKind.Folder
            !link && f.isFile -> PropsKind.File
            else -> PropsKind.Other
        }
        val perms = if (hasStat) (mode and 0x1FF) else null
        val linkTarget = if (link) runCatching { android.system.Os.readlink(f.path) }.getOrNull()
            ?: runCatching { java.nio.file.Files.readSymbolicLink(f.toPath()).toString() }.getOrNull() else null
        val size = (st?.st_size ?: f.length()).coerceAtLeast(0)
        val mtime = st?.st_mtime?.takeIf { it > 0 }?.times(1000) ?: f.lastModified()
        val atime = st?.st_atime?.takeIf { it > 0 }?.times(1000)
        FileProps(
            name = f.name,
            path = f.absolutePath,
            kind = kind,
            size = size,
            mtime = mtime,
            atime = atime,
            permsRwx = perms?.let { FilePerms.rwx(it) },
            permsOctal = perms?.let { FilePerms.octal(it) },
            owner = null,
            group = null,
            linkTarget = linkTarget,
            hidden = f.name.startsWith("."),
        )
    }
    is PropsTarget.Saf -> FileProps(
        name = target.name,
        path = PhoneFs.uri(target.tree, target.id).toString(),
        kind = if (target.dir) PropsKind.Folder else PropsKind.File,
        size = target.size,
        mtime = target.mtime,
        atime = null,
        permsRwx = null,
        permsOctal = null,
        owner = null,
        group = null,
        linkTarget = null,
        hidden = target.name.startsWith("."),
    )
}

suspend fun countFolderProps(
    c: Context, target: PropsTarget,
    onProgress: (FolderStats) -> Unit = {},
    cancelled: () -> Boolean = { false },
): FolderStats = when (target) {
    is PropsTarget.Remote -> scanFolder(
        target.path,
        { p -> remoteEntries(c, target.deviceId, p) },
        cancelled = cancelled, onProgress = onProgress,
    )
    is PropsTarget.Disk -> scanFolder(
        target.file.absolutePath,
        { p -> diskEntries(File(p)) },
        cancelled = cancelled, onProgress = onProgress,
    )
    is PropsTarget.Saf -> scanFolder(
        target.id,
        { id -> safEntries(c, target.tree, id) },
        cancelled = cancelled, onProgress = onProgress,
    )
}

@Composable
fun FilePropsDialog(target: PropsTarget, onClose: () -> Unit) {
    val c = LocalContext.current
    val p = LocalPalette.current
    var base by remember(target) { mutableStateOf<FileProps?>(null) }
    var stats by remember(target) { mutableStateOf<FolderStats?>(null) }
    var counting by remember(target) { mutableStateOf(false) }
    var error by remember(target) { mutableStateOf<String?>(null) }
    var copied by remember(target) { mutableStateOf(false) }
    val stop = remember(target) { java.util.concurrent.atomic.AtomicBoolean(false) }

    LaunchedEffect(target) {
        try {
            val b = loadBaseProps(c, target)
            base = b
            if (b.kind == PropsKind.Folder) {
                counting = true
                val counted = countFolderProps(c, target, onProgress = { stats = it }, cancelled = { stop.get() })
                stats = counted
                counting = false
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            if (e !is RemoteError && e !is ShellError) ErrorCapture.caught(ReportKind.Files, e)
            error = transferError(e)
            counting = false
        }
    }
    LaunchedEffect(copied) { if (copied) { delay(2000); copied = false } }

    AppDialog(onDismissRequest = onClose) {
        val shape = RoundedCornerShape(22.dp)
        Column(Modifier.fillMaxWidth().heightIn(max = 640.dp).clip(shape).background(p.surface).border(1.dp, p.line, shape).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Txt(tr(R.string.file_props_title), 18, display = true, bold = true)
            Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                val failure = error
                if (failure != null) Txt(tr(R.string.file_props_error, failure), 14, p.bad)
                val b = base
                if (b == null && failure == null) Caption(tr(R.string.common_state_loading))
                if (b != null) {
                    PropRow(tr(R.string.file_props_name), b.name, ltr = true)
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Caption(tr(R.string.file_props_path))
                        Ltr { Txt(b.path, 14, p.ink) }
                        Action(if (copied) tr(R.string.common_action_copied) else tr(R.string.common_action_copy)) {
                            val cm = c.getSystemService(ClipboardManager::class.java)
                            cm.setPrimaryClip(ClipData.newPlainText("path", b.path))
                            copied = true
                        }
                    }
                    PropRow(tr(R.string.file_props_type), typeText(b.kind))
                    when (b.kind) {
                        PropsKind.File -> PropRow(tr(R.string.file_props_size), formatBytes(b.size))
                        PropsKind.Folder -> {
                            val st = stats
                            if (counting) {
                                Caption(tr(R.string.file_props_counting), p.info)
                                if (st != null) {
                                    Caption(tr(R.string.file_props_folder_value, formatBytes(st.bytes), st.files, st.folders), p.muted)
                                }
                                Action(tr(R.string.file_props_stop_count), Modifier.fillMaxWidth()) { stop.set(true) }
                            } else if (st != null) {
                                PropRow(tr(R.string.file_props_size),
                                    tr(R.string.file_props_folder_value, formatBytes(st.bytes), st.files, st.folders))
                                if (st.stopped) Caption(tr(R.string.file_props_count_stopped), p.warn)
                                if (st.limited) Caption(tr(R.string.file_props_count_limited), p.warn)
                            }
                        }
                        PropsKind.Link, PropsKind.Other -> Unit
                    }
                    PropRow(tr(R.string.file_props_modified), if (b.mtime > 0) L10n.dateTime(b.mtime) else "—")
                    PropRow(tr(R.string.file_props_accessed), b.atime?.takeIf { it > 0 }?.let { L10n.dateTime(it) } ?: "—")
                    val perms = if (b.permsRwx != null && b.permsOctal != null) tr(R.string.file_meta_pair, b.permsRwx, b.permsOctal)
                        else tr(R.string.file_props_not_available)
                    PropRow(tr(R.string.file_props_permissions), perms, ltr = true)
                    b.owner?.let { PropRow(tr(R.string.file_props_owner), it) }
                    b.group?.let { PropRow(tr(R.string.file_props_group), it) }
                    b.linkTarget?.let { PropRow(tr(R.string.file_props_link_target), it, ltr = true) }
                    PropRow(tr(R.string.file_props_hidden), tr(if (b.hidden) R.string.file_props_hidden_yes else R.string.file_props_hidden_no))
                }
            }
            Action(tr(R.string.file_action_close), Modifier.fillMaxWidth(), kind = Kind.Primary) { onClose() }
        }
    }
}

@Composable
private fun typeText(kind: PropsKind): String = tr(when (kind) {
    PropsKind.File -> R.string.file_props_kind_file
    PropsKind.Folder -> R.string.file_kind_folder
    PropsKind.Link -> R.string.file_props_kind_link
    PropsKind.Other -> R.string.file_props_kind_other
})

@Composable
private fun PropRow(label: String, value: String, ltr: Boolean = false) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Caption(label)
        if (ltr) Ltr { Txt(value, 14) } else Txt(value, 14)
    }
}
