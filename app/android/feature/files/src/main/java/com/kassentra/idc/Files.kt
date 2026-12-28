package com.kassentra.idc

import androidx.compose.ui.semantics.semantics

import androidx.compose.ui.semantics.contentDescription

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import com.kassentra.idc.core.design.R
import com.kassentra.idc.reports.ErrorCapture
import com.kassentra.idc.reports.ReportKind
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

/**
 * Files of the selected machine over SFTP (A2): browse, open text in the editor, download to the phone,
 * upload from the phone, new folder, rename, delete (file or empty folder, two taps). Nothing is replaced silently.
 */
/** Files screen: the selected machine (SFTP) or this phone's storage, with sending between the two (C198). */
@Composable
fun Files(deviceId: String, modifier: Modifier = Modifier, onOpen: (String) -> Unit) {
    var phone by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(FilesNav.open) {
        when (FilesNav.open?.kind) {
            FilesOpenKind.PhoneDisk, FilesOpenKind.PhoneSaf -> phone = true
            FilesOpenKind.Machine -> phone = false
            null -> Unit
        }
    }
    Column(modifier, verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Segments(listOf(tr(R.string.file_tab_machine), tr(R.string.file_tab_phone)), if (phone) 1 else 0) { phone = it == 1 }
        // C351: one scroll for the whole list; the phone's files scroll the same way.
        if (phone) FilePane(Modifier.weight(1f), rememberScrollState(), header = {}) { PhoneFiles(deviceId) }
        else MachineFiles(deviceId, Modifier.weight(1f), onOpen)
        TransferOutcomeHost()
    }
}

private data class FolderPick(val path: String, val name: String, val stats: FolderStats)

private fun uriSource(c: Context, u: Uri): LocalSource {
    var name = "file"
    var size: Long? = null
    c.contentResolver.query(u, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { q ->
        if (q.moveToFirst()) {
            if (!q.isNull(0)) q.getString(0)?.let { name = it }
            if (!q.isNull(1)) size = q.getLong(1)
        }
    }
    return LocalSource.UriFile(u, name, size)
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun MachineFiles(deviceId: String, modifier: Modifier, onOpen: (String) -> Unit) {
    val c = LocalContext.current
    val p = LocalPalette.current
    val scope = rememberCoroutineScope()
    val nav = remember { c.getSharedPreferences("nav", android.content.Context.MODE_PRIVATE) }
    // The last folder of every machine is kept, also when Android closed the app meanwhile.
    var path by rememberSaveable(deviceId) { mutableStateOf(nav.getString("path:$deviceId", "") ?: "") }
    LaunchedEffect(deviceId, path) { nav.edit().putString("path:$deviceId", path).apply() }
    var entries by remember(deviceId) { mutableStateOf<List<RFile>?>(null) }
    var err by remember { mutableStateOf<String?>(null) }
    var note by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var hidden by rememberSaveable { mutableStateOf(false) }
    var reload by remember { mutableIntStateOf(0) }
    var picked by remember(path) { mutableStateOf<String?>(null) }
    // C400: several files are picked with checkboxes and copied or moved to another computer.
    var selecting by remember(deviceId) { mutableStateOf(false) }
    var chosen by remember(deviceId, path) { mutableStateOf(setOf<String>()) }
    var sendMove by remember { mutableStateOf<Boolean?>(null) }
    var newFolder by remember { mutableStateOf<String?>(null) }
    var props by remember { mutableStateOf<PropsTarget?>(null) }
    var scanLabel by remember { mutableStateOf<String?>(null) }
    var scanJob by remember { mutableStateOf<Job?>(null) }
    var folderPrompt by remember { mutableStateOf<FolderPick?>(null) }
    var pendingDownload by remember { mutableStateOf<FolderPick?>(null) }
    val search = rememberFolderSearch(deviceId to path)
    // A file found by the search: picked once its folder is listed.
    var pickAfter by remember { mutableStateOf<String?>(null) }
    val startTransfer = rememberTransferStarter { err = it }
    val transferOutcome by TransferHub.outcome.collectAsState()
    val transferRunning by TransferHub.running.collectAsState()
    LaunchedEffect(transferOutcome) { if (transferOutcome != null) reload++ }
    LaunchedEffect(FilesNav.open, deviceId) {
        val open = FilesNav.open
        if (open?.kind == FilesOpenKind.Machine && (open.deviceId == null || open.deviceId == deviceId)) {
            open.path?.let { path = it }
            FilesNav.open = null
        }
    }

    fun msg(e: Throwable) = RemoteFs.explain(e)
    fun run(label: String, block: suspend () -> Unit) {
        if (busy) return
        busy = true; err = null; note = label
        scope.launch {
            try { block(); reload++ } catch (e: Throwable) {
                if (e !is RemoteError && e !is ShellError) ErrorCapture.caught(ReportKind.Files, e)
                err = msg(e); note = null
            } finally { busy = false }
        }
    }

    LaunchedEffect(deviceId, path, reload) {
        try {
            if (path.isEmpty()) { path = RemoteFs.home(c, deviceId); return@LaunchedEffect }
            entries = RemoteFs.list(c, deviceId, path); err = null
        } catch (e: Throwable) {
            if (e !is RemoteError && e !is ShellError) ErrorCapture.caught(ReportKind.Files, e)
            err = msg(e); entries = entries ?: emptyList()
        }
    }

    // C354: the phone's Back goes one folder up while there is a folder above; at the top it leaves the tab.
    androidx.activity.compose.BackHandler(enabled = path.length > 1) {
        path = path.trimEnd('/').substringBeforeLast('/').ifEmpty { "/" }
    }

    var downloadFrom by remember { mutableStateOf<RFile?>(null) }
    val saveTo = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri: Uri? ->
        val f = downloadFrom ?: return@rememberLauncherForActivityResult
        downloadFrom = null
        if (uri != null) {
            err = null; note = null
            startTransfer(TransferOps.requestDownloadFile(c, deviceId, f.path, f.name, f.size, PhoneDest.UriDest(uri, f.name)))
            picked = null
        }
    }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        if (uris.isNotEmpty()) {
            err = null; note = null
            startTransfer(TransferOps.requestSendFiles(c, deviceId, path, uris.map { uriSource(c, it) }))
            picked = null
        }
    }
    val pickDest = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri: Uri? ->
        val data = pendingDownload
        pendingDownload = null
        if (uri != null && data != null) {
            runCatching { PhoneFs.add(c, uri) }
            val rootId = DocumentsContract.getTreeDocumentId(uri)
            err = null; note = null
            startTransfer(TransferOps.requestDownloadFolder(c, deviceId, data.path, data.name, PhoneDest.Saf(uri, rootId), data.stats))
        }
    }
    fun startFolderScan() {
        if (busy || scanLabel != null || TransferHub.activeId != null) return
        val srcPath = path
        val srcName = srcPath.substringAfterLast('/').ifBlank { "root" }
        err = null; note = null
        scanLabel = str(R.string.file_folder_scanning)
        scanJob = scope.launch {
            try {
                val stats = scanRemoteFolder(c, deviceId, srcPath)
                folderPrompt = FolderPick(srcPath, srcName, stats)
            } catch (e: CancellationException) {
                // stopped by the owner: nothing more to do
            } catch (e: Throwable) {
                if (e !is RemoteError && e !is ShellError) ErrorCapture.caught(ReportKind.Files, e)
                err = msg(e)
            } finally { scanLabel = null; scanJob = null }
        }
    }

    SideEffect { if (path.isNotEmpty()) FilesBridge.machine = deviceId to path }
    val phoneDir = FilesBridge.phone
    val phoneFolder = FilesBridge.phoneDir
    // Path as tappable segments.
    val parts = path.split('/').filter { it.isNotEmpty() }
    var tools by rememberSaveable { mutableStateOf(false) }
    val listScroll = remember(path) { ScrollState(0) }
    FilePane(modifier, listScroll, header = {
        // The path of the machine stays left to right, whatever the language of the interface.
        // C354: one line: up, the path, refresh, home and the menu of rarer actions.
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            IconTap(Glyph.Back, tr(R.string.file_action_up), enabled = path != "/" && path.isNotEmpty()) { path = path.substringBeforeLast('/').ifEmpty { "/" } }
            Ltr {
                Row(Modifier.weight(1f).horizontalScroll(rememberScrollState(), reverseScrolling = true), verticalAlignment = Alignment.CenterVertically) {
                    Crumb("/") { path = "/" }
                    parts.forEachIndexed { i, s ->
                        Txt("›", 14, p.muted); Crumb(s, last = i == parts.lastIndex) { path = "/" + parts.take(i + 1).joinToString("/") }
                    }
                }
            }
            IconTap(Glyph.Refresh, tr(R.string.common_action_refresh)) { reload++ }
            IconTap(Glyph.Home, tr(R.string.file_action_home)) { path = "" }
            IconTap(Glyph.Dots, tr(R.string.file_action_more), selected = tools) { tools = !tools }
        }
        // C351: the rarer actions wait behind "More", so the list keeps most of the screen.
        if (tools) Panel {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action(tr(R.string.file_action_upload_here), Modifier.weight(1f), icon = Glyph.Plus, enabled = !busy && path.isNotEmpty() && transferRunning == null) { tools = false; pick.launch(arrayOf("*/*")) }
                Action(tr(R.string.file_action_new_folder), Modifier.weight(1f), enabled = !busy && path.isNotEmpty()) { tools = false; newFolder = "" }
            }
            Action(tr(R.string.file_action_download_folder), Modifier.fillMaxWidth(),
                enabled = !busy && path.isNotEmpty() && scanLabel == null && transferRunning == null) { tools = false; startFolderScan() }
            // Long labels of some languages take two lines: both buttons keep one height.
            Row(Modifier.height(IntrinsicSize.Min), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action(if (selecting) tr(R.string.file_action_select_done) else tr(R.string.file_action_select), Modifier.weight(1f).fillMaxHeight(),
                    selected = selecting, enabled = path.isNotEmpty()) { tools = false; selecting = !selecting; chosen = emptySet(); picked = null }
                Action(if (hidden) tr(R.string.file_action_hide_system) else tr(R.string.file_action_show_hidden), Modifier.weight(1f).fillMaxHeight(), selected = hidden) { hidden = !hidden }
            }
        }
        if (entries != null) FolderSearchBar(search, path.takeIf { it.isNotEmpty() }, hidden,
            list = { k -> RemoteFs.list(c, deviceId, k).map { SearchWalk.Node(it.path, it.name, it.dir, it.link) } },
            onOpen = { h ->
                if (h.node.dir) path = h.node.key
                else { h.chain.lastOrNull()?.let { path = it.key }; pickAfter = h.node.key }
            })
    }) {
        newFolder?.let { nf ->
            Panel {
                Field(nf, { newFolder = it.take(120) }, tr(R.string.file_field_new_folder_name), singleLine = true, ltr = true)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Action(tr(R.string.common_action_cancel), Modifier.weight(1f)) { newFolder = null }
                    Action(tr(R.string.file_action_create), Modifier.weight(1f), kind = Kind.Primary, enabled = nf.isNotBlank() && '/' !in nf) {
                        val name = nf.trim(); newFolder = null
                        run(str(R.string.file_note_creating_folder)) { RemoteFs.mkdir(c, deviceId, child(path, name)); note = str(R.string.file_note_folder_created, name) }
                    }
                }
            }
        }
        ScanProgress(scanLabel) { scanJob?.cancel() }
        folderPrompt?.let { fp ->
            FolderConfirmDialog(download = true, name = fp.name, stats = fp.stats,
                onCancel = { folderPrompt = null },
                onConfirm = {
                    folderPrompt = null; pendingDownload = fp; pickDest.launch(null)
                })
        }
        props?.let { target -> FilePropsDialog(target) { props = null } }
        err?.let { Panel { Txt(it, 14, p.bad) } }
        note?.let { Caption(if (busy) "$it" else it, if (busy) p.info else p.ok) }
        if (selecting) Panel {
            Caption(tr(R.string.file_selected_count, chosen.size))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action(tr(R.string.file_action_copy_to), Modifier.weight(1f), enabled = chosen.isNotEmpty() && transferRunning == null) { sendMove = false }
                Action(tr(R.string.file_action_move_to), Modifier.weight(1f), enabled = chosen.isNotEmpty() && transferRunning == null) { sendMove = true }
            }
            Action(tr(R.string.common_action_cancel), Modifier.fillMaxWidth()) { selecting = false; chosen = emptySet() }
        }
        sendMove?.let { move ->
            MachineTargetDialog(deviceId, move, chosen.size, initial = { id -> nav.getString("path:$id", "") ?: "" },
                onCancel = { sendMove = null }) { to, toName, dir ->
                sendMove = null
                val files = entries.orEmpty().filter { it.path in chosen }
                err = null; note = null
                startTransfer(TransferOps.requestMachineCopy(c, deviceId, files, to, toName, dir, move))
                selecting = false; chosen = emptySet()
            }
        }

        val list = entries
        if (list == null) Caption(tr(R.string.common_state_loading)) else {
            LaunchedEffect(list, pickAfter) { pickAfter?.let { k -> if (list.any { it.path == k }) { picked = k; pickAfter = null } } }
            val shown = list.filter { (hidden || !it.name.startsWith('.')) && search.matches(it.name) }
            val shownText = trPlural(R.plurals.file_items_count, shown.size, shown.size)
            val dotCount = if (hidden) 0 else list.count { it.name.startsWith('.') }
            val hiddenText = if (dotCount > 0) tr(R.string.file_items_hidden, dotCount) else null
            Caption(if (hiddenText != null) tr(R.string.file_meta_pair, shownText, hiddenText) else shownText, p.muted)
            if (shown.isEmpty()) Caption(if (search.query.isBlank()) tr(R.string.file_folder_empty) else tr(R.string.file_search_here_none))
            val shape = RoundedCornerShape(p.round.dp)
            if (shown.isNotEmpty()) Column(Modifier.fillMaxWidth().clip(shape).background(p.surface).border(1.dp, p.line, shape)) {
            shown.take(500).forEachIndexed { i, f ->
                if (i > 0) Box(Modifier.fillMaxWidth().height(1.dp).background(p.line))
                Row(Modifier.fillMaxWidth().combinedClickable(role = Role.Button,
                        onClick = {
                            if (f.dir) path = f.path
                            else if (selecting) chosen = if (f.path in chosen) chosen - f.path else chosen + f.path
                            else picked = if (picked == f.path) null else f.path
                        },
                        onLongClick = { props = PropsTarget.Remote(deviceId, f.path, f.name) })
                    .padding(horizontal = 14.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                    if (selecting && !f.dir && !f.link) { CheckMark(f.path in chosen); Spacer(Modifier.width(10.dp)) }
                    Box(Modifier.size(36.dp).clip(RoundedCornerShape(10.dp)).background(if (f.dir) p.accentSoft else p.raised), contentAlignment = Alignment.Center) {
                        Icon(if (f.dir) Glyph.Folder else Glyph.Code, if (f.dir) p.accent else p.muted, 18.dp)
                    }
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Ltr { Txt(f.name + if (f.link) " ↗" else "", 15, bold = f.dir, maxLines = 1) }
                        Caption(if (f.dir) tr(R.string.file_meta_pair, tr(R.string.file_kind_folder), date(f.mtime))
                                else tr(R.string.file_meta_pair, bytes(f.size), date(f.mtime)))
                    }
                    if (f.dir) Icon(Glyph.Chevron, p.muted, 16.dp)
                }
                if (picked == f.path && !selecting) FileActions(f, busy,
                    open = { onOpen(f.path) },
                    download = { downloadFrom = f; saveTo.launch(f.name) },
                    phoneName = FilesBridge.phoneName(),
                    toPhone = {
                        val dest: PhoneDest? = phoneFolder?.let { PhoneDest.Disk(it) }
                            ?: phoneDir?.let { (tree, dir, _) -> PhoneDest.Saf(tree, dir) }
                        if (dest != null) {
                            err = null; note = null
                            startTransfer(TransferOps.requestDownloadFile(c, deviceId, f.path, f.name, f.size, dest))
                            picked = null
                        }
                    },
                    rename = { nn -> run(str(R.string.file_note_renaming)) { RemoteFs.rename(c, deviceId, f.path, child(path, nn)); note = str(R.string.file_note_renamed_to, nn); picked = null } },
                    delete = { run(str(R.string.file_note_deleting)) { RemoteFs.delete(c, deviceId, f); note = str(R.string.file_note_deleted, f.name); picked = null } },
                    properties = { props = PropsTarget.Remote(deviceId, f.path, f.name) })
            }
            }
            if (shown.size > 500) Caption(tr(R.string.file_list_truncated))
        }
    }
}

/** Size in the language of the interface: the number is written as the language writes it, the unit is a resource. */
@Composable
private fun bytes(v: Long): String {
    val u = listOf(R.string.file_size_b, R.string.file_size_kb, R.string.file_size_mb, R.string.file_size_gb, R.string.file_size_tb)
    var x = v.toDouble(); var i = 0
    while (x >= 1024 && i < u.lastIndex) { x /= 1024; i++ }
    return if (i == 0) tr(u[0], v) else tr(u[i], num(x))
}

/** A number as the language of the interface writes it. */
private fun num(x: Double): String = String.format(L10n.current().locale, if (x < 10) "%.1f" else "%.0f", x)
private fun child(dir: String, name: String) = if (dir.endsWith('/')) dir + name else "$dir/$name"
private fun date(sec: Long) = if (sec <= 0) "—" else L10n.dateTime(sec * 1000)

@Composable
private fun Crumb(label: String, last: Boolean = false, onClick: () -> Unit) {
    val p = LocalPalette.current
    Box(Modifier.clip(RoundedCornerShape(8.dp)).clickable(onClick = onClick).padding(horizontal = 6.dp, vertical = 8.dp)) {
        Txt(label, 14, if (last) p.ink else p.accent, bold = last, maxLines = 1)
    }
}

@Composable
private fun FileActions(f: RFile, busy: Boolean, open: () -> Unit, download: () -> Unit, phoneName: String?, toPhone: () -> Unit, rename: (String) -> Unit, delete: () -> Unit, properties: () -> Unit) {
    val p = LocalPalette.current
    var renaming by remember { mutableStateOf<String?>(null) }
    var confirm by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxWidth().background(p.raised).padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        val r = renaming
        if (r != null) {
            Field(r, { renaming = it.take(200) }, tr(R.string.file_field_new_name), singleLine = true, ltr = true)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action(tr(R.string.common_action_cancel), Modifier.weight(1f)) { renaming = null }
                Action(tr(R.string.common_action_save), Modifier.weight(1f), kind = Kind.Primary, enabled = !busy && r.isNotBlank() && '/' !in r && r != f.name) { rename(r.trim()); renaming = null }
            }
        } else {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action(tr(R.string.common_action_open), Modifier.weight(1f), kind = Kind.Primary, enabled = !busy && f.size <= RemoteFs.EDIT_LIMIT) { open() }
                Action(tr(R.string.file_action_download), Modifier.weight(1f), enabled = !busy) { download() }
            }
            // Any text file and any code opens in the editor; a binary file is told by its content.
            Caption(tr(R.string.file_card_open_hint))
            // A phone folder is open on the other tab: download straight into it, no picker.
            if (phoneName != null) Action(tr(R.string.file_action_to_phone_folder, phoneName), Modifier.fillMaxWidth(), enabled = !busy) { toPhone() }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action(tr(R.string.common_action_rename), Modifier.weight(1f), enabled = !busy) { renaming = f.name }
                Action(if (confirm) tr(R.string.common_action_really_delete) else tr(R.string.common_action_delete), Modifier.weight(1f), kind = Kind.Danger, enabled = !busy) {
                    if (confirm) delete() else confirm = true
                }
            }
            Action(tr(R.string.file_action_properties), Modifier.fillMaxWidth()) { properties() }
            if (f.size > RemoteFs.EDIT_LIMIT) Caption(tr(R.string.file_too_big_for_editor))
        }
    }
}

/** C354: a square 44 dp icon button with its name for TalkBack. */
@androidx.compose.runtime.Composable
private fun IconTap(icon: Glyph, label: String, enabled: Boolean = true, selected: Boolean = false, onClick: () -> Unit) {
    val p = LocalPalette.current
    androidx.compose.foundation.layout.Box(Modifier.size(44.dp).clip(androidx.compose.foundation.shape.RoundedCornerShape(12.dp))
        .then(if (selected) Modifier.background(p.accentSoft) else Modifier)
        .clickable(enabled = enabled, role = androidx.compose.ui.semantics.Role.Button, onClickLabel = label, onClick = onClick)
        .semantics { contentDescription = label }, contentAlignment = Alignment.Center) {
        Icon(icon, if (!enabled) p.muted.copy(alpha = .5f) else if (selected) p.accent else p.ink, 20.dp)
    }
}

@Composable
private fun CheckMark(on: Boolean) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(6.dp)
    Box(Modifier.size(22.dp).clip(shape).background(if (on) p.accent else p.surface).border(2.dp, if (on) p.accent else p.muted, shape),
        contentAlignment = Alignment.Center) { if (on) Txt("✓", 14, p.surface, bold = true) }
}

/** C400: where the picked files go: another computer with an SSH profile, and a folder there. */
@Composable
private fun MachineTargetDialog(from: String, move: Boolean, count: Int, initial: (String) -> String, onCancel: () -> Unit,
                                onStart: (String, String, String) -> Unit) {
    val c = LocalContext.current
    val p = LocalPalette.current
    val machines by remember { KassentraData.devices(c) }.collectAsState(initial = emptyList())
    val others = machines.filter { it.id != from && (it.lanHost.isNotBlank() || it.tailscaleHost.isNotBlank()) }
    var to by remember { mutableStateOf<Device?>(null) }
    var dir by remember { mutableStateOf("") }
    AppDialog(onDismissRequest = onCancel) {
        val shape = RoundedCornerShape(22.dp)
        Column(Modifier.fillMaxWidth().clip(shape).background(p.surface).border(1.dp, p.line, shape).padding(16.dp)
            .verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Txt(tr(if (move) R.string.file_machine_move_title else R.string.file_machine_copy_title, count), 18, display = true, bold = true)
            if (others.isEmpty()) Caption(tr(R.string.file_machine_none))
            others.forEach { d -> Action(d.name, Modifier.fillMaxWidth(), selected = to?.id == d.id) { to = d; dir = initial(d.id) } }
            to?.let { d ->
                Field(dir, { dir = it.take(500) }, tr(R.string.file_machine_folder, d.name), singleLine = true,
                    hint = tr(R.string.file_machine_folder_hint), ltr = true)
            }
            Caption(tr(if (move) R.string.file_machine_move_note else R.string.file_machine_copy_note))
            Action(tr(if (move) R.string.file_action_start_move else R.string.file_action_start_copy), Modifier.fillMaxWidth(),
                kind = Kind.Primary, enabled = to != null) { to?.let { onStart(it.id, it.name, dir) } }
            Action(tr(R.string.common_action_cancel), Modifier.fillMaxWidth()) { onCancel() }
        }
    }
}
