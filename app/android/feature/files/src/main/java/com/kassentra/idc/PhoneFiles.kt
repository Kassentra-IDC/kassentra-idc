package com.kassentra.idc

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import android.webkit.MimeTypeMap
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
import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.verticalScroll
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
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Where each side of the Files screen currently is, so a file can be sent straight to the other side. */
object FilesBridge {
    @Volatile var machine: Pair<String, String>? = null      // deviceId to folder path
    @Volatile var phone: Triple<Uri, String, String>? = null  // tree, folder document id, folder name
    @Volatile var phoneDir: java.io.File? = null              // folder in full phone storage (when access is granted)
    fun phoneName(): String? = phoneDir?.let { if (it == PhoneDisk.root) str(R.string.file_phone_storage) else it.name } ?: phone?.third
}

/** Full phone storage after the owner's one-time "All files access" (Android 11+) or storage permission (Android 10). */
object PhoneDisk {
    val root: java.io.File get() = android.os.Environment.getExternalStorageDirectory()
    fun granted(c: Context): Boolean = if (android.os.Build.VERSION.SDK_INT >= 30) android.os.Environment.isExternalStorageManager()
        else c.checkSelfPermission(android.Manifest.permission.WRITE_EXTERNAL_STORAGE) == android.content.pm.PackageManager.PERMISSION_GRANTED
    /** A free name in [dir]: "a.txt", then "a (2).txt", "a (3).txt"… — nothing is overwritten. */
    fun free(dir: java.io.File, name: String): java.io.File {
        var f = java.io.File(dir, name); var n = 2
        while (f.exists()) { f = java.io.File(dir, FileNames.numbered(name, n)); n++ }
        return f
    }
}

data class PFile(val id: String, val name: String, val mime: String, val size: Long, val mtime: Long) {
    val dir get() = mime == Document.MIME_TYPE_DIR
}

/**
 * Phone storage through the Storage Access Framework: the owner grants one or more folders once (kept across restarts);
 * the app sees nothing else on the phone. No extra permissions, no "all files" access.
 */
object PhoneFs {
    private fun sp(c: Context) = c.getSharedPreferences("phone_files", Context.MODE_PRIVATE)
    fun roots(c: Context): List<Uri> {
        val granted = c.contentResolver.persistedUriPermissions.filter { it.isReadPermission }.map { it.uri.toString() }.toSet()
        return (sp(c).getString("roots", "") ?: "").split('\n').filter { it.isNotEmpty() && it in granted }.map(Uri::parse)
    }
    fun add(c: Context, tree: Uri) {
        c.contentResolver.takePersistableUriPermission(tree, Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
        val list = (roots(c).map { it.toString() } + tree.toString()).distinct()
        sp(c).edit().putString("roots", list.joinToString("\n")).apply()
    }
    fun remove(c: Context, tree: Uri) {
        runCatching { c.contentResolver.releasePersistableUriPermission(tree, Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION) }
        sp(c).edit().putString("roots", roots(c).filter { it != tree }.joinToString("\n")).apply()
    }
    fun rootId(tree: Uri): String = DocumentsContract.getTreeDocumentId(tree)
    fun uri(tree: Uri, id: String): Uri = DocumentsContract.buildDocumentUriUsingTree(tree, id)
    fun name(c: Context, tree: Uri, id: String = rootId(tree)): String = runCatching {
        c.contentResolver.query(uri(tree, id), arrayOf(Document.COLUMN_DISPLAY_NAME), null, null, null)?.use { if (it.moveToFirst()) it.getString(0) else null }
    }.getOrNull() ?: id.substringAfterLast(':').substringAfterLast('/').ifEmpty { str(R.string.file_phone_root) }

    suspend fun list(c: Context, tree: Uri, id: String): List<PFile> = withContext(Dispatchers.IO) {
        val cols = arrayOf(Document.COLUMN_DOCUMENT_ID, Document.COLUMN_DISPLAY_NAME, Document.COLUMN_MIME_TYPE, Document.COLUMN_SIZE, Document.COLUMN_LAST_MODIFIED)
        val out = ArrayList<PFile>()
        c.contentResolver.query(DocumentsContract.buildChildDocumentsUriUsingTree(tree, id), cols, null, null, null)?.use { q ->
            while (q.moveToNext()) out += PFile(q.getString(0), q.getString(1) ?: "?", q.getString(2) ?: "", if (q.isNull(3)) 0 else q.getLong(3), if (q.isNull(4)) 0 else q.getLong(4))
        }
        out.sortedWith(compareBy<PFile>({ !it.dir }, { it.name.lowercase() }))
    }
    fun mime(name: String) = MimeTypeMap.getSingleton().getMimeTypeFromExtension(name.substringAfterLast('.', "").lowercase()) ?: "application/octet-stream"
    suspend fun create(c: Context, tree: Uri, parent: String, name: String, dir: Boolean = false): Uri = withContext(Dispatchers.IO) {
        DocumentsContract.createDocument(c.contentResolver, uri(tree, parent), if (dir) Document.MIME_TYPE_DIR else mime(name), name)
            ?: throw IllegalStateException(str(R.string.file_error_create_on_phone, name))
    }
    suspend fun rename(c: Context, tree: Uri, id: String, name: String) = withContext(Dispatchers.IO) {
        DocumentsContract.renameDocument(c.contentResolver, uri(tree, id), name) ?: throw IllegalStateException(str(R.string.file_error_rename_failed))
    }
    suspend fun delete(c: Context, tree: Uri, id: String) = withContext(Dispatchers.IO) {
        if (!DocumentsContract.deleteDocument(c.contentResolver, uri(tree, id))) throw IllegalStateException(str(R.string.file_error_delete_failed))
    }
}

/** Phone tab: full storage once access is granted; otherwise the grant button (and, as an option, single folders). */
@Composable
fun PhoneFiles(deviceId: String) {
    val c = LocalContext.current
    val p = LocalPalette.current
    var all by remember { mutableStateOf(PhoneDisk.granted(c)) }
    // The grant happens in system settings: look again when the owner comes back.
    LaunchedEffect(all) { while (!all) { kotlinx.coroutines.delay(1000); all = PhoneDisk.granted(c) } }
    val legacy = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { all = PhoneDisk.granted(c) }
    if (all) {
        LaunchedEffect(FilesNav.open, all) {
            val open = FilesNav.open
            if (open?.kind == FilesOpenKind.PhoneSaf && open.tree != null) {
                var targetId: String? = null
                runCatching {
                    var parent = PhoneFs.rootId(open.tree)
                    for (nm in open.names.orEmpty()) {
                        val child = PhoneFs.list(c, open.tree, parent).firstOrNull { it.name == nm && it.dir } ?: return@runCatching
                        parent = child.id
                    }
                    targetId = parent
                }
                val id = targetId
                val physical = id?.let { docId ->
                    when {
                        docId.startsWith("primary:") -> PhoneDisk.root.path + "/" + docId.removePrefix("primary:")
                        docId.startsWith("raw:") -> docId.removePrefix("raw:")
                        else -> null
                    }
                }?.takeIf { java.io.File(it).isDirectory }
                FilesNav.open = if (physical != null) FilesOpen(FilesOpenKind.PhoneDisk, path = physical) else null
            }
        }
        PhoneStorage(deviceId)
        return
    }
    Panel(highlight = true) {
        Txt(tr(R.string.file_phone_storage), 17, bold = true)
        Caption(tr(R.string.file_phone_storage_caption))
        Action(tr(R.string.file_action_open_phone_access), Modifier.fillMaxWidth(), kind = Kind.Primary, icon = Glyph.Folder) {
            if (android.os.Build.VERSION.SDK_INT >= 30) {
                val i = Intent(android.provider.Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:" + c.packageName))
                runCatching { c.startActivity(i) }.onFailure { c.startActivity(Intent(android.provider.Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION)) }
            } else legacy.launch(arrayOf(android.Manifest.permission.READ_EXTERNAL_STORAGE, android.Manifest.permission.WRITE_EXTERNAL_STORAGE))
        }
        Caption(tr(R.string.file_phone_access_hint), p.muted)
    }
    if (PhoneFs.roots(c).isNotEmpty()) { Section(tr(R.string.file_section_folders)); PhoneFolders(deviceId) }
}

private data class FolderSend(val source: LocalFolderSource, val stats: FolderStats)

/** Full phone storage as a plain file tree (java.io.File). */
@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun PhoneStorage(deviceId: String) {
    val c = LocalContext.current
    val p = LocalPalette.current
    val scope = rememberCoroutineScope()
    val root = PhoneDisk.root
    var path by rememberSaveable { mutableStateOf(root.path) }
    val dir = java.io.File(path).takeIf { it.isDirectory && it.path.startsWith(root.path) } ?: root
    var hidden by rememberSaveable { mutableStateOf(false) }
    var reload by remember { mutableIntStateOf(0) }
    var entries by remember(path) { mutableStateOf<List<java.io.File>?>(null) }
    var err by remember { mutableStateOf<String?>(null) }
    var note by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var picked by remember(path) { mutableStateOf<String?>(null) }
    var newFolder by remember { mutableStateOf<String?>(null) }
    var props by remember { mutableStateOf<PropsTarget?>(null) }
    var scanLabel by remember { mutableStateOf<String?>(null) }
    var scanJob by remember { mutableStateOf<Job?>(null) }
    var folderPrompt by remember { mutableStateOf<FolderSend?>(null) }
    var sendingFolder by remember { mutableStateOf<FolderSend?>(null) }
    val search = rememberFolderSearch(path)
    var pickAfter by remember { mutableStateOf<String?>(null) }
    val startTransfer = rememberTransferStarter { err = it }
    val transferOutcome by TransferHub.outcome.collectAsState()
    val transferRunning by TransferHub.running.collectAsState()
    LaunchedEffect(transferOutcome) { if (transferOutcome != null) reload++ }
    LaunchedEffect(FilesNav.open) {
        val open = FilesNav.open
        if (open?.kind == FilesOpenKind.PhoneDisk) {
            open.path?.let { pth -> if (pth.startsWith(root.path)) path = pth }
            FilesNav.open = null
        }
    }
    fun startFolderSendScan() {
        if (busy || scanLabel != null || TransferHub.activeId != null) return
        val source = LocalFolderSource.Disk(dir, if (dir == root) str(R.string.file_phone_storage) else dir.name)
        err = null; note = null
        scanLabel = str(R.string.file_folder_scanning)
        scanJob = scope.launch {
            try {
                val stats = scanLocalFolder(c, source)
                folderPrompt = FolderSend(source, stats)
            } catch (e: CancellationException) {
            } catch (e: Throwable) {
                ErrorCapture.caught(ReportKind.Files, e)
                err = transferError(e)
            } finally { scanLabel = null; scanJob = null }
        }
    }
    fun run(label: String, block: suspend () -> Unit) {
        if (busy) return
        busy = true; err = null; note = label
        scope.launch { try { block(); reload++ } catch (e: Throwable) { ErrorCapture.caught(ReportKind.Files, e); err = e.message ?: e.javaClass.simpleName; note = null } finally { busy = false } }
    }
    SideEffect { FilesBridge.phoneDir = dir; FilesBridge.phone = null }
    LaunchedEffect(path, reload) {
        entries = withContext(Dispatchers.IO) { dir.listFiles()?.sortedWith(compareBy<java.io.File>({ !it.isDirectory }, { it.name.lowercase() })) ?: emptyList() }
    }
    val rel = dir.path.removePrefix(root.path).split('/').filter { it.isNotEmpty() }
    // The path of the phone stays left to right, whatever the language of the interface.
    Ltr {
        Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), verticalAlignment = Alignment.CenterVertically) {
            PCrumb(tr(R.string.file_phone_root), rel.isEmpty()) { path = root.path }
            rel.forEachIndexed { i, n -> Txt("›", 14, p.muted); PCrumb(n, i == rel.lastIndex) { path = root.path + "/" + rel.take(i + 1).joinToString("/") } }
        }
    }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Action(tr(R.string.file_action_up), Modifier.weight(1f), enabled = dir != root) { path = dir.parentFile?.path ?: root.path }
        Action(tr(R.string.common_action_refresh), Modifier.weight(1f)) { reload++ }
        Action(tr(R.string.file_action_new_folder), Modifier.weight(1f), enabled = !busy) { newFolder = "" }
    }
    Action(tr(R.string.file_action_send_folder), Modifier.fillMaxWidth(),
        enabled = !busy && scanLabel == null && transferRunning == null) { startFolderSendScan() }
    newFolder?.let { nf ->
        Panel {
            Field(nf, { newFolder = it.take(120) }, tr(R.string.file_field_new_folder_name), singleLine = true, ltr = true)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action(tr(R.string.common_action_cancel), Modifier.weight(1f)) { newFolder = null }
                Action(tr(R.string.file_action_create), Modifier.weight(1f), kind = Kind.Primary, enabled = nf.isNotBlank() && '/' !in nf) {
                    val n = nf.trim(); newFolder = null
                    run(str(R.string.file_note_creating_folder)) {
                        if (!java.io.File(dir, n).mkdir()) throw IllegalStateException(str(R.string.file_error_create_folder, n))
                        note = str(R.string.file_note_folder_created, n)
                    }
                }
            }
        }
    }
    ScanProgress(scanLabel) { scanJob?.cancel() }
    folderPrompt?.let { fp ->
        FolderConfirmDialog(download = false, name = fp.source.name, stats = fp.stats,
            onCancel = { folderPrompt = null },
            onConfirm = { folderPrompt = null; sendingFolder = fp })
    }
    sendingFolder?.let { sf ->
        MachineFolderDialog(deviceId, FilesBridge.machine?.takeIf { it.first == deviceId }?.second, sf.source.name, { sendingFolder = null }) { dest ->
            sendingFolder = null
            err = null; note = null
            startTransfer(TransferOps.requestSendFolder(c, deviceId, dest, sf.source, sf.stats))
            picked = null
        }
    }
    props?.let { target -> FilePropsDialog(target) { props = null } }
    err?.let { Panel { Txt(it, 14, p.bad) } }
    note?.let { Caption(it, if (busy) p.info else p.ok) }
    var sending by remember { mutableStateOf<LocalSource?>(null) }
    sending?.let { src ->
        MachineFolderDialog(deviceId, FilesBridge.machine?.takeIf { it.first == deviceId }?.second, src.name, { sending = null }) { dest ->
            sending = null
            err = null; note = null
            startTransfer(TransferOps.requestSendFiles(c, deviceId, dest, listOf(src)))
            picked = null
        }
    }
    val list = entries
    if (list == null) { Caption(tr(R.string.common_state_loading)); return }
    LaunchedEffect(list, pickAfter) { pickAfter?.let { k -> if (list.any { it.path == k }) { picked = k; pickAfter = null } } }
    FolderSearchBar(search, dir.path, hidden,
        list = { k -> diskEntries(java.io.File(k)).map { SearchWalk.Node(it.key, it.name, it.dir, it.link) } },
        onOpen = { h ->
            if (h.node.dir) path = h.node.key
            else { h.chain.lastOrNull()?.let { path = it.key }; pickAfter = h.node.key }
        })
    val shown = list.filter { (hidden || !it.name.startsWith('.')) && search.matches(it.name) }
    Row(verticalAlignment = Alignment.CenterVertically) {
        Caption(trPlural(R.plurals.file_items_count, shown.size, shown.size), p.muted, )
        Spacer(Modifier.weight(1f))
        Action(if (hidden) tr(R.string.file_action_hide_system) else tr(R.string.file_action_show_hidden), selected = hidden) { hidden = !hidden }
    }
    if (shown.isEmpty()) Caption(if (search.query.isBlank()) tr(R.string.file_folder_empty) else tr(R.string.file_search_here_none))
    val shape = RoundedCornerShape(p.round.dp)
    if (shown.isNotEmpty()) Column(Modifier.fillMaxWidth().clip(shape).background(p.surface).border(1.dp, p.line, shape)) {
        shown.take(500).forEachIndexed { i, f ->
            if (i > 0) Box(Modifier.fillMaxWidth().height(1.dp).background(p.line))
            Row(Modifier.fillMaxWidth().combinedClickable(role = Role.Button,
                    onClick = { if (f.isDirectory) path = f.path else picked = if (picked == f.path) null else f.path },
                    onLongClick = { props = PropsTarget.Disk(f) })
                .padding(horizontal = 14.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(36.dp).clip(RoundedCornerShape(10.dp)).background(if (f.isDirectory) p.accentSoft else p.raised), contentAlignment = Alignment.Center) {
                    Icon(if (f.isDirectory) Glyph.Folder else Glyph.Code, if (f.isDirectory) p.accent else p.muted, 18.dp)
                }
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Ltr { Txt(f.name, 15, bold = f.isDirectory, maxLines = 1) }
                    Caption(if (f.isDirectory) tr(R.string.file_meta_pair, tr(R.string.file_kind_folder), stamp(f.lastModified()))
                            else tr(R.string.file_meta_pair, size(f.length()), stamp(f.lastModified())))
                }
                if (f.isDirectory) Icon(Glyph.Chevron, p.muted, 16.dp)
            }
            if (picked == f.path) PhoneFileActions(PFile(f.path, f.name, PhoneFs.mime(f.name), f.length(), f.lastModified()), busy,
                open = {
                    scope.launch {
                        runCatching {
                            val u = withContext(Dispatchers.IO) { sharedFileUri(c, f) }
                            c.startActivity(Intent(Intent.ACTION_VIEW).setDataAndType(u, PhoneFs.mime(f.name))
                                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK))
                        }.onFailure { err = str(R.string.file_error_no_app) }
                    }
                },
                send = { sending = LocalSource.DiskFile(f) },
                rename = { nn -> run(str(R.string.file_note_renaming)) { val t = java.io.File(dir, nn)
                    if (t.exists() || !f.renameTo(t)) throw IllegalStateException(str(R.string.file_error_rename_taken)); note = str(R.string.file_note_renamed_to, nn); picked = null } },
                delete = { run(str(R.string.file_note_deleting)) { if (!f.delete()) throw IllegalStateException(str(R.string.file_error_delete_failed)); note = str(R.string.file_note_deleted, f.name); picked = null } },
                properties = { props = PropsTarget.Disk(f) })
        }
    }
    if (shown.size > 500) Caption(tr(R.string.file_list_truncated_short))
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun PhoneFolders(deviceId: String) {
    val c = LocalContext.current
    val p = LocalPalette.current
    val scope = rememberCoroutineScope()
    var roots by remember { mutableStateOf(PhoneFs.roots(c)) }
    var rootStr by rememberSaveable { mutableStateOf(roots.firstOrNull()?.toString()) }
    val tree = roots.firstOrNull { it.toString() == rootStr } ?: roots.firstOrNull()
    // Path inside the granted folder: document ids and names, saved across tab switches.
    var stackIds by rememberSaveable(tree?.toString()) { mutableStateOf(listOf<String>()) }
    var stackNames by rememberSaveable(tree?.toString()) { mutableStateOf(listOf<String>()) }
    var entries by remember(tree, stackIds) { mutableStateOf<List<PFile>?>(null) }
    var err by remember { mutableStateOf<String?>(null) }
    var note by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var reload by remember { mutableIntStateOf(0) }
    var picked by remember(tree, stackIds) { mutableStateOf<String?>(null) }
    val search = rememberFolderSearch(tree to stackIds)
    var pickAfter by remember { mutableStateOf<String?>(null) }
    var newFolder by remember { mutableStateOf<String?>(null) }
    var forget by remember { mutableStateOf(false) }
    var props by remember { mutableStateOf<PropsTarget?>(null) }
    var scanLabel by remember { mutableStateOf<String?>(null) }
    var scanJob by remember { mutableStateOf<Job?>(null) }
    var folderPrompt by remember { mutableStateOf<FolderSend?>(null) }
    var sendingFolder by remember { mutableStateOf<FolderSend?>(null) }
    val startTransfer = rememberTransferStarter { err = it }
    val transferOutcome by TransferHub.outcome.collectAsState()
    val transferRunning by TransferHub.running.collectAsState()
    LaunchedEffect(transferOutcome) { if (transferOutcome != null) reload++ }
    LaunchedEffect(roots, FilesNav.open) {
        val open = FilesNav.open
        if (open?.kind == FilesOpenKind.PhoneSaf && open.tree != null && roots.any { it == open.tree } && tree != open.tree) {
            rootStr = open.tree.toString()
        }
    }
    LaunchedEffect(tree, FilesNav.open) {
        val open = FilesNav.open
        if (tree != null && open?.kind == FilesOpenKind.PhoneSaf && open.tree == tree) {
            val names = open.names.orEmpty()
            if (names.isEmpty()) {
                stackIds = emptyList(); stackNames = emptyList(); FilesNav.open = null
            } else {
                try {
                    var parent = PhoneFs.rootId(tree)
                    val ids = mutableListOf<String>()
                    val found = mutableListOf<String>()
                    for (nm in names) {
                        val child = PhoneFs.list(c, tree, parent).firstOrNull { it.name == nm && it.dir } ?: break
                        ids += child.id; found += child.name; parent = child.id
                    }
                    if (ids.isNotEmpty()) { stackIds = ids; stackNames = found }
                } catch (_: Throwable) { }
                FilesNav.open = null
            }
        }
    }
    val grant = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { u ->
        if (u != null) runCatching { PhoneFs.add(c, u); roots = PhoneFs.roots(c); rootStr = u.toString() }.onFailure { err = str(R.string.file_error_no_folder_access) }
    }
    fun run(label: String, block: suspend () -> Unit) {
        if (busy) return
        busy = true; err = null; note = label
        scope.launch { try { block(); reload++ } catch (e: Throwable) { ErrorCapture.caught(ReportKind.Files, e); err = e.message ?: e.javaClass.simpleName; note = null } finally { busy = false } }
    }

    if (tree == null) {
        Panel {
            Txt(tr(R.string.file_phone_folders_title), 17, bold = true)
            Caption(tr(R.string.file_phone_folders_caption))
            Action(tr(R.string.file_action_choose_folder), Modifier.fillMaxWidth(), kind = Kind.Primary, icon = Glyph.Folder) { grant.launch(null) }
        }
        err?.let { Caption(it, p.bad) }
        return
    }
    val folder = stackIds.lastOrNull() ?: PhoneFs.rootId(tree)
    val rootName = remember(tree) { PhoneFs.name(c, tree) }
    val folderName = stackNames.lastOrNull() ?: rootName
    fun startFolderSendScan() {
        if (busy || scanLabel != null || TransferHub.activeId != null) return
        val source = LocalFolderSource.Saf(tree, folder, folderName)
        err = null; note = null
        scanLabel = str(R.string.file_folder_scanning)
        scanJob = scope.launch {
            try {
                val stats = scanLocalFolder(c, source)
                folderPrompt = FolderSend(source, stats)
            } catch (e: CancellationException) {
            } catch (e: Throwable) {
                ErrorCapture.caught(ReportKind.Files, e)
                err = transferError(e)
            } finally { scanLabel = null; scanJob = null }
        }
    }
    SideEffect { FilesBridge.phone = Triple(tree, folder, folderName); FilesBridge.phoneDir = null }
    LaunchedEffect(tree, folder, reload) {
        try { entries = PhoneFs.list(c, tree, folder); err = null } catch (e: Throwable) { ErrorCapture.caught(ReportKind.Files, e); err = str(R.string.file_error_folder_access, e.message ?: ""); entries = entries ?: emptyList() }
    }

    Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        roots.forEach { r -> Action(PhoneFs.name(c, r), selected = r == tree) { rootStr = r.toString() } }
        Action(tr(R.string.file_action_another_folder), icon = Glyph.Plus) { grant.launch(null) }
    }
    // The path of the granted folder stays left to right, whatever the language of the interface.
    Ltr {
        Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), verticalAlignment = Alignment.CenterVertically) {
            PCrumb(rootName, stackIds.isEmpty()) { stackIds = emptyList(); stackNames = emptyList() }
            stackNames.forEachIndexed { i, n ->
                Txt("›", 14, p.muted); PCrumb(n, i == stackNames.lastIndex) { stackIds = stackIds.take(i + 1); stackNames = stackNames.take(i + 1) }
            }
        }
    }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Action(tr(R.string.file_action_up), Modifier.weight(1f), enabled = stackIds.isNotEmpty()) { stackIds = stackIds.dropLast(1); stackNames = stackNames.dropLast(1) }
        Action(tr(R.string.common_action_refresh), Modifier.weight(1f)) { reload++ }
        Action(tr(R.string.file_action_new_folder), Modifier.weight(1f), enabled = !busy) { newFolder = "" }
    }
    Action(tr(R.string.file_action_send_folder), Modifier.fillMaxWidth(),
        enabled = !busy && scanLabel == null && transferRunning == null) { startFolderSendScan() }
    newFolder?.let { nf ->
        Panel {
            Field(nf, { newFolder = it.take(120) }, tr(R.string.file_field_new_folder_name), singleLine = true, ltr = true)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action(tr(R.string.common_action_cancel), Modifier.weight(1f)) { newFolder = null }
                Action(tr(R.string.file_action_create), Modifier.weight(1f), kind = Kind.Primary, enabled = nf.isNotBlank() && '/' !in nf) {
                    val n = nf.trim(); newFolder = null
                    run(str(R.string.file_note_creating_folder)) { PhoneFs.create(c, tree, folder, n, dir = true); note = str(R.string.file_note_folder_created, n) }
                }
            }
        }
    }
    ScanProgress(scanLabel) { scanJob?.cancel() }
    folderPrompt?.let { fp ->
        FolderConfirmDialog(download = false, name = fp.source.name, stats = fp.stats,
            onCancel = { folderPrompt = null },
            onConfirm = { folderPrompt = null; sendingFolder = fp })
    }
    sendingFolder?.let { sf ->
        MachineFolderDialog(deviceId, FilesBridge.machine?.takeIf { it.first == deviceId }?.second, sf.source.name, { sendingFolder = null }) { dest ->
            sendingFolder = null
            err = null; note = null
            startTransfer(TransferOps.requestSendFolder(c, deviceId, dest, sf.source, sf.stats))
            picked = null
        }
    }
    props?.let { target -> FilePropsDialog(target) { props = null } }
    err?.let { Panel { Txt(it, 14, p.bad) } }
    note?.let { Caption(it, if (busy) p.info else p.ok) }
    var sending by remember { mutableStateOf<LocalSource?>(null) }
    sending?.let { src ->
        MachineFolderDialog(deviceId, FilesBridge.machine?.takeIf { it.first == deviceId }?.second, src.name, { sending = null }) { dest ->
            sending = null
            err = null; note = null
            startTransfer(TransferOps.requestSendFiles(c, deviceId, dest, listOf(src)))
            picked = null
        }
    }
    val all = entries
    if (all == null) { Caption(tr(R.string.common_state_loading)); return }
    LaunchedEffect(all, pickAfter) { pickAfter?.let { k -> if (all.any { it.id == k }) { picked = k; pickAfter = null } } }
    FolderSearchBar(search, folder, hidden = true,
        list = { k -> safEntries(c, tree, k).map { SearchWalk.Node(it.key, it.name, it.dir, it.link) } },
        onOpen = { h ->
            val ids = h.chain.map { it.key }
            val names = h.chain.map { it.name }
            if (h.node.dir) { stackIds = stackIds + ids + h.node.key; stackNames = stackNames + names + h.node.name }
            else { stackIds = stackIds + ids; stackNames = stackNames + names; pickAfter = h.node.key }
        })
    val list = all.filter { search.matches(it.name) }
    Caption(trPlural(R.plurals.file_items_count, list.size, list.size))
    if (list.isEmpty()) Caption(if (search.query.isBlank()) tr(R.string.file_folder_empty) else tr(R.string.file_search_here_none))
    val shape = RoundedCornerShape(p.round.dp)
    if (list.isNotEmpty()) Column(Modifier.fillMaxWidth().clip(shape).background(p.surface).border(1.dp, p.line, shape)) {
        list.take(500).forEachIndexed { i, f ->
            if (i > 0) Box(Modifier.fillMaxWidth().height(1.dp).background(p.line))
            Row(Modifier.fillMaxWidth().combinedClickable(role = Role.Button,
                    onClick = { if (f.dir) { stackIds = stackIds + f.id; stackNames = stackNames + f.name } else picked = if (picked == f.id) null else f.id },
                    onLongClick = { props = PropsTarget.Saf(tree, f.id, f.name, f.size, f.mtime, f.dir) })
                .padding(horizontal = 14.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(36.dp).clip(RoundedCornerShape(10.dp)).background(if (f.dir) p.accentSoft else p.raised), contentAlignment = Alignment.Center) {
                    Icon(if (f.dir) Glyph.Folder else Glyph.Code, if (f.dir) p.accent else p.muted, 18.dp)
                }
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Ltr { Txt(f.name, 15, bold = f.dir, maxLines = 1) }
                    Caption(if (f.dir) {
                        if (f.mtime > 0) tr(R.string.file_meta_pair, tr(R.string.file_kind_folder), stamp(f.mtime)) else tr(R.string.file_kind_folder)
                    } else {
                        if (f.mtime > 0) tr(R.string.file_meta_pair, size(f.size), stamp(f.mtime)) else tr(R.string.file_size_only, size(f.size))
                    })
                }
                if (f.dir) Icon(Glyph.Chevron, p.muted, 16.dp)
            }
            if (picked == f.id) PhoneFileActions(f, busy,
                open = {
                    runCatching { c.startActivity(Intent(Intent.ACTION_VIEW).setDataAndType(PhoneFs.uri(tree, f.id), f.mime.ifEmpty { "*/*" })
                        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)) }
                        .onFailure { err = str(R.string.file_error_no_app) }
                },
                send = { sending = LocalSource.SafDoc(tree, f.id, f.name, f.size) },
                rename = { nn -> run(str(R.string.file_note_renaming)) { PhoneFs.rename(c, tree, f.id, nn); note = str(R.string.file_note_renamed_to, nn); picked = null } },
                delete = { run(str(R.string.file_note_deleting)) { PhoneFs.delete(c, tree, f.id); note = str(R.string.file_note_deleted, f.name); picked = null } },
                properties = { props = PropsTarget.Saf(tree, f.id, f.name, f.size, f.mtime, f.dir) })
        }
    }
    Spacer(Modifier.height(4.dp))
    Action(if (forget) tr(R.string.file_action_really_remove_access, rootName) else tr(R.string.file_action_remove_access, rootName), Modifier.fillMaxWidth(), kind = Kind.Danger) {
        if (!forget) { forget = true; return@Action }
        PhoneFs.remove(c, tree); roots = PhoneFs.roots(c); rootStr = roots.firstOrNull()?.toString(); forget = false
    }
    Caption(tr(R.string.file_remove_access_note))
}

@Composable
private fun PhoneFileActions(f: PFile, busy: Boolean, open: () -> Unit, send: () -> Unit, rename: (String) -> Unit, delete: () -> Unit, properties: () -> Unit) {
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
                Action(tr(R.string.common_action_open), Modifier.weight(1f), enabled = !busy) { open() }
                Action(tr(R.string.file_action_to_machine), Modifier.weight(1f), kind = Kind.Primary, enabled = !busy) { send() }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action(tr(R.string.common_action_rename), Modifier.weight(1f), enabled = !busy) { renaming = f.name }
                Action(if (confirm) tr(R.string.common_action_really_delete) else tr(R.string.common_action_delete), Modifier.weight(1f), kind = Kind.Danger, enabled = !busy) { if (confirm) delete() else confirm = true }
            }
            Action(tr(R.string.file_action_properties), Modifier.fillMaxWidth()) { properties() }
            Caption(tr(R.string.file_to_machine_note))
        }
    }
}

@Composable
private fun PCrumb(label: String, last: Boolean, onClick: () -> Unit) {
    val p = LocalPalette.current
    Box(Modifier.clip(RoundedCornerShape(8.dp)).clickable(onClick = onClick).padding(horizontal = 6.dp, vertical = 8.dp)) {
        Txt(label, 14, if (last) p.ink else p.accent, bold = last, maxLines = 1)
    }
}

/** Size in the language of the interface: the number is written as the language writes it, the unit is a resource. */
@Composable
private fun size(v: Long): String {
    val u = listOf(R.string.file_size_b, R.string.file_size_kb, R.string.file_size_mb, R.string.file_size_gb)
    var x = v.toDouble(); var i = 0
    while (x >= 1024 && i < u.lastIndex) { x /= 1024; i++ }
    return if (i == 0) tr(u[0], v) else tr(u[i], num(x))
}

/** A number as the language of the interface writes it. */
private fun num(x: Double): String = String.format(L10n.current().locale, if (x < 10) "%.1f" else "%.0f", x)
private fun stamp(ms: Long) = L10n.dateTime(ms)

/** Pop-up: choose a folder on the machine (folders only, new folder allowed), then confirm the transfer (C200). */
@Composable
private fun MachineFolderDialog(deviceId: String, start: String?, fileName: String, onCancel: () -> Unit, onConfirm: (String) -> Unit) {
    val c = LocalContext.current
    val p = LocalPalette.current
    val scope = rememberCoroutineScope()
    var path by remember { mutableStateOf(start ?: "") }
    var dirs by remember(path) { mutableStateOf<List<RFile>?>(null) }
    var err by remember { mutableStateOf<String?>(null) }
    var hidden by remember { mutableStateOf(false) }
    var newName by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(path) {
        try {
            if (path.isEmpty()) { path = RemoteFs.home(c, deviceId); return@LaunchedEffect }
            dirs = RemoteFs.list(c, deviceId, path).filter { it.dir }; err = null
        } catch (e: Throwable) { err = RemoteFs.explain(e); dirs = emptyList() }
    }
    fun child(name: String) = if (path.endsWith('/')) path + name else "$path/$name"
    AppDialog(onDismissRequest = onCancel) {
        val shape = RoundedCornerShape(22.dp)
        Column(Modifier.fillMaxWidth().heightIn(max = 620.dp).clip(shape).background(p.surface).border(1.dp, p.line, shape).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Txt(tr(R.string.file_dialog_where_to_machine), 18, display = true, bold = true)
            Caption(tr(R.string.file_dialog_file, fileName))
            val parts = path.split('/').filter { it.isNotEmpty() }
            // The path of the machine stays left to right, whatever the language of the interface.
            Ltr {
                Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), verticalAlignment = Alignment.CenterVertically) {
                    PCrumb("/", parts.isEmpty()) { path = "/" }
                    parts.forEachIndexed { i, s -> Txt("›", 14, p.muted); PCrumb(s, i == parts.lastIndex) { path = "/" + parts.take(i + 1).joinToString("/") } }
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action(tr(R.string.file_action_up), Modifier.weight(1f), enabled = path != "/" && path.isNotEmpty()) { path = path.substringBeforeLast('/').ifEmpty { "/" } }
                Action(tr(R.string.file_action_home), Modifier.weight(1f)) { path = "" }
                Action(tr(R.string.file_action_folder), Modifier.weight(1f), icon = Glyph.Plus) { newName = "" }
            }
            newName?.let { nn ->
                Field(nn, { newName = it.take(120) }, tr(R.string.file_field_new_folder_name), singleLine = true, ltr = true)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Action(tr(R.string.common_action_cancel), Modifier.weight(1f)) { newName = null }
                    Action(tr(R.string.file_action_create), Modifier.weight(1f), kind = Kind.Primary, enabled = nn.isNotBlank() && '/' !in nn) {
                        val target = child(nn.trim()); newName = null
                        scope.launch { try { RemoteFs.mkdir(c, deviceId, target); path = target } catch (e: Throwable) { err = RemoteFs.explain(e) } }
                    }
                }
            }
            err?.let { Txt(it, 14, p.bad) }
            Column(Modifier.weight(1f, fill = false).fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.raised)
                .verticalScroll(rememberScrollState())) {
                val list = dirs
                when {
                    list == null -> Caption(tr(R.string.common_state_loading))
                    else -> {
                        val shown = list.filter { hidden || !it.name.startsWith('.') }
                        if (shown.isEmpty()) Box(Modifier.padding(14.dp)) { Caption(tr(R.string.file_dialog_no_folders)) }
                        shown.take(300).forEach { d ->
                            Row(Modifier.fillMaxWidth().clickable(role = Role.Button) { path = d.path }.padding(horizontal = 14.dp, vertical = 12.dp),
                                verticalAlignment = Alignment.CenterVertically) {
                                val nameMod = Modifier.weight(1f)
                                Icon(Glyph.Folder, p.accent, 18.dp); Spacer(Modifier.width(10.dp))
                                Ltr { Txt(d.name, 15, maxLines = 1, modifier = nameMod) }; Icon(Glyph.Chevron, p.muted, 14.dp)
                            }
                        }
                    }
                }
            }
            Action(if (hidden) tr(R.string.file_action_hide_system) else tr(R.string.file_action_show_hidden_folders), selected = hidden) { hidden = !hidden }
            Caption(tr(R.string.file_dialog_will_be_saved, child(fileName)))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action(tr(R.string.common_action_cancel), Modifier.weight(1f)) { onCancel() }
                Action(tr(R.string.file_action_send_here), Modifier.weight(1f), kind = Kind.Primary, enabled = path.isNotEmpty() && dirs != null) { onConfirm(path) }
            }
        }
    }
}
