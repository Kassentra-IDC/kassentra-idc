package com.nova

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import com.nova.core.design.R
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.InputStream
import java.util.ArrayDeque

/** Lists folder entries for the scanner and for the transfers: remote, phone storage and system folders. */
suspend fun remoteEntries(c: Context, deviceId: String, path: String): List<FolderEntry> =
    RemoteFs.list(c, deviceId, path).map { FolderEntry(it.path, it.name, it.dir, it.link, it.size) }

suspend fun safEntries(c: Context, tree: Uri, id: String): List<FolderEntry> =
    PhoneFs.list(c, tree, id).map { FolderEntry(it.id, it.name, it.dir, false, it.size) }

fun isSymlinkLocal(file: File): Boolean = runCatching {
    java.nio.file.Files.isSymbolicLink(file.toPath())
}.getOrElse {
    runCatching { (android.system.Os.lstat(file.path).st_mode and 0xF000) == 0xA000 }.getOrDefault(false)
}

suspend fun diskEntries(dir: File): List<FolderEntry> = withContext(Dispatchers.IO) {
    val files = dir.listFiles() ?: throw RemoteError(str(R.string.file_error_folder_access, dir.name))
    files.map { f ->
        val link = isSymlinkLocal(f)
        FolderEntry(f.absolutePath, f.name, !link && f.isDirectory, link, if (!link && f.isFile) f.length() else 0L)
    }
}

suspend fun scanRemoteFolder(
    c: Context, deviceId: String, path: String,
    onProgress: (FolderStats) -> Unit = {},
    cancelled: () -> Boolean = { false },
): FolderStats = scanFolder(path, { p -> remoteEntries(c, deviceId, p) }, cancelled = cancelled, onProgress = onProgress)

suspend fun scanLocalFolder(
    c: Context, source: LocalFolderSource,
    onProgress: (FolderStats) -> Unit = {},
    cancelled: () -> Boolean = { false },
): FolderStats = scanFolder(source.rootKey, { key -> source.list(c, key) }, cancelled = cancelled, onProgress = onProgress)

/** User-facing text of an error of a transfer, local or remote. */
fun transferError(e: Throwable): String = when (e) {
    is RemoteError, is ShellError -> e.message ?: str(R.string.common_state_error)
    else -> e.message?.takeIf { it.isNotBlank() } ?: RemoteFs.explain(e)
}

object TransferOps {
    fun requestDownloadFile(c: Context, deviceId: String, remotePath: String, name: String, size: Long, dest: PhoneDest): TransferRequest {
        val app = c.applicationContext
        return TransferRequest(TransferHub.newId(), TransferKind.DownloadFile, name, size.coerceAtLeast(0), 1) { rep ->
            downloadFile(app, rep, deviceId, remotePath, name, dest)
        }
    }

    fun requestDownloadFolder(c: Context, deviceId: String, remotePath: String, name: String, dest: PhoneDest, stats: FolderStats): TransferRequest {
        val app = c.applicationContext
        return TransferRequest(TransferHub.newId(), TransferKind.DownloadFolder, name, stats.bytes, stats.files) { rep ->
            downloadFolder(app, rep, deviceId, remotePath, name, dest, stats)
        }
    }

    fun requestSendFiles(c: Context, deviceId: String, destDir: String, sources: List<LocalSource>): TransferRequest {
        val app = c.applicationContext
        val totalBytes = if (sources.all { it.size != null }) sources.sumOf { it.size ?: 0L } else 0L
        if (sources.size == 1) {
            val s = sources[0]
            return TransferRequest(TransferHub.newId(), TransferKind.SendFile, s.name, totalBytes, 1) { rep ->
                sendOneFile(app, rep, deviceId, destDir, s)
            }
        }
        val first = sources.firstOrNull()?.name.orEmpty()
        return TransferRequest(TransferHub.newId(), TransferKind.SendFiles, first, totalBytes, sources.size) { rep ->
            sendManyFiles(app, rep, deviceId, destDir, sources)
        }
    }

    fun requestSendFolder(c: Context, deviceId: String, destDir: String, source: LocalFolderSource, stats: FolderStats): TransferRequest {
        val app = c.applicationContext
        return TransferRequest(TransferHub.newId(), TransferKind.SendFolder, source.name, stats.bytes, stats.files) { rep ->
            sendFolder(app, rep, deviceId, destDir, source, stats)
        }
    }

    private suspend fun downloadFile(c: Context, rep: TransferReporter, deviceId: String, remotePath: String, name: String, dest: PhoneDest): TransferOutcome {
        rep.startFile(name)
        try {
            val open: TransferOpen
            val saved: String?
            when (dest) {
                is PhoneDest.UriDest -> {
                    val out = c.contentResolver.openOutputStream(dest.uri) ?: throw RemoteError(str(R.string.file_error_no_folder_access))
                    out.use { RemoteFs.download(c, deviceId, remotePath, it) { n -> rep.chunk(n) } }
                    open = TransferOpen.ViewFile(dest.uri, PhoneFs.mime(dest.name))
                    saved = null
                }
                is PhoneDest.Disk -> {
                    val target = PhoneDisk.free(dest.dir, name)
                    var ok = false
                    try {
                        target.outputStream().use { out -> RemoteFs.download(c, deviceId, remotePath, out) { n -> rep.chunk(n) } }
                        ok = true
                    } finally { if (!ok) target.delete() }
                    open = try {
                        TransferOpen.ViewFile(sharedFileUri(c, target), PhoneFs.mime(target.name))
                    } catch (_: java.io.IOException) {
                        TransferOpen.PhoneDiskFolder(dest.dir.absolutePath)
                    }
                    saved = target.absolutePath
                }
                is PhoneDest.Saf -> {
                    val (uri, createdName) = createSafChild(c, dest.tree, dest.parentId, name, PhoneFs.mime(name), dir = false)
                    var ok = false
                    try {
                        val out = c.contentResolver.openOutputStream(uri) ?: throw RemoteError(str(R.string.file_error_create_on_phone, name))
                        out.use { RemoteFs.download(c, deviceId, remotePath, it) { n -> rep.chunk(n) } }
                        ok = true
                    } finally { if (!ok) runCatching { DocumentsContract.deleteDocument(c.contentResolver, uri) } }
                    open = TransferOpen.ViewFile(uri, PhoneFs.mime(createdName))
                    saved = createdName
                }
            }
            rep.endFile()
            return TransferOutcome(TransferKind.DownloadFile, name, 1, 1, savedTo = saved, open = open)
        } catch (e: Throwable) {
            rep.abortFile()
            throw e
        }
    }

    private suspend fun sendOneFile(c: Context, rep: TransferReporter, deviceId: String, destDir: String, source: LocalSource): TransferOutcome {
        rep.startFile(source.name)
        try {
            val target = source.open(c).use { input ->
                RemoteFs.upload(c, deviceId, destDir, source.name, input) { n -> rep.chunk(n) }
            }
            rep.endFile()
            val parent = target.substringBeforeLast('/').ifEmpty { destDir }
            return TransferOutcome(TransferKind.SendFile, source.name, 1, 1, savedTo = target, open = TransferOpen.MachineFolder(deviceId, parent))
        } catch (e: Throwable) {
            rep.abortFile()
            throw e
        }
    }

    private suspend fun sendManyFiles(c: Context, rep: TransferReporter, deviceId: String, destDir: String, sources: List<LocalSource>): TransferOutcome {
        val failed = mutableListOf<String>()
        for (source in sources) {
            rep.throwIfCancelled()
            rep.startFile(source.name)
            try {
                source.open(c).use { input -> RemoteFs.upload(c, deviceId, destDir, source.name, input) { n -> rep.chunk(n) } }
                rep.endFile()
            } catch (ce: CancellationException) {
                rep.abortFile()
                throw ce
            } catch (e: Throwable) {
                rep.abortFile()
                failed += str(R.string.file_reason_failed, source.name, transferError(e))
            }
        }
        return TransferOutcome(TransferKind.SendFiles, sources.firstOrNull()?.name.orEmpty(), rep.filesDone, sources.size,
            failed = failed, savedTo = destDir, open = TransferOpen.MachineFolder(deviceId, destDir))
    }

    private sealed class DestDir {
        data class Disk(val dir: File) : DestDir()
        data class Saf(val tree: Uri, val docId: String, val name: String) : DestDir()
    }

    private data class FolderJob(val remotePath: String, val destDir: DestDir, val rel: String, val depth: Int)

    private suspend fun downloadFolder(
        c: Context, rep: TransferReporter, deviceId: String, remotePath: String, name: String,
        dest: PhoneDest, stats: FolderStats,
    ): TransferOutcome {
        val failed = mutableListOf<String>()
        val skipped = mutableListOf<String>()
        val root: DestDir = when (dest) {
            is PhoneDest.Disk -> {
                val d = PhoneDisk.free(dest.dir, name)
                if (!d.mkdir()) throw RemoteError(str(R.string.file_error_create_folder, name))
                DestDir.Disk(d)
            }
            is PhoneDest.Saf -> {
                val (uri, createdName) = createSafChild(c, dest.tree, dest.parentId, name, "", dir = true)
                DestDir.Saf(dest.tree, DocumentsContract.getDocumentId(uri), createdName)
            }
            is PhoneDest.UriDest -> throw RemoteError(str(R.string.file_error_create_on_phone, name))
        }
        val queue = ArrayDeque<FolderJob>()
        queue.add(FolderJob(remotePath, root, "", 0))
        while (queue.isNotEmpty()) {
            rep.throwIfCancelled()
            val job = queue.removeFirst()
            val entries = try {
                RemoteFs.list(c, deviceId, job.remotePath)
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Throwable) {
                failed += str(R.string.file_reason_failed, job.rel.ifEmpty { name }, transferError(e))
                continue
            }
            for (entry in entries) {
                rep.throwIfCancelled()
                val rel = if (job.rel.isEmpty()) entry.name else job.rel + "/" + entry.name
                if (entry.link) {
                    skipped += rel
                    continue
                }
                if (entry.dir) {
                    if (job.depth + 1 >= FolderRules.MAX_DEPTH) {
                        failed += str(R.string.file_reason_too_deep, rel)
                        continue
                    }
                    try {
                        val sub = when (val parent = job.destDir) {
                            is DestDir.Disk -> {
                                val f = PhoneDisk.free(parent.dir, entry.name)
                                if (!f.mkdir()) throw RemoteError(str(R.string.file_error_create_folder, entry.name))
                                DestDir.Disk(f)
                            }
                            is DestDir.Saf -> {
                                val (uri, createdName) = createSafChild(c, parent.tree, parent.docId, entry.name, "", dir = true)
                                DestDir.Saf(parent.tree, DocumentsContract.getDocumentId(uri), createdName)
                            }
                        }
                        queue.add(FolderJob(entry.path, sub, rel, job.depth + 1))
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (e: Throwable) {
                        failed += str(R.string.file_reason_failed, rel, transferError(e))
                    }
                } else {
                    rep.startFile(rel)
                    try {
                        copyRemoteToDest(c, deviceId, entry.path, entry.name, job.destDir, rep)
                        rep.endFile()
                    } catch (ce: CancellationException) {
                        rep.abortFile()
                        throw ce
                    } catch (e: Throwable) {
                        rep.abortFile()
                        failed += str(R.string.file_reason_failed, rel, transferError(e))
                    }
                }
            }
        }
        val open = when (root) {
            is DestDir.Disk -> TransferOpen.PhoneDiskFolder(root.dir.absolutePath)
            is DestDir.Saf -> TransferOpen.PhoneSafFolder(root.tree, listOf(root.name))
        }
        val saved = when (root) {
            is DestDir.Disk -> root.dir.absolutePath
            is DestDir.Saf -> root.name
        }
        return TransferOutcome(TransferKind.DownloadFolder, name, rep.filesDone, stats.files,
            failed = failed, skipped = skipped, savedTo = saved, open = open)
    }

    private suspend fun copyRemoteToDest(c: Context, deviceId: String, remotePath: String, name: String, destDir: DestDir, rep: TransferReporter) {
        when (destDir) {
            is DestDir.Disk -> {
                val target = PhoneDisk.free(destDir.dir, name)
                var ok = false
                try {
                    target.outputStream().use { out -> RemoteFs.download(c, deviceId, remotePath, out) { n -> rep.chunk(n) } }
                    ok = true
                } finally { if (!ok) target.delete() }
            }
            is DestDir.Saf -> {
                val (uri, _) = createSafChild(c, destDir.tree, destDir.docId, name, PhoneFs.mime(name), dir = false)
                var ok = false
                try {
                    val out = c.contentResolver.openOutputStream(uri) ?: throw RemoteError(str(R.string.file_error_create_on_phone, name))
                    out.use { RemoteFs.download(c, deviceId, remotePath, it) { n -> rep.chunk(n) } }
                    ok = true
                } finally { if (!ok) runCatching { DocumentsContract.deleteDocument(c.contentResolver, uri) } }
            }
        }
    }

    private data class UploadJob(val key: String, val remoteDir: String, val rel: String, val depth: Int)

    private suspend fun sendFolder(
        c: Context, rep: TransferReporter, deviceId: String, destParent: String,
        source: LocalFolderSource, stats: FolderStats,
    ): TransferOutcome {
        val failed = mutableListOf<String>()
        val skipped = mutableListOf<String>()
        val rootRemote = RemoteFs.mkdirFree(c, deviceId, destParent, source.name)
        val queue = ArrayDeque<UploadJob>()
        queue.add(UploadJob(source.rootKey, rootRemote, "", 0))
        while (queue.isNotEmpty()) {
            rep.throwIfCancelled()
            val job = queue.removeFirst()
            val entries = try {
                source.list(c, job.key)
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Throwable) {
                failed += str(R.string.file_reason_failed, job.rel.ifEmpty { source.name }, transferError(e))
                continue
            }
            for (entry in entries) {
                rep.throwIfCancelled()
                val rel = if (job.rel.isEmpty()) entry.name else job.rel + "/" + entry.name
                if (entry.link) {
                    skipped += rel
                    continue
                }
                if (entry.dir) {
                    if (job.depth + 1 >= FolderRules.MAX_DEPTH) {
                        failed += str(R.string.file_reason_too_deep, rel)
                        continue
                    }
                    val safe = entry.name.replace('/', '_').ifBlank { "folder" }
                    val target = child(job.remoteDir, safe)
                    try {
                        RemoteFs.mkdir(c, deviceId, target)
                        queue.add(UploadJob(entry.key, target, rel, job.depth + 1))
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (e: Throwable) {
                        failed += str(R.string.file_reason_failed, rel, transferError(e))
                    }
                } else {
                    rep.startFile(rel)
                    try {
                        source.open(c, entry.key).use { input ->
                            RemoteFs.upload(c, deviceId, job.remoteDir, entry.name, input) { n -> rep.chunk(n) }
                        }
                        rep.endFile()
                    } catch (ce: CancellationException) {
                        rep.abortFile()
                        throw ce
                    } catch (e: Throwable) {
                        rep.abortFile()
                        failed += str(R.string.file_reason_failed, rel, transferError(e))
                    }
                }
            }
        }
        return TransferOutcome(TransferKind.SendFolder, source.name, rep.filesDone, stats.files,
            failed = failed, skipped = skipped, savedTo = rootRemote, open = TransferOpen.MachineFolder(deviceId, rootRemote))
    }

    private fun child(dir: String, name: String) = if (dir.endsWith('/')) dir + name else "$dir/$name"

    private suspend fun safChildNames(c: Context, tree: Uri, parentId: String): Set<String> = withContext(Dispatchers.IO) {
        val names = HashSet<String>()
        val cols = arrayOf(Document.COLUMN_DISPLAY_NAME)
        c.contentResolver.query(DocumentsContract.buildChildDocumentsUriUsingTree(tree, parentId), cols, null, null, null)?.use { q ->
            while (q.moveToNext()) q.getString(0)?.let { names.add(it) }
        }
        names
    }

    private suspend fun createSafChild(c: Context, tree: Uri, parentId: String, name: String, mime: String, dir: Boolean): Pair<Uri, String> {
        val taken = safChildNames(c, tree, parentId)
        val free = FileNames.free(name, taken)
        return withContext(Dispatchers.IO) {
            val parent = DocumentsContract.buildDocumentUriUsingTree(tree, parentId)
            val uri = DocumentsContract.createDocument(c.contentResolver, parent, if (dir) Document.MIME_TYPE_DIR else mime, free)
                ?: throw RemoteError(str(R.string.file_error_create_on_phone, free))
            uri to free
        }
    }
}

/** Issue a read grant for an isolated copy, never for the storage root. */
internal fun sharedFileUri(c: Context, file: File): Uri {
    val root = File(c.cacheDir, "shared")
    root.listFiles()?.filter { System.currentTimeMillis() - it.lastModified() > 86_400_000L }
        ?.forEach { it.deleteRecursively() }
    val dir = File(root, java.util.UUID.randomUUID().toString())
    if (!dir.mkdirs()) throw java.io.IOException("Cannot create share directory")
    try {
        val copy = file.copyTo(File(dir, file.name))
        return androidx.core.content.FileProvider.getUriForFile(c, c.packageName + ".files", copy)
    } catch (e: Exception) {
        dir.deleteRecursively()
        throw e
    }
}
