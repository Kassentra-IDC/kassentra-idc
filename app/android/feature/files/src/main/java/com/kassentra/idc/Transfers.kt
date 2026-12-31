package com.kassentra.idc

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.Uri
import android.os.Build
import android.os.IBinder
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.kassentra.idc.core.design.R
import com.kassentra.idc.reports.ErrorCapture
import com.kassentra.idc.reports.ReportKind
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch

enum class TransferKind { DownloadFile, DownloadFolder, SendFile, SendFiles, SendFolder, CopyToMachine, MoveToMachine }
enum class FilesOpenKind { Machine, PhoneDisk, PhoneSaf }

/** Where the app should go when the owner taps a finished transfer or a folder notification. */
data class FilesOpen(
    val kind: FilesOpenKind,
    val deviceId: String? = null,
    val path: String? = null,
    val tree: Uri? = null,
    val names: List<String>? = null,
)

/** Pending jump requested by a notification. MainActivity parses the intent, the Files screen consumes it. */
object FilesNav {
    var open by mutableStateOf<FilesOpen?>(null)
}

object FilesOpenExtras {
    private const val OPEN = "open"
    private const val KIND = "files_kind"
    private const val DEVICE = "files_device"
    private const val PATH = "files_path"
    private const val TREE = "files_tree"
    private const val NAMES = "files_names"

    fun launchIntent(c: Context, open: FilesOpen): Intent {
        val i = c.packageManager.getLaunchIntentForPackage(c.packageName)
            ?: Intent().setPackage(c.packageName)
        i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        i.putExtra(OPEN, "files")
        i.putExtra(KIND, when (open.kind) {
            FilesOpenKind.Machine -> "machine"
            FilesOpenKind.PhoneDisk -> "phone_disk"
            FilesOpenKind.PhoneSaf -> "phone_saf"
        })
        open.deviceId?.let { i.putExtra(DEVICE, it) }
        open.path?.let { i.putExtra(PATH, it) }
        open.tree?.let { i.putExtra(TREE, it.toString()) }
        open.names?.let { i.putStringArrayListExtra(NAMES, ArrayList(it)) }
        return NavigationIdentity.mark(c, i)
    }

    fun read(intent: Intent?): FilesOpen? {
        if (intent == null || intent.getStringExtra(OPEN) != "files") return null
        return when (intent.getStringExtra(KIND)) {
            "machine" -> FilesOpen(FilesOpenKind.Machine, deviceId = intent.getStringExtra(DEVICE), path = intent.getStringExtra(PATH))
            "phone_disk" -> FilesOpen(FilesOpenKind.PhoneDisk, path = intent.getStringExtra(PATH))
            "phone_saf" -> {
                val tree = intent.getStringExtra(TREE)?.let { Uri.parse(it) } ?: return null
                FilesOpen(FilesOpenKind.PhoneSaf, tree = tree, names = intent.getStringArrayListExtra(NAMES))
            }
            else -> null
        }
    }
}

/** What a finished transfer can open with a tap. */
sealed class TransferOpen {
    data class ViewFile(val uri: Uri, val mime: String) : TransferOpen()
    data class MachineFolder(val deviceId: String, val path: String) : TransferOpen()
    data class PhoneDiskFolder(val path: String) : TransferOpen()
    data class PhoneSafFolder(val tree: Uri, val names: List<String>) : TransferOpen()
}

/** Where a downloaded file or folder is saved on the phone. */
sealed class PhoneDest {
    data class Disk(val dir: java.io.File) : PhoneDest()
    data class Saf(val tree: Uri, val parentId: String) : PhoneDest()
    data class UriDest(val uri: Uri, val name: String) : PhoneDest()
}

/** A file on the phone to send to the computer. */
sealed class LocalSource {
    abstract val name: String
    abstract val size: Long?
    abstract fun open(c: Context): java.io.InputStream

    data class DiskFile(val file: java.io.File) : LocalSource() {
        override val name: String get() = file.name
        override val size: Long get() = file.length()
        override fun open(c: Context): java.io.InputStream = file.inputStream()
    }

    data class UriFile(val uri: Uri, override val name: String, override val size: Long?) : LocalSource() {
        override fun open(c: Context): java.io.InputStream =
            c.contentResolver.openInputStream(uri) ?: throw RemoteError(str(R.string.file_error_no_such_file))
    }

    data class SafDoc(val tree: Uri, val docId: String, override val name: String, override val size: Long?) : LocalSource() {
        override fun open(c: Context): java.io.InputStream =
            c.contentResolver.openInputStream(PhoneFs.uri(tree, docId)) ?: throw RemoteError(str(R.string.file_error_no_such_file))
    }
}

/** A folder on the phone to send to the computer. */
sealed class LocalFolderSource {
    abstract val name: String
    abstract val rootKey: String
    abstract suspend fun list(c: Context, key: String): List<FolderEntry>
    abstract fun open(c: Context, key: String): java.io.InputStream

    data class Disk(val dir: java.io.File, override val name: String = dir.name.ifBlank { "folder" }) : LocalFolderSource() {
        override val rootKey: String get() = dir.absolutePath
        override suspend fun list(c: Context, key: String): List<FolderEntry> = diskEntries(java.io.File(key))
        override fun open(c: Context, key: String): java.io.InputStream = java.io.File(key).inputStream()
    }

    data class Saf(val tree: Uri, val folderId: String, override val name: String) : LocalFolderSource() {
        override val rootKey: String get() = folderId
        override suspend fun list(c: Context, key: String): List<FolderEntry> = safEntries(c, tree, key)
        override fun open(c: Context, key: String): java.io.InputStream =
            c.contentResolver.openInputStream(PhoneFs.uri(tree, key)) ?: throw RemoteError(str(R.string.file_error_no_such_file))
    }
}

/** One transfer: the service runs [block] in the background and keeps the owner informed. */
class TransferRequest(
    val id: String,
    val kind: TransferKind,
    val name: String,
    val totalBytes: Long,
    val totalFiles: Int,
    val block: suspend (TransferReporter) -> TransferOutcome,
)

data class TransferProgress(val bytesDone: Long, val bytesTotal: Long, val filesDone: Int, val filesTotal: Int, val current: String)

data class TransferOutcome(
    val kind: TransferKind,
    val name: String,
    val doneFiles: Int,
    val totalFiles: Int,
    val failed: List<String> = emptyList(),
    val skipped: List<String> = emptyList(),
    val canceled: Boolean = false,
    val error: String? = null,
    val savedTo: String? = null,
    val open: TransferOpen? = null,
)

/** Progress reporting and cancellation for one transfer. */
class TransferReporter(
    val totalBytes: Long,
    val totalFiles: Int,
    private val emit: (TransferProgress) -> Unit,
    private val checkCancel: () -> Unit,
) {
    var bytesDone: Long = 0
        private set
    var filesDone: Int = 0
        private set
    var bytesTotal: Long = totalBytes
    var filesTotal: Int = totalFiles
    private var fileBase: Long = 0
    private var currentName: String = ""

    fun throwIfCancelled() = checkCancel()

    fun startFile(name: String) {
        currentName = name
        fileBase = bytesDone
        emit(TransferProgress(bytesDone, bytesTotal, filesDone, filesTotal, currentName))
    }

    /** [n] is the bytes already copied in the current file (not the total of the task). */
    fun chunk(n: Long) {
        checkCancel()
        val next = fileBase + n
        if (next >= bytesDone) {
            bytesDone = next
            emit(TransferProgress(bytesDone, bytesTotal, filesDone, filesTotal, currentName))
        }
    }

    fun endFile() {
        filesDone++
        emit(TransferProgress(bytesDone, bytesTotal, filesDone, filesTotal, currentName))
    }

    fun abortFile() {
        bytesDone = fileBase
        emit(TransferProgress(bytesDone, bytesTotal, filesDone, filesTotal, currentName))
    }
}

/** The one running transfer and the latest finished one, shared by the service and the Files screen. */
object TransferHub {
    val running = MutableStateFlow<TransferProgress?>(null)
    val outcome = MutableStateFlow<TransferOutcome?>(null)
    private val requests = java.util.concurrent.ConcurrentHashMap<String, TransferRequest>()
    @Volatile var activeId: String? = null
        private set
    private val counter = java.util.concurrent.atomic.AtomicLong(System.currentTimeMillis())

    fun newId(): String = "t" + counter.incrementAndGet()

    @Synchronized fun register(req: TransferRequest): Boolean {
        if (activeId != null) return false
        activeId = req.id
        requests[req.id] = req
        return true
    }

    fun take(id: String): TransferRequest? = requests.remove(id)

    @Synchronized fun finish(id: String) {
        if (activeId == id) activeId = null
        running.value = null
    }

    fun clearOutcome() { outcome.value = null }
}

object TransferEngine {
    fun start(c: Context, req: TransferRequest): Boolean {
        if (!TransferHub.register(req)) return false
        val app = c.applicationContext
        val intent = Intent(app, TransferService::class.java).setAction(TransferService.ACTION_START).putExtra(TransferService.EXTRA_ID, req.id)
        return try {
            app.startForegroundService(intent)
            true
        } catch (e: Throwable) {
            TransferHub.take(req.id)
            TransferHub.finish(req.id)
            false
        }
    }
}

private object TransferNotify {
    private const val CHANNEL = "file_transfers"
    const val PROGRESS_ID = 7601
    private const val DONE_BASE = 7700
    private fun nm(c: Context) = c.getSystemService(NotificationManager::class.java)

    fun channel(c: Context) {
        nm(c).createNotificationChannel(NotificationChannel(CHANNEL, str(R.string.file_notify_channel), NotificationManager.IMPORTANCE_DEFAULT))
    }

    private fun cancelAction(c: Context, req: TransferRequest): PendingIntent {
        val i = Intent(c, TransferService::class.java).setAction(TransferService.ACTION_CANCEL).putExtra(TransferService.EXTRA_ID, req.id)
        return PendingIntent.getService(c, req.id.hashCode(), i, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }

    private fun appIntent(c: Context): Intent? {
        val i = c.packageManager.getLaunchIntentForPackage(c.packageName) ?: return null
        return i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
    }

    fun progressNotification(c: Context, req: TransferRequest, p: TransferProgress?): Notification {
        val download = req.kind == TransferKind.DownloadFile || req.kind == TransferKind.DownloadFolder
        val title = str(if (download) R.string.file_notify_downloading else R.string.file_notify_sending, req.name)
        val bytesTotal = p?.bytesTotal ?: req.totalBytes
        val bytesDone = p?.bytesDone ?: 0L
        val filesTotal = p?.filesTotal ?: req.totalFiles
        val filesDone = p?.filesDone ?: 0
        val text = if (bytesTotal > 0) str(R.string.file_notify_progress, formatBytes(bytesDone), formatBytes(bytesTotal), filesDone, filesTotal)
            else str(R.string.file_notify_progress_unknown, formatBytes(bytesDone), filesDone, filesTotal)
        val b = Notification.Builder(c, CHANNEL)
            .setSmallIcon(if (download) android.R.drawable.stat_sys_download else android.R.drawable.stat_sys_upload)
            .setContentTitle(title).setContentText(text)
            .setOngoing(true).setOnlyAlertOnce(true).setCategory(Notification.CATEGORY_PROGRESS)
            .addAction(Notification.Action.Builder(null, str(R.string.common_action_cancel), cancelAction(c, req)).build())
        appIntent(c)?.let { b.setContentIntent(PendingIntent.getActivity(c, 1, it, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)) }
        if (p == null) {
            b.setProgress(0, 0, true)
        } else if (bytesTotal > 0) {
            b.setProgress(1000, ((bytesDone * 1000L) / bytesTotal).coerceIn(0L, 1000L).toInt(), false)
        } else if (filesTotal > 0) {
            b.setProgress(1000, ((filesDone * 1000L) / filesTotal).coerceIn(0L, 1000L).toInt(), false)
        } else b.setProgress(0, 0, true)
        return b.build()
    }

    private fun doneTitle(req: TransferRequest, o: TransferOutcome): String {
        if (o.canceled) return str(R.string.file_notify_canceled, req.name)
        if (o.error != null) return when (req.kind) {
            TransferKind.DownloadFile -> str(R.string.file_notify_failed_download_file, req.name)
            TransferKind.DownloadFolder -> str(R.string.file_notify_failed_download_folder, req.name)
            TransferKind.SendFile, TransferKind.SendFiles -> str(R.string.file_notify_failed_send_file, req.name)
            TransferKind.SendFolder -> str(R.string.file_notify_failed_send_folder, req.name)
            TransferKind.CopyToMachine, TransferKind.MoveToMachine -> str(R.string.file_notify_failed_machine, req.name)
        }
        if (o.failed.isNotEmpty() && o.doneFiles == 0) return when (req.kind) {
            TransferKind.DownloadFile -> str(R.string.file_notify_failed_download_file, req.name)
            TransferKind.DownloadFolder -> str(R.string.file_notify_failed_download_folder, req.name)
            TransferKind.SendFile, TransferKind.SendFiles -> str(R.string.file_notify_failed_send_file, req.name)
            TransferKind.SendFolder -> str(R.string.file_notify_failed_send_folder, req.name)
            TransferKind.CopyToMachine, TransferKind.MoveToMachine -> str(R.string.file_notify_failed_machine, req.name)
        }
        val count = strPlural(R.plurals.file_files_count, o.doneFiles, o.doneFiles)
        return when (req.kind) {
            TransferKind.DownloadFile -> str(R.string.file_notify_downloaded_file, req.name)
            TransferKind.DownloadFolder -> str(R.string.file_notify_downloaded_folder, req.name, count)
            TransferKind.SendFile -> str(R.string.file_notify_sent_file, req.name)
            TransferKind.SendFiles -> str(R.string.file_notify_sent_files, o.doneFiles)
            TransferKind.SendFolder -> str(R.string.file_notify_sent_folder, req.name, count)
            TransferKind.CopyToMachine -> str(R.string.file_notify_copied_machine, req.name, o.doneFiles)
            TransferKind.MoveToMachine -> str(R.string.file_notify_moved_machine, req.name, o.doneFiles)
        }
    }

    private fun contentIntent(c: Context, req: TransferRequest, o: TransferOutcome): PendingIntent? {
        val open = o.open
        if (open is TransferOpen.ViewFile) {
            val i = Intent(Intent.ACTION_VIEW).setDataAndType(open.uri, open.mime)
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
            return PendingIntent.getActivity(c, 100 + (req.id.hashCode() and 0xffff), i, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        }
        val target = when (open) {
            is TransferOpen.MachineFolder -> FilesOpen(FilesOpenKind.Machine, deviceId = open.deviceId, path = open.path)
            is TransferOpen.PhoneDiskFolder -> FilesOpen(FilesOpenKind.PhoneDisk, path = open.path)
            is TransferOpen.PhoneSafFolder -> FilesOpen(FilesOpenKind.PhoneSaf, tree = open.tree, names = open.names)
            else -> null
        }
        val i = if (target != null) FilesOpenExtras.launchIntent(c, target) else appIntent(c) ?: return null
        return PendingIntent.getActivity(c, 200 + (req.id.hashCode() and 0xffff), i, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }

    fun doneNotification(c: Context, req: TransferRequest, o: TransferOutcome): Notification {
        channel(c)
        val title = doneTitle(req, o)
        val lines = mutableListOf<String>()
        if (!o.error.isNullOrBlank()) lines += o.error
        if (!o.savedTo.isNullOrBlank()) {
            val download = req.kind == TransferKind.DownloadFile || req.kind == TransferKind.DownloadFolder
            lines += str(if (download) R.string.file_notify_saved_to else R.string.file_notify_on_computer, o.savedTo)
        }
        if (o.failed.isNotEmpty()) {
            val shown = o.failed.take(15).joinToString(", ") + if (o.failed.size > 15) " …" else ""
            lines += str(R.string.file_notify_failed_list, shown)
        }
        if (o.skipped.isNotEmpty()) {
            val shown = o.skipped.take(15).joinToString(", ") + if (o.skipped.size > 15) " …" else ""
            lines += str(R.string.file_notify_skipped_list, shown)
        }
        val details = lines.joinToString("\n")
        val success = o.error == null && !o.canceled && !(o.failed.isNotEmpty() && o.doneFiles == 0)
        val icon = when {
            !success -> android.R.drawable.stat_sys_warning
            req.kind == TransferKind.DownloadFile || req.kind == TransferKind.DownloadFolder -> android.R.drawable.stat_sys_download_done
            else -> android.R.drawable.stat_sys_upload_done
        }
        val b = Notification.Builder(c, CHANNEL).setSmallIcon(icon)
            .setContentTitle(title).setContentText(details.ifBlank { title })
            .setAutoCancel(true).setOnlyAlertOnce(true)
        if (details.isNotBlank()) b.setStyle(Notification.BigTextStyle().bigText(title + "\n" + details))
        contentIntent(c, req, o)?.let { b.setContentIntent(it) }
        return b.build()
    }

    fun notifyProgress(c: Context, req: TransferRequest, p: TransferProgress?) = nm(c).notify(PROGRESS_ID, progressNotification(c, req, p))
    fun notifyDone(c: Context, req: TransferRequest, o: TransferOutcome) {
        val id = DONE_BASE + (req.id.hashCode() and 0x3ff)
        nm(c).notify(id, doneNotification(c, req, o))
    }
}

/** Foreground service of type dataSync: a file transfer keeps going when the owner switches to another app. */
class TransferService : Service() {
    companion object {
        const val ACTION_START = "com.kassentra.idc.files.START_TRANSFER"
        const val ACTION_CANCEL = "com.kassentra.idc.files.CANCEL_TRANSFER"
        const val EXTRA_ID = "transfer_id"
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    @Volatile private var cancelFlag = false
    @Volatile private var current: TransferRequest? = null
    private var job: Job? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START -> {
                val id = intent.getStringExtra(EXTRA_ID)
                val req = id?.let { TransferHub.take(it) }
                if (req == null) { stopSelf(startId); return START_NOT_STICKY }
                startTransfer(req)
            }
            ACTION_CANCEL -> {
                val id = intent.getStringExtra(EXTRA_ID)
                val req = current
                if (id == null || req?.id == id) {
                    cancelFlag = true
                    job?.cancel()
                }
            }
            else -> stopSelf(startId)
        }
        return START_NOT_STICKY
    }

    private fun startTransfer(req: TransferRequest) {
        current = req
        cancelFlag = false
        TransferNotify.channel(this)
        val initial = TransferNotify.progressNotification(this, req, null)
        if (Build.VERSION.SDK_INT >= 34) startForeground(TransferNotify.PROGRESS_ID, initial, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
        else startForeground(TransferNotify.PROGRESS_ID, initial)
        var lastNotify = 0L
        lateinit var launched: Job
        val reporter = TransferReporter(req.totalBytes, req.totalFiles, { p ->
            val now = System.currentTimeMillis()
            if (now - lastNotify >= 250 || p.filesDone >= p.filesTotal) {
                lastNotify = now
                TransferHub.running.value = p
                runCatching { TransferNotify.notifyProgress(this, req, p) }
            }
        }, {
            if (cancelFlag || launched.isCancelled) throw CancellationException("cancelled")
        })
        launched = scope.launch(start = CoroutineStart.LAZY) {
            val outcome = try {
                req.block(reporter)
            } catch (e: CancellationException) {
                TransferOutcome(req.kind, req.name, reporter.filesDone, reporter.filesTotal, canceled = true)
            } catch (e: Throwable) {
                if (e !is RemoteError && e !is ShellError) ErrorCapture.caught(ReportKind.Files, e)
                TransferOutcome(req.kind, req.name, reporter.filesDone, reporter.filesTotal, error = transferError(e))
            }
            try {
                TransferHub.outcome.value = outcome
                stopForeground(STOP_FOREGROUND_REMOVE)
                runCatching { TransferNotify.notifyDone(this@TransferService, req, outcome) }
            } finally {
                current = null
                if (job === launched) job = null
                TransferHub.finish(req.id)
                stopSelf()
            }
        }
        job = launched
        launched.start()
    }

    override fun onDestroy() {
        cancelFlag = true
        job?.cancel()
        scope.cancel()
        current?.let { TransferHub.finish(it.id) }
        super.onDestroy()
    }
}


object NavigationIdentity {
    private const val EXTRA = "internal_navigation"

    private fun prefs(c: Context) = c.getSharedPreferences(EXTRA, Context.MODE_PRIVATE)

    @Synchronized
    fun mark(c: Context, intent: Intent): Intent {
        val store = prefs(c)
        val token = store.getString(EXTRA, null) ?: java.util.UUID.randomUUID().toString().also {
            store.edit().putString(EXTRA, it).apply()
        }
        return intent.putExtra(EXTRA, token)
    }

    fun accepts(c: Context, intent: Intent) =
        matchesNavigation(prefs(c).getString(EXTRA, null), intent.getStringExtra(EXTRA))
}
