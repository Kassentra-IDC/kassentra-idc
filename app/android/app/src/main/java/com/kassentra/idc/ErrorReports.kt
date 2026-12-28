package com.kassentra.idc

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Context
import android.os.Build
import com.kassentra.idc.app.BuildConfig
import com.kassentra.idc.reports.DeviceInfo
import com.kassentra.idc.reports.ErrorCapture
import com.kassentra.idc.reports.JournalCodec
import com.kassentra.idc.reports.JournalEntry
import com.kassentra.idc.reports.JournalRing
import com.kassentra.idc.reports.ReportEntries
import com.kassentra.idc.reports.ReportKind
import com.kassentra.idc.reports.ReportScreen
import com.kassentra.idc.reports.ReportSink
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.concurrent.Executors

/** Reports server address from BuildConfig; empty means the feature has no server and never touches the network. */
object ReportsConfig {
    val url: String get() = BuildConfig.REPORTS_URL.trim().trimEnd('/')
    val configured: Boolean get() = url.isNotEmpty()
}

enum class ConsentState { Unknown, Allowed, Denied }

/**
 * The thin Android part of the error journal. The pure core decides what a record is (whitelist fields,
 * ring limits, no messages); this object keeps it in the phone's private storage, records crashes
 * synchronously before the old handler, and reads hangs/kills from ApplicationExitInfo.
 */
object ErrorReports {
    private const val PREFS = "error_reports"
    private val lock = Any()
    private val ring = JournalRing()
    private val executor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "error-reports").apply { isDaemon = true }
    }

    @Volatile private var app: Context? = null
    @Volatile private var initialized = false
    @Volatile private var currentScreen = ReportScreen.None
    private var storePrefs: android.content.SharedPreferences? = null
    private var dir: File? = null
    private var journalFile: File? = null
    private var entries: MutableList<JournalEntry> = mutableListOf()

    fun init(context: Context) {
        if (initialized) return
        initialized = true
        val a = context.applicationContext
        app = a
        val p = a.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        storePrefs = p
        currentScreen = ReportScreen.byWire(p.getString("screen", null)) ?: ReportScreen.None
        val d = File(a.filesDir, "error_reports").apply { mkdirs() }
        dir = d
        journalFile = File(d, "journal.jsonl")
        synchronized(lock) {
            entries = runCatching {
                if (journalFile!!.exists()) JournalCodec.decodeLines(journalFile!!.readText())
                else emptyList()
            }.getOrDefault(emptyList()).let { ring.trim(ring.pruneAge(it, System.currentTimeMillis())) }.toMutableList()
        }
        ErrorCapture.install(object : ReportSink {
            override fun info(): DeviceInfo = deviceInfo()
            override fun screen(): ReportScreen = currentScreen
            override fun record(entry: JournalEntry) = recordAsync(entry)
        })
        installCrashHandler()
        runCatching { executor.execute { checkExitInfo() } }
    }

    fun deviceInfo(): DeviceInfo = DeviceInfo(
        BuildConfig.VERSION_NAME, BuildConfig.VERSION_CODE, Build.MODEL.orEmpty(),
        Build.VERSION.RELEASE.orEmpty(), L10n.current().code,
    )

    fun consent(context: Context): ConsentState = when (prefs(context).getString("consent", null)) {
        "allow" -> ConsentState.Allowed
        "deny" -> ConsentState.Denied
        else -> ConsentState.Unknown
    }

    fun setConsent(context: Context, allowed: Boolean) {
        prefs(context).edit().putString("consent", if (allowed) "allow" else "deny").apply()
    }

    fun setScreen(screen: Screen) {
        val mapped = when (screen) {
            Screen.Home -> ReportScreen.Home; Screen.Terminal -> ReportScreen.Terminal; Screen.Code -> ReportScreen.Code
            Screen.Files -> ReportScreen.Files; Screen.More -> ReportScreen.More; Screen.Devices -> ReportScreen.Devices
            Screen.Monitor -> ReportScreen.Monitor; Screen.Tasks -> ReportScreen.Tasks; Screen.Settings -> ReportScreen.Settings
            Screen.Idc -> ReportScreen.Idc; Screen.Keys -> ReportScreen.Keys; Screen.Machines -> ReportScreen.Machines
            Screen.Help -> ReportScreen.Help; Screen.About -> ReportScreen.About; Screen.Prompts -> ReportScreen.Prompts
            Screen.Passwords -> ReportScreen.Passwords; Screen.TroubleReport -> ReportScreen.TroubleReport
            Screen.UserReports -> ReportScreen.UserReports; Screen.Repair -> ReportScreen.Repair; Screen.Donate -> ReportScreen.More
        }
        setScreen(mapped)
    }

    fun setScreen(screen: ReportScreen) {
        currentScreen = screen
        val p = storePrefs ?: app?.let { prefs(it) } ?: return
        if (p.getString("screen", null) != screen.name) p.edit().putString("screen", screen.name).apply()
    }

    fun journalEntries(): List<JournalEntry> = synchronized(lock) { entries.toList() }

    fun clearJournal() {
        synchronized(lock) { entries = mutableListOf(); writeLocked() }
    }

    fun removeEntries(sent: List<JournalEntry>) {
        if (sent.isEmpty()) return
        val set = sent.toSet()
        synchronized(lock) {
            val now = System.currentTimeMillis()
            val kept = ring.pruneAge(entries.filterNot { it in set }, now).toMutableList()
            if (kept.size != entries.size) { entries = kept; writeLocked() }
        }
    }

    private fun recordAsync(entry: JournalEntry) {
        if (!initialized) return
        runCatching { executor.execute { recordSync(entry) } }
    }

    /** Synchronous for a crash: the record is on disk before the old handler ends the process. */
    private fun recordSync(entry: JournalEntry) {
        if (!initialized) return
        synchronized(lock) {
            entries = ring.add(entries, entry, System.currentTimeMillis()).toMutableList()
            writeLocked()
        }
    }

    private fun writeLocked() {
        try {
            val d = dir ?: return
            val f = journalFile ?: return
            d.mkdirs()
            val tmp = File(d, "journal.tmp")
            tmp.writeText(JournalCodec.encodeLines(entries))
            try {
                Files.move(tmp.toPath(), f.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
            } catch (_: Throwable) {
                tmp.copyTo(f, overwrite = true)
                tmp.delete()
            }
        } catch (_: Throwable) {
            // The journal must never break the app or the crash handler.
        }
    }

    private fun installCrashHandler() {
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        val handler = object : Thread.UncaughtExceptionHandler {
            override fun uncaughtException(thread: Thread, error: Throwable) {
                try {
                    val entry = ReportEntries.fromThrowable(error, ReportKind.Crash, currentScreen, deviceInfo(), System.currentTimeMillis())
                    recordSync(entry)
                } catch (_: Throwable) {}
                try {
                    if (previous != null) previous.uncaughtException(thread, error)
                    else {
                        android.os.Process.killProcess(android.os.Process.myPid())
                        Runtime.getRuntime().halt(10)
                    }
                } catch (_: Throwable) {
                    android.os.Process.killProcess(android.os.Process.myPid())
                }
            }
        }
        Thread.setDefaultUncaughtExceptionHandler(handler)
    }

    private fun checkExitInfo() {
        if (Build.VERSION.SDK_INT < 30) return
        val c = app ?: return
        runCatching {
            val am = c.getSystemService(ActivityManager::class.java) ?: return
            val list = am.getHistoricalProcessExitReasons(c.packageName, 0, 20)
            val p = storePrefs ?: return
            val seen = p.getLong("exit_seen", 0L)
            var maxSeen = seen
            val fresh = ArrayList<JournalEntry>()
            for (info in list) {
                val ts = info.timestamp
                if (ts <= seen) continue
                if (ts > maxSeen) maxSeen = ts
                val kind = when (info.reason) {
                    ApplicationExitInfo.REASON_ANR -> ReportKind.Hang
                    // Not the ordinary kills by the battery saver or for memory: those are no mistakes of the app.
                    ApplicationExitInfo.REASON_CRASH_NATIVE, ApplicationExitInfo.REASON_DEPENDENCY_DIED,
                    ApplicationExitInfo.REASON_INITIALIZATION_FAILURE -> ReportKind.ProcessKill
                    else -> null
                }
                if (kind != null) fresh.add(ReportEntries.lifecycle(kind, currentScreen, deviceInfo(), ts))
            }
            fresh.sortedBy { it.time }.forEach { recordSync(it) }
            if (maxSeen > seen) p.edit().putLong("exit_seen", maxSeen).apply()
        }
    }

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
}
