package com.kassentra.idc.reports

import java.util.IdentityHashMap

/** What made a record. Wire names are fixed and checked by both the app and the server. */
enum class ReportKind(val wire: String) {
    Crash("crash"), Hang("hang"), ProcessKill("process_kill"),
    Connection("connection"), Files("files"), Terminal("terminal"), AiAccess("ai_access");

    companion object {
        fun byWire(value: String?): ReportKind? = entries.firstOrNull { it.wire == value }
    }
}

/** The screen as an enum name: no free text, no title, no path. */
enum class ReportScreen {
    None, Splash, Home, Terminal, Code, Files, More, Devices, Monitor, Tasks, Settings, Idc, Keys,
    Machines, Help, About, Prompts, Passwords, UserReports, TroubleReport, Repair;

    companion object {
        fun byWire(value: String?): ReportScreen? = entries.firstOrNull { it.name == value }
    }
}

/** Device data shown with every record. Only these strings are allowed into a report. */
data class DeviceInfo(
    val appVersion: String,
    val buildNumber: Int,
    val model: String,
    val android: String,
    val language: String,
)

/**
 * One journal record. Every field is on the whitelist; there is no place for an exception message, text,
 * command, file name, path, address, machine name, login, key, code, token or clipboard content.
 */
data class JournalEntry(
    val time: Long,
    val kind: ReportKind,
    val screen: ReportScreen,
    val exception: String,
    val causes: List<String>,
    val frames: List<String>,
    val appVersion: String,
    val buildNumber: Int,
    val deviceModel: String,
    val androidVersion: String,
    val appLanguage: String,
    val count: Int = 1,
    val firstTime: Long = time,
    val lastTime: Long = time,
) {
    fun sanitized(): JournalEntry = copy(
        exception = cleanClass(exception),
        causes = causes.take(MAX_CAUSES).map(::cleanClass),
        frames = frames.take(MAX_FRAMES).map(::cleanFrame),
        appVersion = appVersion.take(40),
        buildNumber = buildNumber.coerceAtLeast(0),
        deviceModel = deviceModel.take(80),
        androidVersion = androidVersion.take(40),
        appLanguage = appLanguage.take(16),
        count = count.coerceIn(1, 1_000_000),
        firstTime = minOf(firstTime, time),
        lastTime = maxOf(lastTime, time),
    )

    companion object {
        const val MAX_CAUSES = 10
        const val MAX_FRAMES = 30
        private val CLASS_CHARS = Regex("[^A-Za-z0-9_.$<>]")
        private val FRAME_CHARS = Regex("[^A-Za-z0-9_.$<>:-]")

        /** A class name only: no message, no file name, no path. */
        fun cleanClass(value: String): String = value.replace(CLASS_CHARS, "").take(200)

        /** class.method:line only. */
        fun cleanFrame(value: String): String = value.replace(FRAME_CHARS, "").take(200)
    }
}

object ReportEntries {
    /**
     * Builds a record from a throwable. Only javaClass.name, cause classes and stack frames are read;
     * message, localizedMessage, stack trace file names and suppressed messages are never touched.
     */
    fun fromThrowable(
        throwable: Throwable,
        kind: ReportKind,
        screen: ReportScreen,
        info: DeviceInfo,
        now: Long = System.currentTimeMillis(),
    ): JournalEntry {
        val exception = safe { throwable.javaClass.name } ?: "java.lang.Throwable"
        val causes = ArrayList<String>()
        val seen = IdentityHashMap<Throwable, Boolean>()
        seen[throwable] = true
        var current = safe { throwable.cause }
        var depth = 0
        while (current != null && depth < JournalEntry.MAX_CAUSES && seen.put(current, true) == null) {
            causes.add(safe { current!!.javaClass.name } ?: "java.lang.Throwable")
            current = safe { current!!.cause }
            depth++
        }
        val frames = safe { throwable.stackTrace }?.take(JournalEntry.MAX_FRAMES)?.mapNotNull { frame ->
            safe {
                val line = if (frame.lineNumber > 0) frame.lineNumber else 0
                "${safe { frame.className } ?: "?"}.${safe { frame.methodName } ?: "?"}:$line"
            }
        } ?: emptyList()
        return JournalEntry(now, kind, screen, exception, causes, frames, info.appVersion, info.buildNumber,
            info.model, info.android, info.language).sanitized()
    }

    /** A hang or a process kill from ApplicationExitInfo: no exception and no frames. */
    fun lifecycle(kind: ReportKind, screen: ReportScreen, info: DeviceInfo, time: Long): JournalEntry =
        JournalEntry(time, kind, screen, "", emptyList(), emptyList(), info.appVersion, info.buildNumber,
            info.model, info.android, info.language).sanitized()

    private inline fun <T> safe(block: () -> T): T? = try { block() } catch (_: Throwable) { null }
}

/** Our code package, and its name up to 0.1.3: a journal written by the older version is still read. */
private val OWN_PACKAGES = listOf("com.kassentra.idc", "com.nova")

/** The frames of the app itself: used by the signature on the phone and on the server alike. */
fun ownFrames(frames: List<String>): List<String> =
    frames.filter { it.substringBeforeLast('.').let { cls -> OWN_PACKAGES.any { cls == it || cls.startsWith("$it.") } } }

/** Signature: kind + exception class + first 3 own frames (or the first 3 frames when there are no own ones). */
fun signatureOf(kind: ReportKind, exception: String, frames: List<String>): String {
    val own = ownFrames(frames)
    val picked = (if (own.isNotEmpty()) own else frames).take(3)
    return kind.wire + "|" + exception + "|" + picked.joinToString(",")
}

fun signatureOf(entry: JournalEntry): String = signatureOf(entry.kind, entry.exception, entry.frames)

object SecretHint {
    private val keywords = Regex(
        "(?i)(?<![A-Za-z0-9А-Яа-яЁё])(password|passwd|passcode|pwd|пароль|пароли|токен|токены|token|secret|секрет|" +
            "api[_-]?key|apikey|access[_-]?key|private[_-]?key|ключ|ключи|логин|login|pin)(?![A-Za-z0-9А-Яа-яЁё])"
    )
    private val patterns = listOf(
        Regex("-----BEGIN [A-Z ]*PRIVATE KEY-----"),
        Regex("(?i)ssh-(rsa|ed25519|dss)\\s+AAAA"),
        Regex("\\bAKIA[0-9A-Z]{16}\\b"),
        Regex("\\bgh[pousr]_[A-Za-z0-9]{20,}\\b"),
        Regex("\\bsk-[A-Za-z0-9_-]{16,}\\b"),
        Regex("\\bxox[baprs]-[A-Za-z0-9-]{10,}\\b"),
        Regex("(?i)bearer\\s+[A-Za-z0-9._~+/=-]{10,}"),
        Regex("\\b[0-9a-fA-F]{32,}\\b"),
        Regex("(?=[A-Za-z0-9+/_-]{24,})(?=.*[0-9])[A-Za-z0-9+/_-]{24,}"),
    )
    /** True when the text looks like it contains a password, key or token; the form asks again then. */
    fun looksSensitive(text: String): Boolean =
        keywords.containsMatchIn(text) || patterns.any { it.containsMatchIn(text) }
}
