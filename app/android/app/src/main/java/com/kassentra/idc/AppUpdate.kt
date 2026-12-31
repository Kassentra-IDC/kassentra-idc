package com.kassentra.idc

import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.FileProvider
import com.kassentra.idc.app.BuildConfig
import com.kassentra.idc.core.design.R
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.OutputStream
import java.net.URL
import java.security.MessageDigest
import javax.net.ssl.HttpsURLConnection
import kotlinx.coroutines.*

private const val DAY = 86_400_000L
private const val MB = 1024L * 1024
private const val LIMIT = 200 * MB
private const val LATEST = "https://api.github.com/repos/Kassentra-IDC/kassentra-idc/releases/latest"
private const val BASE = "https://github.com/Kassentra-IDC/kassentra-idc/releases/download"

private suspend fun fetch(source: String, output: OutputStream, limit: Long, progress: (Long) -> Unit = {}) {
    var url = URL(source)
    repeat(6) {
        currentCoroutineContext().ensureActive()
        val connection = url.openConnection() as HttpsURLConnection
        try {
            connection.instanceFollowRedirects = false
            connection.connectTimeout = 10_000
            connection.readTimeout = 20_000
            connection.setRequestProperty("User-Agent", "KassentraIDC/" + BuildConfig.VERSION_NAME)
            if (source == LATEST) connection.setRequestProperty("Accept", "application/vnd.github+json")
            when (connection.responseCode) {
                301, 302, 303, 307, 308 -> {
                    require(source != LATEST)
                    val target = url.toURI().resolve(requireNotNull(connection.getHeaderField("Location")))
                    val host = requireNotNull(target.host)
                    require(target.scheme == "https" && target.userInfo == null &&
                        (host == "github.com" || host.endsWith(".githubusercontent.com")))
                    url = target.toURL()
                    return@repeat
                }
                200 -> require(connection.contentLengthLong <= limit)
                else -> error("HTTP error")
            }
            connection.inputStream.use { input ->
                val buffer = ByteArray(65536)
                var total = 0L
                while (true) {
                    currentCoroutineContext().ensureActive()
                    val n = input.read(buffer)
                    if (n < 0) break
                    total += n
                    require(total <= limit)
                    output.write(buffer, 0, n)
                    progress(total)
                }
            }
            return
        } finally {
            connection.disconnect()
        }
    }
    error("Too many redirects")
}

private suspend fun readText(url: String): String {
    val bytes = ByteArrayOutputStream()
    fetch(url, bytes, MB)
    return bytes.toString("UTF-8")
}

private suspend fun latest(): ReleaseInfo? {
    val json = org.json.JSONObject(readText(LATEST))
    val assets = json.getJSONArray("assets")
    val sizes = buildMap {
        for (i in 0 until assets.length()) {
            val asset = assets.getJSONObject(i)
            put(asset.getString("name"), asset.getLong("size"))
        }
    }
    return ReleaseInfo.parse(json.getString("tag_name"), json.getBoolean("draft"),
        json.getBoolean("prerelease"), sizes, json.optString("body", ""))
        ?.takeIf { it.newerThan(BuildConfig.VERSION_NAME) }
}

private class InvalidApk : Exception()

@Suppress("DEPRECATION")
private suspend fun verified(c: Context, file: File, expected: String, size: Long): Boolean {
    return try {
        if (file.length() != size || size !in 1..LIMIT) return false
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(65536)
            while (true) {
                currentCoroutineContext().ensureActive()
                val n = input.read(buffer)
                if (n < 0) break
                digest.update(buffer, 0, n)
            }
        }
        if (digest.digest().joinToString("") { "%02x".format(it) } != expected) return false
        val pm = c.packageManager
        val flags = PackageManager.GET_SIGNING_CERTIFICATES
        val installed = pm.getPackageInfo(c.packageName, flags)
        val archive = pm.getPackageArchiveInfo(file.path, flags) ?: return false
        val signers = installed.signingInfo?.apkContentsSigners?.toSet().orEmpty()
        archive.packageName == c.packageName && archive.longVersionCode > installed.longVersionCode &&
            signers.isNotEmpty() && archive.signingInfo?.apkContentsSigners?.toSet() == signers
    } catch (e: CancellationException) {
        throw e
    } catch (_: Exception) {
        false
    }
}

private fun directory(c: Context) = File(c.cacheDir, "shared/update")

private fun clean(c: Context) {
    directory(c).listFiles()?.forEach { file ->
        val name = file.name.removeSuffix(".part")
        val version = name.removePrefix("KassentraIDC-").removeSuffix(".apk")
        val info = ReleaseInfo.parse("v$version", false, false, mapOf(name to file.length()), "")
        if (file.name.endsWith(".part") || info?.newerThan(BuildConfig.VERSION_NAME) == false) file.delete()
    }
}

// Main-thread state belongs to the application. Only explicit UI actions launch Android intents.
internal object AppUpdate {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private lateinit var prefs: SharedPreferences
    private lateinit var app: Context
    private var job: Job? = null
    private var checksum by mutableStateOf<String?>(null)
    private var hiddenUntil by mutableLongStateOf(0L)
    private var hiddenVersion by mutableStateOf("")
    var enabled by mutableStateOf(true)
        private set
    var initialized by mutableStateOf(false)
        private set
    var checking by mutableStateOf(false)
        private set
    var result by mutableIntStateOf(0)
        private set
    var release by mutableStateOf<ReleaseInfo?>(null)
        private set
    var progress by mutableIntStateOf(-1)
        private set
    var message by mutableIntStateOf(0)
        private set
    var busy by mutableStateOf(false)
        private set
    val ready get() = checksum != null
    val hidden get() = hiddenVersion == release?.version && System.currentTimeMillis() < hiddenUntil

    fun open(context: Context) {
        if (checking || busy) return
        if (System.currentTimeMillis() >= hiddenUntil) hiddenUntil = 0
        app = context
        scope.launch {
            checking = true
            try {
                if (!initialized) {
                    prefs = withContext(Dispatchers.IO) {
                        runCatching { clean(app) }
                        app.getSharedPreferences("app_update", Context.MODE_PRIVATE).also { it.contains("last") }
                    }
                    enabled = prefs.getBoolean("enabled", true)
                    hiddenVersion = prefs.getString("later", "").orEmpty()
                    hiddenUntil = prefs.getLong("until", 0)
                    val version = prefs.getString("version", "").orEmpty()
                    release = ReleaseInfo.parse("v$version", false, false,
                        mapOf("KassentraIDC-$version.apk" to prefs.getLong("size", 0)), "")
                        ?.takeIf { it.newerThan(BuildConfig.VERSION_NAME) }
                    initialized = true
                }
                if (enabled && System.currentTimeMillis() - prefs.getLong("last", 0) !in 0L until DAY) query(false)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                // An unavailable preferences file must not prevent startup.
            } finally {
                checking = false
            }
        }
    }

    fun toggle() {
        enabled = !enabled
        prefs.edit().putBoolean("enabled", enabled).apply()
    }

    fun manual() {
        if (!initialized || checking || busy) return
        scope.launch {
            checking = true
            try { query(true) } finally { checking = false }
        }
    }

    private suspend fun query(manual: Boolean) {
        prefs.edit().putLong("last", System.currentTimeMillis()).apply()
        try {
            val found = withContext(Dispatchers.IO) {
                val info = latest()
                prefs.edit().putString("version", info?.version).putLong("size", info?.size ?: 0)
                    .putString("ru", info?.let { releaseNotes(it.body, "ru") })
                    .putString("en", info?.let { releaseNotes(it.body, "en") }).apply()
                info
            }
            if (found?.version != release?.version || found?.size != release?.size) {
                checksum = null
                message = 0
            }
            release = found
            result = if (manual && found == null) R.string.c418_latest else 0
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            if (manual) result = R.string.c418_offline
        }
    }

    fun notes(language: String): String =
        prefs.getString(if (language in listOf("ru", "uk")) "ru" else "en", "").orEmpty()

    fun later() {
        hiddenVersion = release?.version ?: return
        hiddenUntil = System.currentTimeMillis() + 7 * DAY
        prefs.edit().putString("later", hiddenVersion).putLong("until", hiddenUntil).apply()
    }

    fun cancel() { job?.cancel() }

    fun download(info: ReleaseInfo) {
        if (busy || checking || ready || info !== release) return
        busy = true
        progress = 0
        message = 0
        job = scope.launch {
            try {
                checksum = withContext(Dispatchers.IO) {
                    val dir = directory(app)
                    dir.mkdirs()
                    val file = File(dir, info.apk)
                    val part = File(dir, info.apk + ".part")
                    val base = "$BASE/v${info.version}/"
                    try {
                        if (info.size !in 1..LIMIT) throw InvalidApk()
                        val hash = apkChecksum(readText(base + "SHA256SUMS"), info.apk) ?: throw InvalidApk()
                        part.outputStream().use { out ->
                            fetch(base + info.apk, out, LIMIT) { count ->
                                progress = (count * 100 / info.size).coerceAtMost(99).toInt()
                            }
                        }
                        ensureActive()
                        check(part.renameTo(file))
                        if (!verified(app, file, hash, info.size)) throw InvalidApk()
                        ensureActive()
                        hash
                    } catch (e: Exception) {
                        file.delete()
                        throw e
                    } finally {
                        part.delete()
                    }
                }
            } catch (_: CancellationException) {
                // The user cancelled the transfer.
            } catch (_: InvalidApk) {
                message = R.string.c418_invalid
            } catch (_: Exception) {
                message = R.string.c418_failed
            } finally {
                progress = -1
                busy = false
            }
        }
    }

    suspend fun install(c: Context, info: ReleaseInfo) {
        val hash = checksum ?: return
        if (busy || checking || info !== release) return
        busy = true
        message = 0
        try {
            val intent = withContext(Dispatchers.IO) {
                if (!app.packageManager.canRequestPackageInstalls()) return@withContext null
                val file = File(directory(app), info.apk)
                if (!verified(app, file, hash, info.size)) {
                    file.delete()
                    throw InvalidApk()
                }
                val uri = FileProvider.getUriForFile(app, app.packageName + ".files", file)
                Intent(Intent.ACTION_VIEW).setDataAndType(uri, "application/vnd.android.package-archive")
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            if (intent == null) message = R.string.c418_permission else c.startActivity(intent)
        } catch (e: CancellationException) {
            throw e
        } catch (_: InvalidApk) {
            checksum = null
            message = R.string.c418_invalid
        } catch (_: Exception) {
            message = R.string.c418_failed
        } finally {
            busy = false
        }
    }

    fun permission(c: Context) {
        message = 0
        try {
            c.startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:" + c.packageName)))
        } catch (_: Exception) {
            message = R.string.c418_failed
        }
    }
}

@Composable
internal fun UpdateSetting() {
    Panel {
        SwitchRow(tr(R.string.c418_auto), tr(R.string.c418_daily), AppUpdate.enabled,
            enabled = AppUpdate.initialized) { AppUpdate.toggle() }
    }
}

@Composable
internal fun UpdateAbout() {
    Panel {
        Action(tr(if (AppUpdate.checking) R.string.net_working else R.string.c418_check),
            Modifier.fillMaxWidth(), enabled = AppUpdate.initialized && !AppUpdate.checking && !AppUpdate.busy) {
            AppUpdate.manual()
        }
        if (!AppUpdate.checking && AppUpdate.result != 0) Caption(tr(AppUpdate.result))
    }
    UpdateCard(about = true)
}

@Composable
internal fun UpdateCard(about: Boolean = false) {
    val info = AppUpdate.release ?: return
    if (!about && AppUpdate.hidden) return
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var expanded by remember(info) { mutableStateOf(false) }
    var confirm by remember(info) { mutableStateOf(false) }
    val language = LocalAppLanguage.current.code
    val notes = remember(info, language) { AppUpdate.notes(language) }
    Panel(highlight = true) {
        Txt(tr(R.string.c418_new, info.version), 18, bold = true)
        if (notes.isNotBlank()) {
            Action(tr(R.string.c418_notes), selected = expanded) { expanded = !expanded }
            if (expanded) Ltr { Txt(notes, 14) }
        }
        if (AppUpdate.message != 0) Caption(tr(AppUpdate.message))
        if (AppUpdate.message == R.string.c418_permission) {
            Action(tr(R.string.c418_settings)) { AppUpdate.permission(context) }
        }
        when {
            AppUpdate.progress >= 0 -> {
                Ltr { Txt("${AppUpdate.progress}%") }
                Action(tr(R.string.common_action_cancel)) { AppUpdate.cancel() }
            }
            AppUpdate.ready -> Action(tr(R.string.c418_install), enabled = !AppUpdate.busy && !AppUpdate.checking,
                kind = Kind.Primary) { scope.launch { AppUpdate.install(context, info) } }
            confirm -> {
                Caption(tr(R.string.c418_metered, (info.size + MB - 1) / MB))
                Action(tr(R.string.c418_download), kind = Kind.Primary) {
                    confirm = false
                    AppUpdate.download(info)
                }
                Action(tr(R.string.common_action_cancel)) { confirm = false }
            }
            else -> Action(tr(R.string.c418_update), kind = Kind.Primary, enabled = !AppUpdate.checking) {
                scope.launch {
                    val metered = withContext(Dispatchers.IO) {
                        runCatching { context.getSystemService(ConnectivityManager::class.java)?.isActiveNetworkMetered }
                            .getOrNull() != false
                    }
                    if (metered) confirm = true else AppUpdate.download(info)
                }
            }
        }
        if (!about && !AppUpdate.busy && !confirm) Action(tr(R.string.c418_later)) { AppUpdate.later() }
    }
}
