package com.kassentra.idc

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import com.kassentra.idc.reports.DeviceInfo
import com.kassentra.idc.reports.JournalEntry
import com.kassentra.idc.reports.ReportPayloads
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import kotlinx.coroutines.CancellationException

class ReportHttpError(val code: Int) : Exception("HTTP $code")

data class RemoteMessage(
    val id: Long, val text: String, val contact: String, val appVersion: String, val build: Int,
    val model: String, val android: String, val lang: String, val createdAt: Long,
)

data class RemoteGroup(
    val id: Long, val kind: String, val exception: String, val frames: List<String>, val count: Int,
    val versions: List<String>, val models: List<String>, val firstSeen: Long, val lastSeen: Long,
    val resolved: Boolean, val messages: List<RemoteMessage>,
)

/** The author's key, sealed by [Vault] (Android Keystore AES-GCM) like every other secret of the app. */
object AuthorKey {
    private fun file(c: Context) = File(c.filesDir, "author_key.sealed")

    @Synchronized fun read(c: Context): String? = runCatching {
        val f = file(c)
        if (!f.exists()) return null
        String(Vault.open(f.readBytes()), Charsets.UTF_8).trim().ifBlank { null }
    }.getOrNull()

    @Synchronized fun has(c: Context): Boolean = read(c) != null

    @Synchronized fun save(c: Context, key: String) {
        val value = key.trim()
        if (value.isEmpty()) return
        val tmp = File(c.filesDir, "author_key.tmp")
        tmp.writeBytes(Vault.seal(value.toByteArray(Charsets.UTF_8)))
        if (!tmp.renameTo(file(c))) {
            tmp.copyTo(file(c), overwrite = true)
            tmp.delete()
        }
    }
}

/** Reports the human sent by hand while offline; kept sealed until the next launch with the network. */
object PendingReports {
    private fun file(c: Context) = File(c.filesDir, "pending_reports.sealed")

    @Synchronized fun add(c: Context, payload: String) {
        val list = load(c).toMutableList()
        list.add(payload)
        while (list.size > 10) list.removeAt(0)
        val tmp = File(c.filesDir, "pending_reports.tmp")
        tmp.writeBytes(Vault.seal(JSONArray(list).toString().toByteArray(Charsets.UTF_8)))
        if (!tmp.renameTo(file(c))) {
            tmp.copyTo(file(c), overwrite = true)
            tmp.delete()
        }
    }

    @Synchronized fun load(c: Context): List<String> = runCatching {
        val f = file(c)
        if (!f.exists()) return@runCatching emptyList()
        val a = JSONArray(String(Vault.open(f.readBytes()), Charsets.UTF_8))
        (0 until a.length()).mapNotNull { i -> a.optString(i).takeIf { it.isNotBlank() } }
    }.getOrDefault(emptyList())

    @Synchronized fun remove(c: Context, payload: String) {
        val left = load(c).filterNot { it == payload }
        val f = file(c)
        if (left.isEmpty()) { f.delete(); return }
        val tmp = File(c.filesDir, "pending_reports.tmp")
        tmp.writeBytes(Vault.seal(JSONArray(left).toString().toByteArray(Charsets.UTF_8)))
        if (!tmp.renameTo(f)) { tmp.copyTo(f, overwrite = true); tmp.delete() }
    }

    @Synchronized fun clear(c: Context) { file(c).delete() }
}

object ReportClient {
    private const val TIMEOUT = 15_000

    private fun request(method: String, path: String, body: String?, authorKey: String? = null): String {
        val base = ReportsConfig.url
        require(base.isNotEmpty()) { "no reports server" }
        val con = URL(base + path).openConnection() as HttpURLConnection
        try {
            con.requestMethod = method
            con.connectTimeout = 10_000
            con.readTimeout = TIMEOUT
            con.instanceFollowRedirects = false
            con.setRequestProperty("Accept", "application/json")
            if (authorKey != null) con.setRequestProperty("Authorization", "Bearer " + authorKey.trim())
            if (body != null) {
                val bytes = body.toByteArray(Charsets.UTF_8)
                con.doOutput = true
                con.setRequestProperty("Content-Type", "application/json; charset=utf-8")
                con.setFixedLengthStreamingMode(bytes.size)
                con.outputStream.use { it.write(bytes) }
            }
            val code = con.responseCode
            val text = (if (code < 400) con.inputStream else con.errorStream)?.use { input ->
                val out = ByteArrayOutputStream(); val buf = ByteArray(4096)
                while (out.size() < 256 * 1024) {
                    val n = input.read(buf); if (n < 0) break
                    out.write(buf, 0, n)
                }
                String(out.toByteArray(), Charsets.UTF_8)
            } ?: ""
            if (code !in 200..299) throw ReportHttpError(code)
            return text
        } finally { con.disconnect() }
    }

    fun postReport(payload: String) {
        request("POST", "/v1/reports", payload)
    }

    fun authorGroups(key: String): List<RemoteGroup> {
        val root = JSONObject(request("GET", "/v1/reports", null, key))
        val arr = root.optJSONArray("groups") ?: JSONArray()
        return (0 until arr.length()).map { parseGroup(arr.getJSONObject(it)) }
    }

    fun authorGroup(key: String, id: Long): RemoteGroup {
        val root = JSONObject(request("GET", "/v1/reports/$id", null, key))
        return parseGroup(root.optJSONObject("group") ?: root)
    }

    fun resolve(key: String, id: Long, resolved: Boolean) {
        request("POST", "/v1/reports/$id/resolve", JSONObject().put("resolved", resolved).toString(), key)
    }

    fun delete(key: String, id: Long) {
        request("DELETE", "/v1/reports/$id", null, key)
    }

    private fun parseGroup(o: JSONObject): RemoteGroup {
        val frames = o.optJSONArray("frames")?.let { a -> (0 until a.length()).map { a.optString(it) } } ?: emptyList()
        val versions = o.optJSONArray("versions")?.let { a -> (0 until a.length()).map { a.optString(it) } } ?: emptyList()
        val models = o.optJSONArray("models")?.let { a -> (0 until a.length()).map { a.optString(it) } } ?: emptyList()
        val msgs = o.optJSONArray("messages")?.let { a ->
            (0 until a.length()).map { i ->
                val m = a.getJSONObject(i)
                RemoteMessage(m.optLong("id"), m.optString("text"), m.optString("contact"),
                    m.optString("app_version"), m.optInt("build"), m.optString("model"),
                    m.optString("android"), m.optString("lang"), m.optLong("created_at"))
            }
        } ?: emptyList()
        return RemoteGroup(o.optLong("id"), o.optString("kind"), o.optString("exception"), frames,
            o.optInt("count"), versions, models, o.optLong("first_seen"), o.optLong("last_seen"),
            o.optBoolean("resolved"), msgs)
    }
}

sealed class ManualSendResult {
    object Sent : ManualSendResult()
    object SavedOffline : ManualSendResult()
    class Failed(val code: Int?) : ManualSendResult()
}

object ReportSender {
    private val executor = java.util.concurrent.Executors.newSingleThreadExecutor { r ->
        Thread(r, "report-sender").apply { isDaemon = true }
    }

    /** Called once when the app starts: retries human reports saved offline, then sends automatic ones. */
    fun onLaunch(context: Context) {
        if (!ReportsConfig.configured) return
        val c = context.applicationContext
        runCatching {
            executor.execute {
                try { flushPending(c) } catch (_: Throwable) {}
                try { maybeSendAuto(c) } catch (_: Throwable) {}
            }
        }
    }

    private fun networkAvailable(c: Context): Boolean = try {
        val cm = c.getSystemService(ConnectivityManager::class.java) ?: return false
        val caps = cm.getNetworkCapabilities(cm.activeNetwork) ?: return false
        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) || caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR))
    } catch (_: Throwable) { false }

    private fun prefs(c: Context) = c.getSharedPreferences("error_reports", Context.MODE_PRIVATE)

    private fun flushPending(c: Context) {
        if (!networkAvailable(c)) return
        for (payload in PendingReports.load(c)) {
            try {
                ReportClient.postReport(payload)
                PendingReports.remove(c, payload)
            } catch (e: ReportHttpError) {
                if (e.code in 400..499 && e.code != 429) PendingReports.remove(c, payload)
                else break
            }
        }
    }

    private fun maybeSendAuto(c: Context) {
        if (ErrorReports.consent(c) != ConsentState.Allowed) return
        val entries = ErrorReports.journalEntries()
        if (entries.isEmpty()) return
        if (!networkAvailable(c)) return
        val p = prefs(c)
        val now = System.currentTimeMillis()
        val day = now / 86_400_000L
        val count = if (p.getLong("send_day", -1L) == day) p.getInt("send_count", 0) else 0
        if (count >= 5) return
        if (now < p.getLong("next_attempt", 0L)) return
        val built = ReportPayloads.buildAuto(entries, ErrorReports.deviceInfo())
        if (built.included.isEmpty()) return
        try {
            ReportClient.postReport(built.json)
            ErrorReports.removeEntries(built.included)
            p.edit().putLong("send_day", day).putInt("send_count", count + 1)
                .putInt("fail_count", 0).remove("next_attempt").apply()
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            val fails = p.getInt("fail_count", 0) + 1
            val wait = when {
                fails <= 1 -> 15L * 60_000L
                fails == 2 -> 60L * 60_000L
                fails == 3 -> 6L * 3600_000L
                else -> 24L * 3600_000L
            }
            p.edit().putInt("fail_count", fails).putLong("next_attempt", now + wait).apply()
        }
    }

    /** A report the human sends by hand; works even when automatic reports are off. */
    fun sendManual(context: Context, payload: String): ManualSendResult {
        val c = context.applicationContext
        if (!ReportsConfig.configured) return ManualSendResult.Failed(null)
        if (!networkAvailable(c)) {
            runCatching { PendingReports.add(c, payload) }
            return ManualSendResult.SavedOffline
        }
        return try {
            ReportClient.postReport(payload)
            ManualSendResult.Sent
        } catch (e: ReportHttpError) {
            ManualSendResult.Failed(e.code)
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            runCatching { PendingReports.add(c, payload) }
            ManualSendResult.SavedOffline
        }
    }
}
