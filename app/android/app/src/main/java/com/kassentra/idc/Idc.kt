package com.kassentra.idc

import androidx.compose.ui.semantics.contentDescription

import androidx.compose.runtime.mutableLongStateOf

import kotlinx.coroutines.flow.first
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.tween
import androidx.compose.animation.core.LinearEasing
import androidx.compose.foundation.Canvas
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import android.os.Build
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import com.kassentra.idc.core.design.R
import com.kassentra.idc.reports.ErrorCapture
import com.kassentra.idc.reports.ReportKind

/** Link to the owner's Kassentra IDC server, set once with a one-time code from /owner.
 *  The app token is sealed by [Vault] (Android Keystore) and only works on the server's /app/v1 API. */
data class IdcLink(val origin: String, val token: String, val name: String? = null)
data class IdcDevice(val id: String, val label: String, val online: Boolean, val shiftUntil: Long?, val phone: Boolean, val epoch: Long? = null,
                     val readonly: Boolean = false, val rules: DeviceRules = DeviceRules(),
                     /** C413: when the phone (ADB) closes; [phoneControl]: this server can change it inside an open access. */
                     val phoneUntil: Long? = null, val phoneControl: Boolean = false,
                     /** C414: only the phone is open, the computer is closed; [phoneOnlyControl]: this server can open such an access. */
                     val phoneOnly: Boolean = false, val phoneOnlyControl: Boolean = false,
                     val ownerKeys: List<String>? = null, val leftovers: List<Leftover> = emptyList(),
                     val serverNow: Long = 0, val received: Long = 0, val permitIssued: Long? = null)
private fun IdcDevice.timeAt(tick: Long) = if (serverNow > 0) serverNow + (tick - received) else System.currentTimeMillis()
data class Leftover(val epoch: Long, val ended: Long, val changes: List<AccessChange>)
data class AccessChange(val kind: String, val path: String, val change: String, val detail: String = "")
data class IdcExtension(val id: String, val client: String, val device: String, val minutes: Int, val reason: String, val expires: Long, val deviceId: String = "")
data class IdcRequest(val id: String, val client: String, val device: String, val hours: Int, val phone: Boolean, val deviceId: String = "")
/** A3: a dangerous action an AI wants to run; the owner allows or denies it (2 minutes). */
data class IdcConfirm(val id: String, val client: String, val device: String, val tool: String, val detail: String,
    val categories: List<String>, val expires: Long, val mode: String = "")
data class IdcSafety(val off: List<String> = emptyList(), val custom: List<String> = emptyList(), val names: Map<String, String> = emptyMap())
data class IdcState(val devices: List<IdcDevice>, val requests: List<IdcRequest>, val pendingHash: String = "",
    val confirms: List<IdcConfirm> = emptyList(), val stopped: Boolean = false, val safety: IdcSafety = IdcSafety(), val serverNow: Long = 0, val extensions: List<IdcExtension> = emptyList(),
    val pendingDevices: List<PendingDevice> = emptyList())
class IdcError(val code: Int, val reasonCode: String) :
    Exception(when (reasonCode) { "data_key_required" -> str(R.string.c440_data_key); "permit_required" -> str(R.string.c430_required); "clock" -> str(R.string.c430_clock); else -> reasonCode })

object Idc {
    private fun file(c: Context) = File(c.filesDir, "idc.sealed")
    private var cached by mutableStateOf<List<IdcLink>?>(null)

    /** All connected servers (own PC, cloud). The C175 single-server file is read as one entry. */
    @Synchronized fun links(c: Context): List<IdcLink> = cached ?: runCatching {
        val j = JSONObject(String(Vault.open(file(c).readBytes()), Charsets.UTF_8))
        val arr = j.optJSONArray("servers")
        if (arr != null) (0 until arr.length()).map { arr.getJSONObject(it) }.map { IdcLink(it.getString("origin"), it.getString("token"), it.optString("name").ifBlank { null }) }
        else listOf(IdcLink(j.getString("origin"), j.getString("token")))
    }.getOrDefault(emptyList()).also { cached = it }

    fun link(c: Context): IdcLink? = links(c).firstOrNull()

    /** C354: servers from a moved backup join the ones already here; a server known by its address is not doubled. */
    @Synchronized fun restore(c: Context, list: List<IdcLink>) {
        if (list.isEmpty()) return
        val have = links(c)
        save(c, have + list.filter { n -> have.none { it.origin == n.origin } })
    }

    /** Disconnect one server on this phone (the owner page can revoke the token itself). */
    @Synchronized fun forget(c: Context, origin: String) { save(c, links(c).filter { it.origin != origin }) }

    @Synchronized private fun save(c: Context, list: List<IdcLink>) {
        if (list.isEmpty()) { file(c).delete(); cached = emptyList(); BackupStore.saveServers(c, emptyList()); return }
        val arr = JSONArray(); list.forEach { arr.put(JSONObject().put("origin", it.origin).put("token", it.token).also { o -> it.name?.let { n -> o.put("name", n) } }) }
        val tmp = File(c.filesDir, "idc.sealed.tmp")
        tmp.writeBytes(Vault.seal(JSONObject().put("servers", arr).toString().toByteArray()))
        if (!tmp.renameTo(file(c))) throw IdcError(0, "storage")
        cached = list
        BackupStore.saveServers(c, list)
    }

    /** Display name: the owner's own name if set; the cloud is "Cloudflare"; any other server gets the default name. */
    fun label(origin: String): String = cached?.firstOrNull { it.origin == origin }?.name ?: defaultName(origin)
    fun defaultName(origin: String): String = if (isCloud(origin)) "Cloudflare" else str(R.string.idc_default_server_name)

    /** The cloud is the address of Cloudflare; every other address is the computer of the owner. */
    fun isCloud(origin: String): Boolean = origin.removePrefix("https://").endsWith(".workers.dev")

    /** Rename a server on this phone only (blank = back to the default name). */
    @Synchronized fun rename(c: Context, origin: String, name: String) {
        save(c, links(c).map { if (it.origin == origin) it.copy(name = name.trim().take(30).ifBlank { null }) else it })
    }

    /**
     * C381: change the name and the address of one server. The server keeps its pairing: the new address is asked
     * for its state with the same token first, so a typo or another server is refused and nothing is saved.
     */
    suspend fun edit(c: Context, origin: String, rawAddress: String, name: String) = withContext(Dispatchers.IO) {
        val old = links(c).firstOrNull { it.origin == origin } ?: throw IdcError(0, "storage")
        val to = normOrigin(rawAddress) ?: throw IdcError(0, "bad_origin")
        if (to != origin) {
            if (links(c).any { it.origin == to }) throw IdcError(0, "duplicate_origin")
            // C396 (audit): the token goes to the new address only after it proves to be the same server.
            if (!proveSame(to, old.token)) throw IdcError(0, "not_same_server")
            state(old.copy(origin = to))
        }
        synchronized(this@Idc) {
            save(c, links(c).map { if (it.origin == origin) it.copy(origin = to, name = name.trim().take(30).ifBlank { null }) else it })
        }
        to
    }

    /** C396: [origin] knows this token's digest: HMAC-SHA256(digest, nonce) from /app/prove, without sending the token. */
    private fun proveSame(origin: String, token: String): Boolean {
        fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
        val digest = hex(java.security.MessageDigest.getInstance("SHA-256").digest(token.toByteArray()))
        val nonce = hex(ByteArray(32).also { java.security.SecureRandom().nextBytes(it) })
        val r = runCatching { call(origin, "/app/prove", "POST", null, JSONObject().put("id", digest.take(32)).put("nonce", nonce)) }.getOrNull() ?: return false
        val mac = javax.crypto.Mac.getInstance("HmacSHA256").apply { init(javax.crypto.spec.SecretKeySpec(digest.toByteArray(), "HmacSHA256")) }
        return java.security.MessageDigest.isEqual(hex(mac.doFinal(nonce.toByteArray())).toByteArray(), r.optString("proof").toByteArray())
    }

    /** Only https origins (Tailscale Funnel or Cloudflare); a bare host gets https://. */
    fun normOrigin(raw: String): String? {
        val t = raw.trim().trimEnd('/').let { if (it.startsWith("https://")) it else if (it.contains("://")) return null else "https://$it" }
        val u = runCatching { URL(t) }.getOrNull() ?: return null
        return if (u.protocol == "https" && u.host.isNotEmpty() && u.path.isEmpty() && u.query == null) "https://" + u.authority else null
    }

    private fun call(origin: String, path: String, method: String, token: String?, body: JSONObject?, readMs: Int = 15_000): JSONObject {
        val con = URL(origin + path).openConnection() as HttpURLConnection
        try {
            con.requestMethod = method; con.connectTimeout = 10_000; con.readTimeout = readMs; con.instanceFollowRedirects = false
            con.setRequestProperty("Accept", "application/json")
            if (token != null) con.setRequestProperty("Authorization", "Bearer $token")
            if (body != null) {
                con.doOutput = true; con.setRequestProperty("Content-Type", "application/json")
                con.outputStream.use { it.write(body.toString().toByteArray()) }
            }
            val code = con.responseCode
            val text = (if (code < 400) con.inputStream else con.errorStream)?.use { String(it.readBytes(), Charsets.UTF_8) } ?: ""
            val j = runCatching { JSONObject(text) }.getOrElse { JSONObject() }
            if (code >= 400) throw IdcError(code, j.optString("error", "HTTP $code"))
            return j
        } catch (e: Exception) {
            if (e !is kotlinx.coroutines.CancellationException) ErrorCapture.caught(ReportKind.AiAccess, e)
            throw e
        } finally { con.disconnect() }
    }

    suspend fun pair(c: Context, rawOrigin: String, code: String, name: String? = null): IdcLink = withContext(Dispatchers.IO) {
        val origin = normOrigin(rawOrigin) ?: throw IdcError(0, "bad_origin")
        val j = call(origin, "/app/pair", "POST", null, JSONObject().put("code", code).put("name", Build.MODEL.take(60)))
        IdcLink(origin, j.getString("token"), name?.trim()?.take(30)?.ifBlank { null }).also { nl -> save(c, links(c).filter { it.origin != origin } + nl) }
    }

    suspend fun state(l: IdcLink): IdcState = fetchState(l, "/app/v1/state", 15_000)
    /** Long poll for notifications: the server holds the call up to 25 s until the pending AI requests change. */
    suspend fun stateWait(l: IdcLink, seen: String): IdcState =
        fetchState(l, if (seen.matches(Regex("[0-9a-f]{64}"))) "/app/v1/state?wait=25&seen=$seen" else "/app/v1/state", 40_000)
    private suspend fun fetchState(l: IdcLink, path: String, readMs: Int): IdcState = withContext(Dispatchers.IO) {
        val j = call(l.origin, path, "GET", l.token, null, readMs)
        val d = j.getJSONArray("devices"); val r = j.getJSONArray("requests")
        val received = android.os.SystemClock.elapsedRealtime()
        val leftovers = j.optJSONArray("leftovers") ?: JSONArray()
        val reports = (0 until leftovers.length()).map { leftovers.getJSONObject(it) }.groupBy { it.getString("device_id") }
        IdcState(
            (0 until d.length()).map { d.getJSONObject(it) }.map { o ->
                val s = o.optJSONObject("shift")
                val ru = o.optJSONObject("rules")
                fun strs(k: String) = ru?.optJSONArray(k)?.let { a -> (0 until a.length()).map { a.getString(it) } } ?: emptyList()
                IdcDevice(o.getString("device_id"), o.getString("label"), o.optBoolean("online"),
                    s?.getLong("until"), s?.optBoolean("phone") == true, s?.let { it.optLong("shift_id", it.getLong("until")) },
                    s?.optBoolean("readonly") == true, DeviceRules(ru?.optBoolean("readonly") == true, strs("deny"), strs("folders"), ru?.optBoolean("workspace_only") == true, ru?.optBoolean("files_home") == true, ru?.optBoolean("readonly_screen") == true),
                    s?.takeIf { it.has("phone_until") && !it.isNull("phone_until") }?.getLong("phone_until"), s?.has("phone_until") == true || j.optBoolean("phone_only"),
                    s?.optBoolean("phone_only") == true, j.optBoolean("phone_only"),
                    o.optJSONArray("owner_keys")?.let { keys -> List(keys.length()) { keys.getString(it) } },
                    reports[o.getString("device_id")].orEmpty().map { report ->
                        val changes = report.getJSONArray("changes")
                        Leftover(report.getLong("epoch"), report.optLong("ended"), List(changes.length()) { i ->
                            val item = changes.getJSONObject(i)
                            AccessChange(item.getString("kind"), item.getString("path"), item.optString("change"), item.optString("detail"))
                        })
                    }, j.optLong("now"), received, (o.opt("permit_issued") as? Number)?.toLong())
            },
            (0 until r.length()).map { r.getJSONObject(it) }.map { o ->
                IdcRequest(o.getString("id"), o.getString("client"), o.getString("device_label"), o.getInt("hours"), o.optBoolean("phone"), o.optString("device_id"))
            }, j.optString("pending_hash", ""),
            j.optJSONArray("confirmations")?.let { a -> (0 until a.length()).map { a.getJSONObject(it) }.map { o ->
                IdcConfirm(o.getString("id"), o.optString("client"), o.optString("device_label"), o.optString("tool"), o.optString("detail"),
                    o.optJSONArray("categories")?.let { c -> (0 until c.length()).map { c.getString(it) } } ?: emptyList(), o.optLong("expires"), o.optString("mode"))
            } } ?: emptyList(),
            j.optBoolean("stopped"),
            j.optJSONObject("safety")?.let { sf ->
                fun list(k: String) = sf.optJSONArray(k)?.let { a -> (0 until a.length()).map { a.getString(it) } } ?: emptyList()
                val cats = sf.optJSONArray("categories")
                IdcSafety(list("off"), list("custom"),
                    cats?.let { a -> (0 until a.length()).map { a.getJSONObject(it) }.associate { it.getString("id") to it.getString("name") } } ?: emptyMap())
            } ?: IdcSafety(), j.optLong("now"),
            j.optJSONArray("extensions")?.let { a -> (0 until a.length()).map { i ->
                val x = a.getJSONObject(i)
                IdcExtension(x.getString("id"), x.getString("client"), x.getString("device_label"),
                    x.getInt("minutes"), x.getString("reason"), x.getLong("expires"), x.optString("device_id"))
            } } ?: emptyList(), parsePendingDevices(j)).also { state ->
            state.devices.filter { it.ownerKeys?.isEmpty() == true }.forEach { device ->
                val key = l.origin to device.id
                val last = offered[key]
                if (last == null || received - last >= 60000) {
                    offered[key] = received
                    try {
                        call(l.origin, "/app/v1/devices/${device.id}/owner-key", "PUT", l.token,
                            JSONObject().put("spki", OwnerKey.spki).put("name", android.os.Build.MODEL))
                    } catch (e: kotlinx.coroutines.CancellationException) { throw e }
                    catch (_: Exception) { offered.remove(key) }
                }
            }
        }
    }
    suspend fun decideDevice(link: IdcLink, request: PendingDevice, label: String?) = withContext(Dispatchers.IO) {
        val body = JSONObject().put("device_id", request.id)
        if (label != null) body.put("short_code", request.code).put("label", label)
        val action = if (label == null) "reject" else "pair"
        call(link.origin, "/app/v1/devices/$action", "POST", link.token, body)
        Unit
    }
    suspend fun confirm(l: IdcLink, id: String, allow: Boolean) = withContext(Dispatchers.IO) {
        call(l.origin, "/app/v1/confirmations/$id", "POST", l.token, JSONObject().put("decision", if (allow) "allow" else "deny")); Unit
    }
    /** STOP: the server closes every shift, refuses waiting requests and blocks all AI calls until [resume]. */
    suspend fun stop(l: IdcLink) = withContext(Dispatchers.IO) { call(l.origin, "/app/v1/stop", "POST", l.token, null); Unit }
    suspend fun resume(l: IdcLink) = withContext(Dispatchers.IO) { call(l.origin, "/app/v1/stop", "DELETE", l.token, null); Unit }
    suspend fun saveSafety(l: IdcLink, off: List<String>, custom: List<String>) = withContext(Dispatchers.IO) {
        call(l.origin, "/app/v1/safety", "PUT", l.token, JSONObject().put("off", org.json.JSONArray(off)).put("custom", org.json.JSONArray(custom))); Unit
    }

    private val offered = java.util.concurrent.ConcurrentHashMap<Pair<String,String>, Long>()

    suspend fun seen(l: IdcLink, device: String, epoch: Long) = withContext(Dispatchers.IO) {
        call(l.origin, "/app/v1/leftovers/seen", "POST", l.token,
            JSONObject().put("device_id", device).put("epoch", epoch))
        Unit
    }

    private suspend fun access(l: IdcLink, path: String, body: JSONObject, device: String = "",
        minutes: Int = 0, epoch: Long? = null, rules: DeviceRules? = null,
        expectedRequest: IdcRequest? = null, extension: String? = null, window: Boolean = false,
        expectedMinutes: Int = 0, expectedTarget: String = "",
        authorize: Boolean = true, phoneOff: Boolean = false) = withContext(Dispatchers.IO) {
        var remember: Pair<String, String>? = null
        var narrower = phoneOff
        if (authorize) {
            val st = state(l)
            val req = expectedRequest?.let { review -> st.requests.singleOrNull { it.id == review.id } }
            if (req != expectedRequest) throw IdcError(409, "expired")
            val ext = extension?.let { id -> st.extensions.single { it.id == id } }
            if (ext != null && (ext.minutes != expectedMinutes ||
                    ext.deviceId.ifEmpty { ext.device } != expectedTarget)) throw IdcError(409, "expired")
            val target = req?.deviceId ?: ext?.deviceId ?: device
            val d = st.devices.single {
                if (target.isNotEmpty()) it.id == target else it.label == (req?.device ?: ext?.device)
            }
            // An AI asks for a computer that is open already: at most the phone is added, the end stays where it is.
            val clock = System.currentTimeMillis()
            val now = trustedNow(st.serverNow, clock)
            val open = req != null && d.epoch != null && !d.phoneOnly && (d.shiftUntil ?: 0L) > now
            val addPhone = open && body.optBoolean("phone") && !d.phone
            val continuing = epoch != null || ext != null || rules != null || open
            val within = window || addPhone
            if (epoch != null && d.epoch != epoch) throw IdcError(409, "expired")
            // A phone without a hardware key still opens computers that no phone protects.
            val able = d.ownerKeys?.isNotEmpty() == true || runCatching { OwnerKey.der }.isSuccess
            if (d.ownerKeys != null && able && (!open || addPhone) && (rules == null || d.shiftUntil != null)) try {
                // The server refuses an end that differs from its own time: say what is wrong instead of sending it.
                if (st.serverNow > 0 && now != st.serverNow) throw IdcError(0, "clock")
                val memory = checkNotNull(L10n.app()).getSharedPreferences("idc_signed", 0)
                val slot = l.origin + "|" + d.id
                val signed = Signed.parse(memory.getString(slot, null))?.takeIf { continuing && it.epoch == d.epoch }
                val own = memory.getString("rules|$slot", null)?.takeIf { it.length == 4 }?.let {
                    DeviceRules(readonly = it[0] == '1', workspaceOnly = it[1] == '1', filesHome = it[2] == '1', readonlyScreen = it[3] == '1') }
                val duration = req?.hours?.let { Math.multiplyExact(it, 60) } ?: ext?.minutes ?: minutes
                val asked = when {
                    phoneOff -> false
                    within -> true
                    signed != null -> signed.scope == "terminal-session-android" || signed.scope == "phone-session"
                    continuing -> d.phone
                    else -> body.optBoolean("phone")
                }
                val phoneEnd = when {
                    within && duration > 0 -> minOf(requireNotNull(d.shiftUntil), now + duration * 60000L)
                    within || !continuing -> 0L
                    signed != null -> signed.phoneUntil
                    else -> d.phoneUntil ?: 0L
                }
                // The time of the phone is over: it does not come back with a longer access.
                val phone = asked && (phoneEnd == 0L || phoneEnd > now)
                val counter = "issued|" + l.origin.lowercase().trimEnd('/') + "|" + d.id
                // Reserve before signing, even if the response is lost.
                val issued = synchronized(memory) {
                    val next = nextIssued(now, memory.getLong(counter, 0L), d.permitIssued) ?: throw IdcError(0, "clock")
                    check(memory.edit().putLong(counter, next).commit())
                    next
                }
                val p = permit(l.origin, d.id, now, duration, rules ?: d.rules.withOwn(own),
                    if (continuing) requireNotNull(d.epoch) else null,
                    if (within || rules != null) requireNotNull(d.shiftUntil) else null,
                    phone, if (continuing) d.phoneOnly else body.optBoolean("phone_only"),
                    phoneEnd, if (continuing) d.readonly else body.optBoolean("readonly"), issued)
                if (!endAllowed(p.until, clock, p.scope == "workspace-read")) throw IdcError(0, "clock")
                remember = slot to Signed(p.epoch, p.scope, p.phoneUntil).text()
                body.put("until", p.until).put("permit", JSONObject(p.wire(ownerId(OwnerKey.der), OwnerKey.sign(p.text()))))
            } catch (e: Exception) {
                if (!phoneOff && (rules == null || d.rules.widenedBy(rules))) throw e
            }
            narrower = phoneOff || rules != null && !d.rules.widenedBy(rules)
        }
        val method = if (rules == null) "POST" else "PUT"
        try {
            call(l.origin, "/app/v1/$path", method, l.token, body)
        } catch (e: IdcError) {
            // Stricter limits are signed so that the earlier signature is void, but they never fail because of a signature.
            if (!narrower || !body.has("permit")) throw e
            body.remove("permit"); body.remove("until"); remember = null
            call(l.origin, "/app/v1/$path", method, l.token, body)
        }
        // Only what the server has accepted is remembered.
        remember?.let { (key, text) -> L10n.app()?.getSharedPreferences("idc_signed", 0)?.edit()?.putString(key, text)?.apply() }
        if (rules != null) L10n.app()?.getSharedPreferences("idc_signed", 0)?.edit()?.putString("rules|${l.origin}|$device",
            listOf(rules.readonly, rules.workspaceOnly, rules.filesHome, rules.readonlyScreen).joinToString("") { if (it) "1" else "0" })?.apply()
        Unit
    }

    suspend fun decide(l: IdcLink, review: IdcRequest, allow: Boolean, phone: Boolean) =
        access(l, "requests/${review.id}", JSONObject().put("decision", if (allow) "allow" else "deny").put("phone", phone),
            expectedRequest = review, authorize = allow)

    suspend fun openShift(l: IdcLink, device: String, minutes: Int, what: OpenWhat) =
        access(l, "devices/$device/shift", JSONObject().put("minutes", minutes).put("phone", what != OpenWhat.Computer)
            .also { if (what == OpenWhat.Phone) it.put("phone_only", true) }, device, minutes)

    suspend fun openReadonly(l: IdcLink, device: String, minutes: Int) =
        access(l, "devices/$device/shift", JSONObject().put("minutes", minutes).put("readonly", true), device, minutes)

    suspend fun saveRules(l: IdcLink, device: String, r: DeviceRules) =
        access(l, "devices/$device/rules", JSONObject().put("readonly", r.readonly).put("workspace_only", r.workspaceOnly)
            .put("files_home", r.filesHome).put("readonly_screen", r.readonlyScreen)
            .put("deny", JSONArray(r.deny)).put("folders", JSONArray(r.folders)), device, rules = r)

    suspend fun phone(l: IdcLink, device: String, epoch: Long, minutes: Int?) =
        access(l, "devices/$device/phone", JSONObject().put("minutes", minutes ?: "end").put("shift_id", epoch),
            device, minutes ?: 0, epoch, window = true, phoneOff = minutes == 0)

    suspend fun extend(l: IdcLink, device: String, epoch: Long, minutes: Int) =
        access(l, "devices/$device/extend", JSONObject().put("minutes", minutes).put("shift_id", epoch), device, minutes, epoch)

    suspend fun extension(l: IdcLink, id: String, allow: Boolean, expectedMinutes: Int, expectedTarget: String) =
        access(l, "extensions/$id", JSONObject().put("decision", if (allow) "allow" else "deny"),
            extension = id, authorize = allow, expectedMinutes = expectedMinutes, expectedTarget = expectedTarget)

    suspend fun renameDevice(l: IdcLink, device: String, label: String) = withContext(Dispatchers.IO) {
        call(l.origin, "/app/v1/devices/$device/label", "POST", l.token, JSONObject().put("label", label)); Unit
    }
    suspend fun removeDevice(l: IdcLink, device: String) = withContext(Dispatchers.IO) {
        call(l.origin, "/app/v1/devices/$device", "DELETE", l.token, null); Unit
    }
    /** What the AI did on this machine, newest first (the server keeps the owner's journal). */
    suspend fun journal(l: IdcLink, device: String, epoch: Long? = null): List<JournalEntry> = withContext(Dispatchers.IO) {
        JournalEntry.parse(call(l.origin, "/app/v1/journal?device=" + java.net.URLEncoder.encode(device, "UTF-8") + (epoch?.let { "&epoch=$it" } ?: ""), "GET", l.token, null).toString())
    }
    suspend fun closeShift(l: IdcLink, device: String) = withContext(Dispatchers.IO) {
        call(l.origin, "/app/v1/devices/$device/shift", "DELETE", l.token, null); Unit
    }
}

/**
 * Removes a computer on every connected server: its key stops working for good. A server without this computer is
 * fine; an unreachable one is reported after the others are done, so the owner can repeat.
 *
 * When the servers have taken the computer away, the SSH profile of the same machine goes with it: the profile is
 * found by its name (like the ordinary removal of a profile does) and only that one is touched.
 */
/** Same rule as the server: letters, digits, spaces and . _ ( ) -, up to 40 characters. */
val COMPUTER_NAME = Regex("^[\\p{L}\\p{N} ._()-]{1,40}$")

/**
 * C400: renames a computer on every connected server. A server without this computer is fine; an unreachable one is
 * reported after the others. The SSH profile of the machine (found by the old name) takes the new name too, so the
 * card and the profile stay one machine.
 */
suspend fun renameComputer(c: Context, device: String, old: String, label: String) {
    var failed: Throwable? = null
    Idc.links(c).forEach { l ->
        try { Idc.renameDevice(l, device, label) }
        catch (e: kotlinx.coroutines.CancellationException) { throw e }
        catch (e: Exception) { if (!(e is IdcError && e.code == 404)) failed = e }
    }
    failed?.let { throw it }
    sshProfileFor(old, KassentraData.devices(c).first())?.let { KassentraData.saveDevice(c, it.id, label) }
}

suspend fun removeComputer(c: Context, device: String, label: String? = null) {
    var failed: Throwable? = null
    Idc.links(c).forEach { l ->
        try { Idc.removeDevice(l, device) }
        catch (e: kotlinx.coroutines.CancellationException) { throw e }
        catch (e: Exception) { if (!(e is IdcError && e.code == 404)) failed = e }
    }
    failed?.let { throw it }
    // Only now: the computer is away from the servers.
    if (label != null) {
        val profile = sshProfileFor(label, KassentraData.devices(c).first())
        if (profile != null) deleteSshProfile(c, profile)
    }
}

/**
 * STOP (A3): every connected server closes its shifts and blocks AI, then AI tasks started from this app are stopped
 * on every machine. Returns how many servers and tasks were stopped; unreachable ones are skipped, not fatal.
 */
suspend fun stopAll(c: Context): Pair<Int, Int> = withContext(Dispatchers.IO) {
    val servers = Idc.links(c).count { l -> runCatching { Idc.stop(l) }.isSuccess }
    var tasks = 0
    runCatching { KassentraData.devices(c).first() }.getOrDefault(emptyList()).forEach { d ->
        runCatching { AiTasks.list(c, d.id).filter { it.running }.forEach { t -> runCatching { AiTasks.stop(c, d.id, t.id); tasks++ } } }
    }
    servers to tasks
}

/** One computer with an open access: it may be open on several servers. */
internal class OpenMachine(val label: String, val at: List<Pair<IdcLink, IdcDevice>>)

internal fun openMachines(active: List<Pair<IdcLink, IdcDevice>>): List<OpenMachine> =
    active.groupBy { (_, d) -> d.id }.values.map { OpenMachine(it.first().second.label, it) }.sortedBy { it.label.lowercase() }

/**
 * C423: STOP for one computer: its access closes on every server where it is open and the AI tasks started from this
 * app stop on it; the other computers are not touched. An access that has already ended is not an error.
 */
suspend fun stopMachine(c: Context, at: List<Pair<IdcLink, IdcDevice>>) = withContext(Dispatchers.IO) {
    var failed: Exception? = null
    at.forEach { (l, d) ->
        try { Idc.closeShift(l, d.id) }
        catch (e: kotlinx.coroutines.CancellationException) { throw e }
        catch (e: Exception) { if (!(e is IdcError && e.message == "no_shift")) failed = e }
    }
    runCatching {
        sshProfileFor(at.first().second.label, KassentraData.devices(c).first())?.let { profile ->
            AiTasks.list(c, profile.id).filter { it.running }.forEach { t -> runCatching { AiTasks.stop(c, profile.id, t.id) } }
        }
    }
    failed?.let { throw it }
}

/** Seconds left on a confirmation, from the server's clock at the last refresh. */
private fun secondsLeft(x: IdcConfirm, st: IdcState) = ((x.expires - st.serverNow) / 1000).coerceAtLeast(0)

@Composable
private fun idcMessage(e: Throwable): String {
    val chain = generateSequence(e) { it.cause }.take(6).toList()
    fun has(name: String) = chain.any { it.javaClass.name.endsWith(name) }
    return when {
        e is IdcError && e.reasonCode == "data_key_required" -> tr(R.string.c440_data_key)
        e is IdcError && e.reasonCode == "permit_required" -> tr(R.string.c430_required)
        e is IdcError && e.reasonCode == "clock" -> tr(R.string.c430_clock)
        e is IdcError && e.code == 401 -> tr(R.string.idc_error_disconnected)
        e is IdcError && e.message == "invalid_pairing" -> tr(R.string.idc_error_code_mismatch)
        e is IdcError && e.message == "invalid_arguments" -> tr(R.string.idc_error_check_values)
        e is IdcError && e.message == "invalid_code" -> tr(R.string.idc_error_code_expired)
        e is IdcError && e.message == "bad_origin" -> tr(R.string.idc_error_bad_origin)
        e is IdcError && e.message == "duplicate_origin" -> tr(R.string.idc_error_duplicate_origin)
        e is IdcError && e.message == "not_same_server" -> tr(R.string.idc_error_not_same_server)
        e is IdcError && e.message in listOf("expired", "no_extension") -> tr(R.string.idc_error_shift_changed)
        e is IdcError && e.message == "shift_busy" -> tr(R.string.idc_error_shift_busy)
        e is IdcError && e.message == "storage" -> tr(R.string.idc_error_save_failed)
        e is IdcError && e.code > 0 -> tr(R.string.idc_error_server_replied, e.message.orEmpty())
        has("SSLHandshakeException") || has("CertPathValidatorException") || has("SSLPeerUnverifiedException") ->
            tr(R.string.idc_error_certificate)
        has("UnknownHostException") -> tr(R.string.idc_error_host_not_found)
        has("SocketTimeoutException") -> tr(R.string.idc_error_timeout)
        has("ConnectException") -> tr(R.string.idc_error_refused)
        else -> tr(R.string.idc_error_no_connection, chain.last().javaClass.simpleName)
    }
}

/** One-time setup: server address + one-time code from /owner -> "Connect the phone app". */
@Composable
private fun IdcSetup(cancel: (() -> Unit)? = null, done: (IdcLink) -> Unit) {
    val c = LocalContext.current
    val scope = rememberCoroutineScope()
    var origin by rememberSaveable { mutableStateOf("") }
    var code by rememberSaveable { mutableStateOf("") }
    var title by rememberSaveable { mutableStateOf("") }
    var err by remember { mutableStateOf<Throwable?>(null) }
    var busy by remember { mutableStateOf(false) }
    Panel(highlight = cancel == null) {
        Txt(if (cancel == null) tr(R.string.idc_setup_title) else tr(R.string.idc_setup_title_another), 20, display = true, bold = true)
        Caption(tr(R.string.idc_setup_hint))
        Field(origin, { origin = it.trim() }, tr(R.string.idc_setup_server_address), singleLine = true, hint = "https://…", ltr = true)
        Field(code, { v -> code = v.uppercase().filter { it.isLetterOrDigit() || it == '-' }.take(11) }, tr(R.string.idc_setup_code),
            singleLine = true, mono = true, hint = "XXXXX-XXXXX", ltr = true)
        Field(title, { title = it.take(30) }, tr(R.string.idc_setup_name_optional), singleLine = true,
            hint = tr(R.string.idc_name_hint))
        err?.let { Txt(idcMessage(it), 14, LocalPalette.current.bad) }
        Action(if (busy) tr(R.string.idc_setup_connecting) else tr(R.string.common_action_connect), Modifier.fillMaxWidth(),
            kind = Kind.Primary, enabled = !busy && origin.isNotBlank() && code.count { it.isLetterOrDigit() } == 10) {
            busy = true; err = null
            scope.launch { try { done(Idc.pair(c, origin, code, title)) } catch (e: Exception) { err = e } finally { busy = false } }
        }
        if (cancel != null) {
            Caption(tr(R.string.idc_setup_cloud_hint))
            Action(tr(R.string.common_action_cancel), Modifier.fillMaxWidth()) { cancel() }
        }
    }
}

/** C414: what the owner opens for the AI. */
enum class OpenWhat { Computer, Both, Phone }

/** Shift preferences kept on the phone: length in minutes (5..720) and what to open. */
private object IdcPrefs {
    private fun sp(c: Context) = c.getSharedPreferences("idc", Context.MODE_PRIVATE)
    fun minutes(c: Context) = sp(c).getInt("minutes", 60).coerceIn(5, 720)
    /** The old "phone debugging" tick becomes "computer and phone". */
    fun what(c: Context): OpenWhat = OpenWhat.entries.getOrNull(sp(c).getInt("what", if (sp(c).getBoolean("phone", false)) 1 else 0)) ?: OpenWhat.Computer
    fun save(c: Context, minutes: Int, what: OpenWhat) = sp(c).edit().putInt("minutes", minutes).putInt("what", what.ordinal).apply()
}

@Composable
private fun duration(min: Int): String {
    val h = min / 60; val m = min % 60
    return listOfNotNull(if (h > 0) tr(R.string.idc_duration_hours, h) else null,
        if (m > 0) tr(R.string.idc_duration_minutes, m) else null).joinToString(" ")
}

@Composable
private fun CheckRow(checked: Boolean, label: String, note: String? = null, toggle: () -> Unit) {
    val p = LocalPalette.current
    Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).clickable(role = Role.Checkbox, onClick = toggle).padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Box(Modifier.size(24.dp).clip(RoundedCornerShape(7.dp)).then(if (checked) Modifier.background(p.accent) else Modifier)
            .border(1.5.dp, if (checked) p.accent else p.muted, RoundedCornerShape(7.dp)), contentAlignment = Alignment.Center) {
            if (checked) Txt("✓", 15, p.onAccent, bold = true)
        }
        Column(Modifier.weight(1f)) { Txt(label); note?.let { Caption(it) } }
    }
}

/** C414: one of several choices, with a line that says what it means. */
@Composable
private fun ChoiceRow(on: Boolean, label: String, note: String, pick: () -> Unit) {
    val p = LocalPalette.current
    Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).then(if (on) Modifier.background(p.raised) else Modifier)
        .border(1.dp, if (on) p.accent else p.line, RoundedCornerShape(12.dp))
        .clickable(role = Role.RadioButton, onClick = pick).semantics { selected = on }.padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Box(Modifier.size(20.dp).clip(CircleShape).border(1.5.dp, if (on) p.accent else p.muted, CircleShape), contentAlignment = Alignment.Center) {
            if (on) Box(Modifier.size(10.dp).clip(CircleShape).background(p.accent))
        }
        Column(Modifier.weight(1f)) { Txt(label, bold = on); Caption(note) }
    }
}

/**
 * C389: one button extends every open access at once (each on its own server); the machines are folded under
 * "By machine", the local server first, then the cloud, each with its own Extend.
 */
@Composable
private fun ExtendAll(active: List<Pair<IdcLink, IdcDevice>>, busy: Boolean, phone: (IdcLink, IdcDevice, Int?) -> Unit,
                      submit: (List<Triple<IdcLink, IdcDevice, Int>>) -> Unit) {
    val p = LocalPalette.current
    var open by remember { mutableStateOf(false) }
    var byMachine by remember { mutableStateOf(false) }
    var choice by remember { mutableIntStateOf(1) }
    var custom by remember { mutableStateOf("") }
    var now by remember { mutableLongStateOf(android.os.SystemClock.elapsedRealtime()) }
    LaunchedEffect(Unit) { while (true) { now = android.os.SystemClock.elapsedRealtime(); delay(5_000) } }
    val live = active.filter { (_, d) -> !d.readonly && d.epoch != null && (d.shiftUntil ?: 0L) > d.timeAt(now) }
    if (live.isEmpty()) return
    // The same computer may be open on two servers: for the owner it is one computer.
    val computers = live.distinctBy { (_, d) -> machineNameKey(d.label) }.size
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        if (!open) {
            Action(if (computers == 1) tr(R.string.common_action_extend) else tr(R.string.idc_extend_all, computers),
                Modifier.fillMaxWidth(), enabled = !busy) { open = true }
        } else {
            Segments(listOf(tr(R.string.idc_extend_plus_minutes, 15), tr(R.string.idc_extend_plus_hours, 1),
                tr(R.string.idc_extend_plus_hours, 4), tr(R.string.idc_duration_custom)), choice) { choice = it }
            if (choice == 3) Field(custom, { custom = it.filter(Char::isDigit).take(3) }, tr(R.string.idc_minutes_range), singleLine = true)
            val minutes = listOf(15, 60, 240).getOrNull(choice) ?: custom.toIntOrNull() ?: 0
            // C413: the time is added to the end of each access, so every computer gets its own new end.
            val take = live.mapNotNull { (l, d) -> ShiftTime.extend(d.timeAt(now), d.shiftUntil ?: 0L, minutes)?.let { Triple(l, d, it) } }
            if (minutes in 5..720) {
                extendLines(take.map { (_, d, e) -> d.label to e.until }) { L10n.time(it) }.forEach { (name, end) ->
                    Caption((name?.let { "$it: " } ?: "") + tr(R.string.idc_extend_new_end, end)) }
                if (take.size < live.size || take.any { it.third.capped }) Caption(tr(R.string.idc_extend_max))
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action(tr(R.string.common_action_cancel), Modifier.weight(1f)) { open = false }
                Action(tr(R.string.common_action_extend), Modifier.weight(1f), kind = Kind.Primary,
                    enabled = !busy && take.isNotEmpty()) { submit(take.map { (l, d, e) -> Triple(l, d, e.minutes) }); open = false }
            }
        }
        // C414: the phone (ADB) of an open access is one tap away on Home too; with several computers it is in "By machine".
        live.singleOrNull()?.let { (l, d) -> key(l.origin, d.id) { PhoneWindow(d, busy) { m -> phone(l, d, m) } } }
        if (live.size > 1) {
            Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).clickable(role = Role.Button) { byMachine = !byMachine }
                .padding(vertical = 6.dp), horizontalArrangement = Arrangement.Center) {
                Txt(tr(if (byMachine) R.string.idc_extend_by_machine_hide else R.string.idc_extend_by_machine), 14, p.accent)
            }
            if (byMachine) live.groupBy { (link, _) -> link.origin }
                .toList().sortedBy { (origin, _) -> Idc.isCloud(origin) }
                .forEach { (origin, list) ->
                    Caption(tr(if (Idc.isCloud(origin)) R.string.idc_group_cloud else R.string.idc_group_local, Idc.label(origin)))
                    list.forEach { (link, d) ->
                        key(link.origin, d.id) {
                            Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.raised)
                                .padding(horizontal = 12.dp, vertical = 10.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                    Txt(d.label, 15, bold = true, maxLines = 1)
                                    Caption(tr(R.string.idc_until_time, L10n.time(d.shiftUntil ?: 0L)))
                                }
                                ExtendShift(d, busy) { m -> submit(listOf(Triple(link, d, m))) }
                                PhoneWindow(d, busy) { m -> phone(link, d, m) }
                            }
                        }
                    }
                }
        }
    }
}

@Composable
private fun ExtendShift(d: IdcDevice, busy: Boolean, title: String? = null, submit: (Int) -> Unit) {
    val end = d.shiftUntil ?: return
    var expanded by remember(d.id, end) { mutableStateOf(false) }
    var choice by remember(d.id, end) { mutableIntStateOf(1) }
    var custom by remember(d.id, end) { mutableStateOf("") }
    if (!expanded) {
        Action(if (title == null) tr(R.string.common_action_extend) else tr(R.string.idc_extend_button_named, title),
            Modifier.fillMaxWidth(), enabled = !busy) { expanded = true }
        return
    }
    // The name is already in the head of the card; only a named button repeats it.
    title?.let { Txt(it, 15, bold = true) }
    Segments(listOf(tr(R.string.idc_extend_plus_minutes, 15), tr(R.string.idc_extend_plus_hours, 1),
        tr(R.string.idc_extend_plus_hours, 4), tr(R.string.idc_duration_custom)), choice) { choice = it }
    if (choice == 3) Field(custom, { custom = it.filter(Char::isDigit).take(3) },
        tr(R.string.idc_minutes_range), singleLine = true)
    val minutes = listOf(15, 60, 240).getOrNull(choice) ?: custom.toIntOrNull() ?: 0
    var now by remember { mutableLongStateOf(android.os.SystemClock.elapsedRealtime()) }
    LaunchedEffect(end) { while (true) { now = android.os.SystemClock.elapsedRealtime(); delay(5_000) } }
    val next = ShiftTime.extend(d.timeAt(now), end, minutes)
    if (minutes in 5..720) {
        if (next != null) Caption(tr(R.string.idc_extend_new_end, L10n.time(next.until)))
        if (next == null || next.capped) Caption(tr(R.string.idc_extend_max))
    }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Action(tr(R.string.common_action_cancel), Modifier.weight(1f)) { expanded = false }
        Action(tr(R.string.common_action_extend), Modifier.weight(1f), kind = Kind.Primary,
            enabled = !busy && next != null) { next?.let { submit(it.minutes) } }
    }
}

/** C413: the phone (ADB) of an open access: add it for an hour, four hours or to the end, or close it, without a new access. */
@Composable
private fun PhoneWindow(d: IdcDevice, busy: Boolean, submit: (Int?) -> Unit) {
    val p = LocalPalette.current
    val end = d.shiftUntil ?: return
    var open by remember(d.id, d.epoch, d.phoneUntil) { mutableStateOf(false) }
    var choice by remember(d.id, d.epoch) { mutableIntStateOf(0) }
    val state = when {
        !d.phoneControl -> tr(R.string.idc_phone_needs_server)
        d.phoneOnly -> tr(R.string.idc_phone_only_until, L10n.time(end))
        !d.phone -> tr(R.string.idc_phone_window_off)
        (d.phoneUntil ?: end) >= end -> tr(R.string.idc_phone_window_end)
        else -> tr(R.string.idc_phone_window_until, L10n.time(d.phoneUntil ?: end))
    }
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.raised).padding(horizontal = 12.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Txt(tr(R.string.idc_phone_window_title), 15, bold = true)
        Caption(state, if (d.phone) p.accent else p.muted)
        if (!d.phoneControl || d.phoneOnly) return@Column
        if (!open) {
            Action(tr(if (d.phone) R.string.idc_phone_window_change else R.string.idc_phone_window_add), Modifier.fillMaxWidth(), enabled = !busy) { open = true }
            return@Column
        }
        Segments(listOf(tr(R.string.idc_duration_hours, 1), tr(R.string.idc_duration_hours, 4), tr(R.string.idc_phone_window_to_end)), choice) { choice = it }
        Caption(tr(R.string.idc_phone_window_note))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Action(tr(R.string.common_action_cancel), Modifier.weight(1f)) { open = false }
            Action(tr(R.string.common_action_allow), Modifier.weight(1f), kind = Kind.Primary, enabled = !busy) { open = false; submit(listOf(60, 240, null)[choice]) }
        }
        if (d.phone) Action(tr(R.string.idc_phone_window_close), Modifier.fillMaxWidth(), kind = Kind.Danger, enabled = !busy) { open = false; submit(0) }
    }
}

@Composable
private fun PairingCard(link: IdcLink, request: PendingDevice, busy: Boolean, submit: (String?) -> Unit) {
    var name by remember(link, request) { mutableStateOf("") }
    Panel(highlight = true) {
        Txt(tr(R.string.idc_pairing_title), 16, bold = true)
        Ltr { Caption(link.origin) }
        Ltr { Txt(request.code, 30, bold = true) }
        Txt(tr(R.string.idc_pairing_hint), 15)
        Field(name, { name = it.take(40) }, tr(R.string.idc_pairing_name), singleLine = true)
        Action(tr(R.string.idc_pairing_pair), Modifier.fillMaxWidth(),
            kind = Kind.Primary, enabled = !busy && name.isNotBlank()) { submit(name.trim()) }
        Action(tr(R.string.common_action_reject), Modifier.fillMaxWidth(), enabled = !busy) { submit(null) }
    }
}

@Composable
fun HomePairing(directory: MachineDirectory) {
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<Throwable?>(null) }
    val scope = rememberCoroutineScope()
    directory.pairings.forEach { (link, request) ->
        key(link, request) {
            PairingCard(link, request, busy) { name ->
                if (!busy) {
                    busy = true
                    error = null
                    scope.launch {
                        try {
                            Idc.decideDevice(link, request, name)
                            directory.refresh++
                            directory.update(link, Result.success(Idc.state(link)))
                        } catch (e: Exception) { error = e }
                        finally { busy = false }
                    }
                }
            }
        }
    }
    error?.let { Caption(idcMessage(it)) }
}

@Composable
private fun AccessRequests(l: IdcLink, requests: List<IdcRequest>, busy: Boolean, act: (suspend () -> Unit) -> Unit) {
    val p = LocalPalette.current
    requests.forEach { r ->
        var phone by remember(l.origin, r) { mutableStateOf(r.phone) }
        Panel(highlight = true) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(40.dp).clip(RoundedCornerShape(12.dp)).background(p.accentSoft), contentAlignment = Alignment.Center) { Icon(Glyph.Shield, p.accent, 22.dp) }
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Txt(r.client, 16, bold = true, maxLines = 1)
                    Caption(if (r.phone) tr(R.string.idc_request_access_with_phone, r.device, r.hours)
                        else tr(R.string.idc_request_access, r.device, r.hours))
                }
            }
            // C414: the AI did not ask for the phone; the owner may add it to this one request.
            if (!r.phone) CheckRow(phone, tr(R.string.idc_phone_debugging)) { phone = !phone }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action(tr(R.string.idc_deny_request), Modifier.weight(1f), enabled = !busy) { act { Idc.decide(l, r, false, false) } }
                Action(tr(R.string.common_action_allow), Modifier.weight(1f), kind = Kind.Primary, enabled = !busy) { act { Idc.decide(l, r, true, phone) } }
            }
        }
    }
}

/** AI access: requests first (they wait for the owner), then machines and shifts, then shift settings and servers. */
@Composable
fun IdcScreen(directory: MachineDirectory) {
    val c = LocalContext.current
    val p = LocalPalette.current
    val scope = rememberCoroutineScope()
    var links by remember { mutableStateOf(Idc.links(c)) }
    var sel by rememberSaveable { mutableStateOf(links.firstOrNull()?.origin) }
    var adding by remember { mutableStateOf(false) }
    var state by remember { mutableStateOf<IdcState?>(null) }
    var err by remember { mutableStateOf<Throwable?>(null) }
    var busy by remember { mutableStateOf(false) }
    var minutes by remember { mutableIntStateOf(IdcPrefs.minutes(c)) }
    var what by remember { mutableStateOf(IdcPrefs.what(c)) }
    var watch by remember { mutableStateOf(IdcWatch.enabled(c)) }
    var confirmForget by remember { mutableStateOf(false) }
    val askNotify = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { ok -> if (ok) { watch = true; IdcWatch.set(c, true) } }
    var custom by remember { mutableStateOf(minutes !in listOf(60, 480, 720)) }
    var hText by remember { mutableStateOf((minutes / 60).toString()) }
    var mText by remember { mutableStateOf((minutes % 60).toString()) }
    fun keep(m: Int, w: OpenWhat) { minutes = m; what = w; IdcPrefs.save(c, m, w) }
    val l = links.firstOrNull { it.origin == sel } ?: links.firstOrNull()
    if (l == null || adding) {
        IdcSetup(if (l == null) null else ({ adding = false })) { nl -> links = Idc.links(c); sel = nl.origin; adding = false; state = null; err = null; IdcWatch.start(c) }
        return
    }
    LaunchedEffect(l) {
        while (true) {
            try { state = Idc.state(l); err = null }
            catch (e: Exception) {
                err = e
                if (e is IdcError && e.code == 401) { Idc.forget(c, l.origin); links = Idc.links(c); state = null; return@LaunchedEffect }
            }
            delay(if (state?.confirms?.isNotEmpty() == true) 2_000 else 5_000)
        }
    }
    fun act(block: suspend () -> Unit) {
        if (busy) return
        busy = true
        scope.launch { try { block(); state = Idc.state(l); err = null } catch (e: Exception) { err = e } finally { busy = false } }
    }
    // C388: an action on one machine waits only for that machine; the other cards stay usable and do not grey out.
    var busyIds by remember { mutableStateOf(setOf<String>()) }
    fun actOn(id: String, block: suspend () -> Unit) {
        if (busy || id in busyIds) return
        busyIds = busyIds + id
        scope.launch { try { block(); state = Idc.state(l); err = null } catch (e: Exception) { err = e } finally { busyIds = busyIds - id } }
    }
    var stopNote by remember { mutableStateOf<String?>(null) }
    if (links.size > 1) {
        Section(tr(R.string.idc_servers_label))
        ServerSwitcher(links, l.origin) { x ->
            sel = x.origin; state = null; err = null; confirmForget = false
        }
        Caption(tr(R.string.idc_servers_note))
    }
    Row(verticalAlignment = Alignment.CenterVertically) {
        Badge(if (err != null) tr(R.string.common_state_offline) else if (state == null) tr(R.string.common_state_checking) else tr(R.string.common_state_online),
            if (err != null) p.bad else if (state == null) p.muted else p.ok)
        Spacer(Modifier.width(10.dp)); Box(Modifier.weight(1f)) { Ltr { Caption(l.origin.removePrefix("https://")) } }
        state?.takeIf { !it.stopped }?.let {
            Action(tr(R.string.idc_stop_all_short), kind = Kind.Danger, enabled = !busy) {
                act { val (sv, tk) = stopAll(c); stopNote = str(R.string.idc_stopped_summary, sv, tk) }
            }
        }
    }
    err?.let { e -> Panel { Txt(idcMessage(e), 14, p.bad) } }
    state?.let { st0 ->
        if (st0.stopped) Panel(highlight = true) {
            Txt(tr(R.string.idc_access_stopped_title), 18, p.bad, display = true, bold = true)
            Caption(tr(R.string.idc_access_stopped_note))
            Action(tr(R.string.common_action_resume), Modifier.fillMaxWidth(), kind = Kind.Primary, enabled = !busy) { stopNote = null; act { Idc.resume(l) } }
        }
        stopNote?.let { Caption(it) }
    }
    state?.takeIf { it.confirms.isNotEmpty() }?.let { st0 ->
        Section(tr(R.string.idc_section_confirm), trailing = { Badge(st0.confirms.size.toString(), p.warn) })
        st0.confirms.forEach { x -> ConfirmCard(x, st0, busy, { act { Idc.confirm(l, x.id, false) } }) {
            BiometricGate.check(c, str(R.string.idc_bio_title)) { act { Idc.confirm(l, x.id, true) } } } }
    }

    val total = (hText.toIntOrNull() ?: 0) * 60 + (mText.toIntOrNull() ?: 0)
    val effective = if (custom) total else minutes
    val st = state
    if (st != null) AccessRequests(l, st.requests, busy, ::act)
    Section(tr(R.string.idc_section_open))
    Panel {
        Segments(listOf(duration(60), duration(480), duration(720), tr(R.string.idc_duration_custom)),
            if (custom) 3 else listOf(60, 480, 720).indexOf(minutes).coerceAtLeast(0)) { i ->
            if (i == 3) custom = true else { custom = false; keep(listOf(60, 480, 720)[i], what) }
        }
        if (custom) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                Field(hText, { hText = it.filter(Char::isDigit).take(2) }, tr(R.string.idc_hours), singleLine = true, modifier = Modifier.weight(1f))
                Field(mText, { mText = it.filter(Char::isDigit).take(3) }, tr(R.string.idc_minutes), singleLine = true, modifier = Modifier.weight(1f))
            }
            LaunchedEffect(total) { if (total in 5..720 && total != minutes) keep(total, what) }
            if (total !in 5..720) Txt(tr(R.string.idc_shift_range), 13, p.bad)
        }
        ChoiceRow(what == OpenWhat.Computer, tr(R.string.idc_open_what_computer), tr(R.string.idc_open_what_computer_note)) { keep(minutes, OpenWhat.Computer) }
        ChoiceRow(what == OpenWhat.Both, tr(R.string.idc_open_what_both), tr(R.string.idc_open_what_both_note)) { keep(minutes, OpenWhat.Both) }
        ChoiceRow(what == OpenWhat.Phone, tr(R.string.idc_open_what_phone), tr(R.string.idc_open_what_phone_note)) { keep(minutes, OpenWhat.Phone) }
    }

    if (st != null) {
        st.pendingDevices.forEach { request ->
            key(l, request) {
                PairingCard(l, request, busy) { name ->
                    act { Idc.decideDevice(l, request, name); directory.refresh++ }
                }
            }
        }
        if (st.extensions.isNotEmpty())
            Section(tr(R.string.idc_section_requests), trailing = { Badge(st.extensions.size.toString(), p.warn) })
        st.extensions.forEach { x ->
            Panel(highlight = true) {
                Txt(tr(R.string.idc_requests_extension, x.client), 16, bold = true)
                Caption(tr(R.string.idc_extension_details, x.device, duration(x.minutes), L10n.time(st.serverNow + x.minutes * 60_000L)))
                if (x.reason.isNotBlank()) Txt(x.reason, 14)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Action(tr(R.string.common_action_no), Modifier.weight(1f), enabled = !busy) { act { Idc.extension(l, x.id, false, x.minutes, x.deviceId.ifEmpty { x.device }) } }
                    Action(tr(R.string.common_action_extend), Modifier.weight(1f), kind = Kind.Primary, enabled = !busy) { act { Idc.extension(l, x.id, true, x.minutes, x.deviceId.ifEmpty { x.device }) } }
                }
            }
        }

        Section(tr(R.string.idc_section_machines))
        if (st.devices.isEmpty()) Caption(tr(R.string.idc_no_machines))
        st.devices.forEach { d ->
            key(l.origin, d.id) {
                ShiftPanel(l, d, busy || d.id in busyIds, effective, what, { b -> actOn(d.id, b) }, st.safety.names) { show, close ->
                    RemoveComputer(d, busy || d.id in busyIds, show, close) { actOn(d.id) { try { removeComputer(c, d.id, d.label.takeIf { name ->
                        // The same computer connected again under a new key still needs its SSH profile.
                        st.devices.none { it.id != d.id && machineNameKey(it.label) == machineNameKey(name) } }) } finally { directory.refresh++ } } }
                }
            }
        }
        Scenarios()
    } else if (err == null) Caption(tr(R.string.common_state_loading))

    state?.let { st0 -> SafetyRules(st0.safety, busy) { off, custom -> act { Idc.saveSafety(l, off, custom) } } }

    Section(tr(R.string.idc_section_servers))
    var serversOpen by rememberSaveable { mutableStateOf(false) }
    if (!serversOpen) { Action(tr(R.string.idc_servers_manage), Modifier.fillMaxWidth()) { serversOpen = true } } else {
    var editing by remember(l.origin) { mutableStateOf(false) }
    var newName by remember(l.origin) { mutableStateOf(l.name ?: "") }
    var newAddr by remember(l.origin) { mutableStateOf(l.origin) }
    var editErr by remember(l.origin) { mutableStateOf<Throwable?>(null) }
    var saving by remember(l.origin) { mutableStateOf(false) }
    if (editing) Panel {
        Field(newName, { newName = it.take(30) }, tr(R.string.idc_server_name), singleLine = true,
            hint = tr(R.string.idc_name_hint))
        Caption(tr(R.string.idc_server_name_note, Idc.defaultName(l.origin)))
        Field(newAddr, { newAddr = it.trim().take(200); editErr = null }, tr(R.string.idc_setup_server_address), singleLine = true)
        Caption(tr(R.string.idc_server_address_note))
        editErr?.let { Caption(idcMessage(it)) }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Action(tr(R.string.common_action_cancel), Modifier.weight(1f)) {
                editing = false; newName = l.name ?: ""; newAddr = l.origin; editErr = null
            }
            Action(if (saving) tr(R.string.net_working) else tr(R.string.common_action_save), Modifier.weight(1f), kind = Kind.Primary) {
                if (saving) return@Action
                saving = true; editErr = null
                scope.launch {
                    runCatching { Idc.edit(c, l.origin, newAddr, newName) }
                        .onSuccess { to -> links = Idc.links(c); sel = to; state = null; err = null; editing = false; IdcWatch.start(c) }
                        .onFailure { editErr = it }
                    saving = false
                }
            }
        }
    } else Action(tr(R.string.idc_edit_server, Idc.label(l.origin)), Modifier.fillMaxWidth()) { editing = true }
    if (!editing) ConnectAi(l.origin)
    Action(tr(R.string.idc_add_server), Modifier.fillMaxWidth(), icon = Glyph.Plus) { adding = true }
    Action(if (confirmForget) tr(R.string.idc_really_disconnect_server, Idc.label(l.origin)) else tr(R.string.idc_disconnect_server),
        Modifier.fillMaxWidth(), kind = Kind.Danger) {
        if (!confirmForget) { confirmForget = true; return@Action }
        Idc.forget(c, l.origin); links = Idc.links(c); sel = links.firstOrNull()?.origin; state = null; err = null; confirmForget = false
        if (links.isEmpty()) IdcWatch.stop(c) else IdcWatch.start(c)
    }
    Caption(tr(R.string.idc_revoke_note))
    }
}

/**
 * The servers of the phone: the name of every one and what it is. The cloud is the address of Cloudflare, every
 * other address is the computer of the owner. The chosen server is marked.
 */
@Composable
private fun ServerSwitcher(links: List<IdcLink>, active: String, pick: (IdcLink) -> Unit) {
    val p = LocalPalette.current
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        links.forEach { link ->
            val on = link.origin == active
            Column(Modifier.weight(1f).clip(RoundedCornerShape(12.dp))
                .then(if (on) Modifier.background(p.accentSoft) else Modifier)
                .border(1.dp, if (on) p.accent.copy(alpha = .8f) else p.line, RoundedCornerShape(12.dp))
                .semantics { this.selected = on }
                .clickable(role = Role.Tab) { pick(link) }
                .padding(horizontal = 10.dp, vertical = 8.dp)) {
                Txt(Idc.label(link.origin), 14, if (on) p.accent else p.ink, bold = on, maxLines = 1)
                Caption(if (Idc.isCloud(link.origin)) tr(R.string.idc_server_cloud) else tr(R.string.idc_server_local))
            }
        }
    }
}

/** One dangerous action waiting for the owner: who, where, the exact command, why it is flagged, time left. */
@Composable
private fun ConfirmCard(x: IdcConfirm, st: IdcState, busy: Boolean, deny: () -> Unit, allow: () -> Unit) {
    val p = LocalPalette.current
    Panel(highlight = true) {
        val count = remember(x.detail) { x.detail.codePointCount(0, x.detail.length) }
        val client = visibleText(x.client)
        if (client.isNotBlank()) {
            Txt(if (x.device.isNotEmpty()) tr(R.string.idc_wants_to_run_on, client, visibleText(x.device))
                else tr(R.string.idc_wants_to_run, client), 15, bold = true)
        } else if (x.device.isNotBlank()) Txt(visibleText(x.device), 15, bold = true)
        val wait = Regex("^wait (\\d{1,3}) s$").find(x.mode)?.groupValues?.get(1)
        if (x.mode.isNotBlank()) Caption(when {
            x.mode == "background" -> tr(R.string.c421_mode_background)
            wait != null -> tr(R.string.c421_mode_wait, wait)
            else -> visibleText(x.mode)
        })
        Txt(trPlural(R.plurals.c420_chars, count, count), 14, bold = true)
        val scope = rememberCoroutineScope()
        val scroll = remember(x) { androidx.compose.foundation.ScrollState(0) }
        var reviewed by remember(x) { mutableStateOf(!needsReview(x.detail)) }
        val atEnd by remember(scroll) { derivedStateOf { reviewAtEnd(scroll.value, scroll.maxValue) } }
        LaunchedEffect(scroll, atEnd) {
            if (atEnd) reviewed = true
        }
        if (!reviewed) Caption(tr(R.string.c420_scroll), p.warn)
        val detail = remember(x.detail) { visibleText(x.detail) }
        Box(Modifier.fillMaxWidth().heightIn(max = 280.dp).clip(RoundedCornerShape(10.dp))
            .background(p.console).verticalScroll(scroll).padding(10.dp)) {
            Ltr { Txt(detail, 14, mono = true) }
        }
        Caption(tr(R.string.idc_confirmation_left, x.categories.map { categoryName(it, st.safety.names[it] ?: it) }.joinToString(" · "), secondsLeft(x, st).toInt()), p.warn)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Action(tr(R.string.common_action_deny), Modifier.weight(1f), kind = Kind.Danger, enabled = !busy, onClick = deny)
            // C425: a long command is shown to its end first; the button says so instead of a grey "Allow".
            if (reviewed) Action(tr(R.string.common_action_allow), Modifier.weight(1f), kind = Kind.Primary, enabled = !busy, onClick = allow)
            else Action(tr(R.string.c425_to_end), Modifier.weight(1f), kind = Kind.Primary, enabled = !busy) {
                scope.launch { scroll.animateScrollTo(scroll.maxValue, tween(1200)) }
            }
        }
    }
}

/**
 * Which kinds of AI actions need the owner's confirmation, plus the owner's own words.
 *
 * The block is closed at the start and opens on a tap on its header; in the closed state it shows how many kinds
 * are on. The own words of the owner are held while the block is closed, so they are not lost.
 */
/** Names of the kinds of commands in the app language; the server's own (Russian) name is the fallback. */
@Composable
fun categoryName(id: String, fallback: String): String = when (id) {
    "delete" -> tr(R.string.idc_cat_delete)
    "sudo" -> tr(R.string.idc_cat_sudo)
    "power" -> tr(R.string.idc_cat_power)
    "git" -> tr(R.string.idc_cat_git)
    "install" -> tr(R.string.idc_cat_install)
    "system" -> tr(R.string.idc_cat_system)
    "disk" -> tr(R.string.idc_cat_disk)
    "agent" -> tr(R.string.idc_cat_agent)
    "build" -> tr(R.string.idc_cat_build)
    "script" -> tr(R.string.idc_cat_script)
    "hidden" -> tr(R.string.idc_cat_hidden)
    else -> fallback
}

@Composable
private fun SafetyRules(sf: IdcSafety, busy: Boolean, save: (List<String>, List<String>) -> Unit) {
    var open by rememberSaveable { mutableStateOf(false) }
    var draft by remember { mutableStateOf<String?>(null) }
    val words = draft ?: sf.custom.joinToString("\n")
    fun normalize(text: String) = text.lines().map { it.trim() }.filter { it.length >= 2 }.distinct().take(40)
    // The saved words have come back from the server: the draft is not needed any more.
    LaunchedEffect(sf.custom, draft) { if (draft != null && normalize(draft!!) == sf.custom) draft = null }
    val total = sf.names.keys.count { it != "custom" }
    val on = sf.names.keys.count { it != "custom" && it !in sf.off }
    Panel {
        Collapse(tr(R.string.idc_section_safety), tr(R.string.idc_safety_configure, on, total), open) { open = !open }
        if (open) {
            Caption(tr(R.string.idc_safety_note))
            sf.names.filterKeys { it != "custom" }.forEach { (id, name) ->
                CheckRow(id !in sf.off, categoryName(id, name)) { save(if (id in sf.off) sf.off - id else sf.off + id, sf.custom) }
            }
            Field(words, { draft = it.take(2000) }, tr(R.string.idc_safety_own_words), singleLine = false,
                hint = tr(R.string.idc_safety_own_words_hint))
            val list = normalize(words)
            Action(tr(R.string.idc_safety_save_words), Modifier.fillMaxWidth(), kind = Kind.Primary, enabled = !busy && list != sf.custom) { save(sf.off, list) }
        }
    }
}

/** Summary of all connected servers for the home hero. */
data class HeroState(val pending: Int, val shifts: Int, val online: Int, val machines: Int, val nextEnd: Long?, val error: Throwable?,
    val confirms: Int = 0, val stopped: Boolean = false, val active: List<Pair<IdcLink, IdcDevice>> = emptyList(),
    val remote: List<RemoteMachine> = emptyList())

class MachineDirectory(val links: List<IdcLink>) {
    var hero by mutableStateOf<HeroState?>(null)
        private set
    var refresh by mutableIntStateOf(0)
    var complete by mutableStateOf(false)
        private set
    var pairings by mutableStateOf<List<Pair<IdcLink, PendingDevice>>>(emptyList())
        private set
    private val states = mutableMapOf<IdcLink, IdcState>()
    private val errors = mutableMapOf<IdcLink, Throwable>()

    fun machines(ssh: List<String>) = mergeMachines(ssh, hero?.remote.orEmpty(),
        { it.device.id }, { it.device.label }, { it.priority })

    // Main thread only. Replace one server's snapshot, including an empty device list.
    fun update(link: IdcLink, result: Result<IdcState>) {
        if (link !in links) return
        result.fold({ state ->
            val previous = states[link]
            if (state.serverNow > 0 && state.serverNow < (previous?.serverNow ?: 0L)) return
            states[link] = state
            errors.remove(link)
        }, { errors[link] = it })
        complete = states.size == links.size && errors.isEmpty()
        val ok = links.filterNot { it in errors }.mapNotNull { states[it] }
        pairings = links.filterNot { it in errors }.flatMap { link ->
            states[link]?.pendingDevices.orEmpty().map { link to it }
        }
        val remote = links.flatMap { server ->
            val state = states[server] ?: return@flatMap emptyList()
            state.devices.map { d ->
                val waiting = state.requests.filter { r ->
                    if (r.deviceId.isNotEmpty()) r.deviceId == d.id
                    else state.devices.singleOrNull { it.label == r.device } == d
                }
                RemoteMachine(server, d, server !in errors, waiting)
            }
        }
        val devs = mergeMachines(emptyList(), remote, { it.device.id }, { it.device.label },
            { it.priority }).map { it.device }
        hero = HeroState(ok.sumOf { it.requests.size + it.extensions.size },
            devs.count { it.shiftUntil != null }, devs.count { it.online }, devs.size,
            devs.mapNotNull { it.shiftUntil }.minOrNull(), if (ok.isEmpty()) errors.values.firstOrNull() else null,
            ok.sumOf { it.confirms.size }, ok.isNotEmpty() && ok.all { it.stopped },
            remote.filter { it.fresh && it.device.epoch != null }.map { it.link to it.device }, remote)
    }
}

@Composable
fun rememberDirectory(visible: Boolean, screen: Screen): MachineDirectory {
    val ls = Idc.links(LocalContext.current)
    val directory = remember(ls) { MachineDirectory(ls) }
    if (visible && ls.isNotEmpty()) {
        LaunchedEffect(directory) {
            IdcWatch.snapshots.collect { (link, state) -> directory.update(link, Result.success(state)) }
        }
        val page = screen.takeIf { it == Screen.Home || it == Screen.Machines }
        LaunchedEffect(directory, directory.refresh, page) {
            for (link in ls) launch {
                while (true) {
                    val result = runCatching { Idc.state(link) }
                    ensureActive()
                    directory.update(link, result)
                    delay(if (page == null) 30_000L else if (result.isFailure) 3_000L else 10_000L)
                }
            }
        }
    }
    return directory
}

/**
 * Home hero: the one animated element of the app — a radar pulse around the shield, coloured by state
 * (cyan calm, amber waiting for the owner, red no connection). Motion stops when system animations are off.
 */
@Composable
fun IdcHero(directory: MachineDirectory, open: () -> Unit) {
    val c = LocalContext.current
    val p = LocalPalette.current
    val ls = directory.links
    var stopping by remember { mutableStateOf(false) }
    var choosing by remember { mutableStateOf(false) }
    var extending by remember { mutableStateOf(false) }
    var extendError by remember { mutableStateOf<Throwable?>(null) }
    val scope = rememberCoroutineScope()
    val h = directory.hero
    val tone = when {
        ls.isEmpty() -> p.accent
        h == null -> p.muted
        h.error != null -> p.bad
        h.stopped -> p.bad
        h.confirms > 0 || h.pending > 0 -> p.warn
        h.shifts > 0 -> p.ok  // AI is on shift: the whole hero turns green
        else -> p.accent
    }
    val working = h != null && h.error == null && !h.stopped && h.confirms == 0 && h.pending == 0 && h.shifts > 0
    val title = when {
        ls.isEmpty() -> tr(R.string.idc_hero_connect_server)
        h == null -> tr(R.string.idc_hero_checking)
        h.error != null -> tr(R.string.idc_hero_unreachable)
        h.stopped -> tr(R.string.idc_hero_ai_stopped)
        h.confirms > 0 -> trPlural(R.plurals.idc_hero_actions_to_confirm, h.confirms, h.confirms)
        h.pending > 0 -> trPlural(R.plurals.idc_hero_requests_waiting, h.pending, h.pending)
        h.shifts > 0 -> tr(R.string.idc_hero_ai_at_work)
        else -> tr(R.string.idc_hero_all_quiet)
    }
    val note = when {
        ls.isEmpty() -> tr(R.string.idc_hero_once)
        h == null -> tr(R.string.idc_hero_asking)
        h.error != null -> idcMessage(h.error)
        h.stopped -> tr(R.string.idc_hero_all_shifts_closed)
        h.confirms > 0 -> tr(R.string.idc_hero_risky_action)
        h.pending > 0 -> tr(R.string.idc_hero_access_requested)
        h.shifts > 0 -> tr(R.string.idc_hero_shift_until, L10n.time(h.nextEnd ?: 0))
        else -> tr(R.string.idc_hero_no_access)
    }
    // C354 "Pulse": the ring shows how much of the access is left; the state stands in the middle in words.
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(Unit) { while (true) { delay(20_000); now = System.currentTimeMillis() } }
    val left = if (working) ((h?.nextEnd ?: 0L) - now).coerceAtLeast(0L) else 0L
    // The full ring is the nearest usual length of an access (1, 2, 8 or 12 hours) that holds what is left.
    val span = listOf(1L, 2L, 8L, 12L, 24L).map { it * 3_600_000L }.firstOrNull { it >= left } ?: left.coerceAtLeast(1L)
    val fraction = if (working) (left.toFloat() / span).coerceIn(0.02f, 1f) else if (h?.stopped == true) 0f else 1f
    val ringLabel = tr(R.string.idc_pulse_left)
    val shape = RoundedCornerShape(24.dp)
    Column(Modifier.fillMaxWidth().clip(shape).background(p.surface)
        .border(1.dp, if (tone == p.accent || tone == p.ok) p.line else tone.copy(alpha = .5f), shape)
        .clickable(role = Role.Button, onClick = open).padding(horizontal = 18.dp, vertical = 20.dp),
        horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Box(Modifier.size(176.dp), contentAlignment = Alignment.Center) {
            val track = p.raised
            val ring = if (working) p.accent else tone
            Canvas(Modifier.fillMaxSize()) {
                val w = 10.dp.toPx()
                val inset = w / 2
                val arcSize = androidx.compose.ui.geometry.Size(size.width - w, size.height - w)
                val tl = androidx.compose.ui.geometry.Offset(inset, inset)
                drawArc(track, 0f, 360f, false, tl, arcSize, style = androidx.compose.ui.graphics.drawscope.Stroke(w))
                if (fraction > 0f) drawArc(ring, -90f, 360f * fraction, false, tl, arcSize,
                    style = androidx.compose.ui.graphics.drawscope.Stroke(w, cap = androidx.compose.ui.graphics.StrokeCap.Round))
            }
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                if (working) {
                    val mins = (left / 60_000L).toInt()
                    Caption(ringLabel)
                    Txt("%d:%02d".format(mins / 60, mins % 60), 40, mono = true, bold = true)
                    Caption(L10n.time(h?.nextEnd ?: 0L))
                } else Radar(tone, 64.dp, false)
            }
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Txt(title, 22, display = true, bold = true, color = if (h?.stopped == true || h?.error != null) p.bad else p.ink)
            Txt(note, 14, p.muted)
            if (h != null && h.error == null) Caption(tr(R.string.idc_pulse_online, h.online, h.machines))
        }
        h?.active?.takeIf { it.isNotEmpty() }?.let { active ->
            ExtendAll(active, extending || stopping, { link, device, m ->
                extending = true
                extendError = null
                scope.launch {
                    try { Idc.phone(link, device.id, requireNotNull(device.epoch), m) }
                    catch (e: Exception) { extendError = e }
                    finally { extending = false; directory.refresh++ }
                }
            }) { list ->
                extending = true
                extendError = null
                scope.launch {
                    try {
                        // A server that does not answer must not keep the others from being prolonged.
                        list.forEach { (link, device, m) ->
                            try { Idc.extend(link, device.id, requireNotNull(device.epoch), m) }
                            catch (e: kotlinx.coroutines.CancellationException) { throw e }
                            catch (e: Exception) { extendError = e }
                        }
                    }
                    finally { extending = false; directory.refresh++ }
                }
            }
        }
        extendError?.let { Caption(idcMessage(it), p.bad) }
        val waiting = (h?.pending ?: 0) + (h?.confirms ?: 0)
        val machines = openMachines(h?.active.orEmpty())
        val canStop = h != null && h.error == null && !h.stopped && (h.shifts > 0 || waiting > 0)
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Action(when {
                ls.isEmpty() -> tr(R.string.common_action_connect)
                waiting > 0 -> tr(R.string.idc_hero_review)
                else -> tr(R.string.idc_hero_open_access)
            }, Modifier.weight(1f), kind = if (ls.isEmpty() || waiting > 0 || h?.shifts == 0) Kind.Primary else Kind.Normal) { open() }
            if (canStop) Action(if (stopping) tr(R.string.idc_hero_stopping) else tr(if (machines.size > 1) R.string.idc_stop_all_short else R.string.common_action_stop),
                Modifier.widthIn(min = 96.dp), kind = Kind.Danger, enabled = !stopping) {
                stopping = true
                scope.launch { try { stopAll(c) } finally { stopping = false; directory.refresh++ } }
            }
        }
        // C423: with several computers open, one of them can be stopped without touching the others.
        if (canStop && machines.size > 1) Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp))
            .clickable(role = Role.Button, enabled = !stopping) { choosing = true }.padding(vertical = 6.dp),
            horizontalArrangement = Arrangement.Center) { Txt(tr(R.string.c423_stop_one), 14, p.bad) }
        if (choosing) ConfirmDialog(tr(R.string.c423_stop_one_title), listOf(tr(R.string.c423_stop_one_note)),
            machines.map { m ->
                DialogAction(m.label, Kind.Danger) {
                    choosing = false
                    stopping = true
                    extendError = null
                    scope.launch {
                        try { stopMachine(c, m.at) }
                        catch (e: kotlinx.coroutines.CancellationException) { throw e }
                        catch (e: Exception) { extendError = e }
                        finally { stopping = false; directory.refresh++ }
                    }
                }
            } + DialogAction(tr(R.string.common_action_cancel)) { choosing = false }) { choosing = false }
    }
}

@Composable
private fun HeroStat(label: String, value: String, color: Color, modifier: Modifier) {
    val p = LocalPalette.current
    Column(modifier.clip(RoundedCornerShape(14.dp)).background(p.raised).padding(horizontal = 12.dp, vertical = 10.dp)) {
        Rolling(value, value.substringBefore('/').toFloatOrNull() ?: 0f, 24, color)
        Caption(label)
    }
}

/** Shield core with two rings expanding and fading, like the splash film's pulse. */
@Composable
private fun Radar(tone: Color, size: androidx.compose.ui.unit.Dp, active: Boolean = false) {
    val still = reducedMotion()
    val waves = if (active) 3 else 2
    val inf = rememberInfiniteTransition(label = "radar")
    val t = if (still) 0.35f else inf.animateFloat(0f, 1f,
        infiniteRepeatable(tween(if (active) 2100 else 2600, easing = LinearEasing)), label = "pulse").value
    // While AI works the shield breathes gently in step with the waves.
    val beat = if (still || !active) 1f else inf.animateFloat(.92f, 1.06f,
        infiniteRepeatable(tween(1050, easing = FastOutSlowInEasing), RepeatMode.Reverse), label = "beat").value
    Box(Modifier.size(size), contentAlignment = Alignment.Center) {
        Canvas(Modifier.fillMaxSize()) {
            val r = this.size.minDimension / 2
            for (k in 0 until waves) {
                val f = (t + k.toFloat() / waves) % 1f
                drawCircle(tone.copy(alpha = (1f - f) * .55f), r * (.42f + .58f * f), style = Stroke(2.dp.toPx()))
            }
            drawCircle(tone.copy(alpha = if (active) .24f else .18f), r * .42f * beat)
            drawCircle(tone.copy(alpha = .9f), r * .42f * beat, style = Stroke(1.5.dp.toPx()))
        }
        Icon(Glyph.Shield, tone, size * .34f * beat)
    }
}


/** Removal in two steps: the first tap only explains what happens. */
@Composable
private fun RemoveComputer(d: IdcDevice, busy: Boolean, show: Boolean, close: () -> Unit, remove: () -> Unit) {
    // C400: a window, so the question is always in sight (inside the card it could open below the screen edge).
    if (!show) return
    ConfirmDialog(tr(R.string.idc_remove_computer_question, d.label), listOf(tr(R.string.idc_remove_computer_note)), listOf(
        DialogAction(tr(R.string.common_action_remove), Kind.Danger) { if (!busy) { close(); remove() } },
        DialogAction(tr(R.string.common_action_cancel)) { close() }), close)
}

/** C400: a new name for the computer, on every server at once. */
@Composable
private fun RenameComputer(d: IdcDevice, busy: Boolean, show: Boolean, close: () -> Unit, rename: (String) -> Unit) {
    if (!show) return
    val p = LocalPalette.current
    var name by remember(d.id) { mutableStateOf(d.label) }
    val clean = name.trim()
    val ok = COMPUTER_NAME.matches(clean) && clean != d.label
    AppDialog(onDismissRequest = close) {
        val shape = RoundedCornerShape(22.dp)
        Column(Modifier.fillMaxWidth().clip(shape).background(p.surface).border(1.dp, p.line, shape).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Txt(tr(R.string.idc_rename_computer_title, d.label), 18, display = true, bold = true)
            Field(name, { name = it.take(40) }, tr(R.string.idc_rename_computer_field), singleLine = true)
            Caption(tr(R.string.idc_rename_computer_note))
            Action(tr(R.string.common_action_save), Modifier.fillMaxWidth(), kind = Kind.Primary, enabled = ok && !busy) { close(); rename(clean) }
            Action(tr(R.string.common_action_cancel), Modifier.fillMaxWidth()) { close() }
        }
    }
}

@Composable
private fun ShiftPanel(l: IdcLink, d: IdcDevice, busy: Boolean, effective: Int, what: OpenWhat,
                       act: (suspend () -> Unit) -> Unit, names: Map<String, String> = emptyMap(), removable: Boolean = true,
                       extra: @Composable (show: Boolean, close: () -> Unit) -> Unit = { _, _ -> }) {
    val p = LocalPalette.current
    var menu by remember(d.id) { mutableStateOf("") }  // C354: "", "journal", "rules", "schedule", "rename" (C400), "remove"
    val ctx = LocalContext.current
    Panel(highlight = d.shiftUntil != null) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Txt(d.label, 17, display = true, bold = true, maxLines = 1)
                Caption(d.shiftUntil?.let {
                    when {
                        d.readonly -> tr(R.string.idc_readonly_until, L10n.dateTime(it))
                        d.phoneOnly -> tr(R.string.idc_phone_only_until, L10n.time(it))
                        d.phone && d.phoneUntil != null && d.phoneUntil < it -> tr(R.string.idc_shift_until_phone_until, L10n.time(it), L10n.time(d.phoneUntil))
                        d.phone -> tr(R.string.idc_shift_until_with_phone, L10n.time(it))
                        else -> tr(R.string.idc_shift_until, L10n.time(it))
                    }
                } ?: tr(R.string.idc_no_ai_access))
                if (d.rules.any) Caption(tr(R.string.idc_rules_on), p.info)
            }
            Badge(if (d.online) tr(R.string.common_state_online) else tr(R.string.common_state_offline), if (d.online) p.ok else p.muted)
            Spacer(Modifier.width(4.dp))
            MachineMenu(d.label, removable) { menu = it }
        }
        AccessProtection(l, d, busy, act)
        if (d.shiftUntil != null) {
            if (!d.readonly) d.epoch?.let { epoch ->
                ExtendShift(d, busy) { m -> act { Idc.extend(l, d.id, epoch, m) } }
                if (!d.phoneOnly) PhoneWindow(d, busy) { m -> act { Idc.phone(l, d.id, epoch, m) } }
            }
            Action(tr(R.string.idc_close_shift), Modifier.fillMaxWidth(), kind = Kind.Danger, enabled = !busy) { act { Idc.closeShift(l, d.id) } }
        } else {
            val len = if (effective in 5..720) duration(effective) else "…"
            val known = what != OpenWhat.Phone || d.phoneOnlyControl
            Action(when (what) {
                OpenWhat.Computer -> tr(R.string.idc_open_shift, len)
                OpenWhat.Both -> tr(R.string.idc_open_shift_with_phone, len)
                OpenWhat.Phone -> tr(R.string.idc_open_phone_for, len)
            }, Modifier.fillMaxWidth(), kind = Kind.Primary, enabled = !busy && known && effective in 5..720) { act { Idc.openShift(l, d.id, effective, what) } }
            if (!known) Caption(tr(R.string.idc_phone_needs_server))
            ReadonlyAccess(busy) { m -> act { Idc.openReadonly(l, d.id, m) } }
        }
        AiJournal(l, d, menu == "journal") { menu = "" }
        MachineRules(d, names, busy, menu == "rules", { menu = "" }) { r -> act { Idc.saveRules(l, d.id, r) } }
        ScheduleButton(l, d, menu == "schedule") { menu = "" }
        RenameComputer(d, busy, menu == "rename", { menu = "" }) { name -> act { renameComputer(ctx, d.id, d.label, name) } }
        extra(menu == "remove") { menu = "" }
    }
}

/** C354: one ⋮ button per computer instead of a column of buttons; removing stands apart, in red. */
@Composable
private fun MachineMenu(name: String, removable: Boolean, pick: (String) -> Unit) {
    val p = LocalPalette.current
    var open by remember { mutableStateOf(false) }
    val label = tr(R.string.idc_machine_menu, name)
    Box {
        Box(Modifier.size(44.dp).clip(RoundedCornerShape(12.dp)).clickable(role = Role.Button, onClickLabel = label) { open = true }
            .semantics { contentDescription = label }, contentAlignment = Alignment.Center) { Icon(Glyph.Dots, p.ink, 20.dp) }
        if (open) AppPopup(alignment = Alignment.TopEnd, offset = androidx.compose.ui.unit.IntOffset(0, 130),
            onDismissRequest = { open = false }, properties = androidx.compose.ui.window.PopupProperties(focusable = true)) {
            Column(Modifier.width(250.dp).clip(RoundedCornerShape(16.dp)).background(p.raised)
                .border(1.dp, p.line, RoundedCornerShape(16.dp)).padding(6.dp)) {
                listOf("journal" to R.string.idc_journal_show, "rules" to R.string.idc_rules_open, "schedule" to R.string.idc_schedule_open,
                    "rename" to R.string.idc_rename_computer, "remove" to R.string.idc_remove_computer).filter { removable || it.first != "remove" }.forEach { (id, res) ->
                    if (id == "remove") Box(Modifier.fillMaxWidth().padding(vertical = 4.dp).height(1.dp).background(p.line))
                    Box(Modifier.fillMaxWidth().heightIn(min = 48.dp).clip(RoundedCornerShape(10.dp))
                        .clickable(role = Role.Button) { open = false; pick(id) }.padding(horizontal = 12.dp),
                        contentAlignment = Alignment.CenterStart) {
                        Txt(tr(res), 15, if (id == "remove") p.bad else p.ink)
                    }
                }
            }
        }
    }
}

/** Read-only access: the AI may read files and health for a day, a week or a month; nothing else. */
@Composable
private fun ReadonlyAccess(busy: Boolean, open: (Int) -> Unit) {
    var ask by remember { mutableStateOf(false) }
    if (!ask) {
        Action(tr(R.string.idc_readonly_open), Modifier.fillMaxWidth(), enabled = !busy) { ask = true }
        return
    }
    Caption(tr(R.string.idc_readonly_note))
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        listOf(1440 to R.string.idc_readonly_day, 10080 to R.string.idc_readonly_week, 43200 to R.string.idc_readonly_month).forEach { (m, label) ->
            Action(tr(label), Modifier.weight(1f), kind = Kind.Primary, enabled = !busy) { ask = false; open(m) }
        }
    }
    Action(tr(R.string.common_action_cancel), Modifier.fillMaxWidth()) { ask = false }
}

/** The owner's limits for this machine, in a window of their own. */
@Composable
private fun MachineRules(d: IdcDevice, names: Map<String, String>, busy: Boolean, show: Boolean, close: () -> Unit, save: (DeviceRules) -> Unit) {
    if (!show) return
    val p = LocalPalette.current
    var readonly by remember(d.id) { mutableStateOf(d.rules.readonly) }
    var workspaceOnly by remember(d.id) { mutableStateOf(d.rules.workspaceOnly) }
    var screen by remember(d.id) { mutableStateOf(d.rules.readonlyScreen) }
    var filesHome by remember(d.id) { mutableStateOf(d.rules.filesHome) }
    var deny by remember(d.id) { mutableStateOf(d.rules.deny.toSet()) }
    var folders by remember(d.id) { mutableStateOf(d.rules.folders.joinToString("\n")) }
    AppDialog(onDismissRequest = { close() }, wide = true) {
        val shape = RoundedCornerShape(22.dp)
        Column(Modifier.fillMaxWidth().padding(12.dp).clip(shape).background(p.surface).border(1.dp, p.line, shape)
            .verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Txt(tr(R.string.idc_rules_title, d.label), 18, display = true, bold = true)
            Caption(tr(R.string.idc_rules_note))
            CheckRow(readonly, tr(R.string.idc_rules_readonly), tr(R.string.idc_rules_readonly_note)) { readonly = !readonly }
            CheckRow(screen, tr(R.string.c430_screen), tr(R.string.c430_screen_note)) { screen = !screen }
            CheckRow(workspaceOnly, tr(R.string.idc_rules_workspace_only), tr(R.string.idc_rules_workspace_only_note)) { workspaceOnly = !workspaceOnly }
            // C378: where the AI file tools work. Commands are not changed by this.
            Txt(tr(R.string.idc_rules_files), 15, bold = true)
            Segments(listOf(tr(R.string.idc_rules_files_workspace), tr(R.string.idc_rules_files_home)), if (filesHome && !workspaceOnly) 1 else 0) {
                if (!workspaceOnly) filesHome = it == 1
            }
            Caption(tr(if (workspaceOnly) R.string.idc_rules_files_locked else R.string.idc_rules_files_note))
            Txt(tr(R.string.idc_rules_deny), 15, bold = true)
            names.filterKeys { it != "custom" }.ifEmpty { listOf("delete", "sudo", "power", "git", "install", "system", "disk").associateWith { it } }.forEach { (id, name) ->
                CheckRow(id in deny, categoryName(id, name)) { deny = if (id in deny) deny - id else deny + id }
            }
            Field(folders, { folders = it.take(4000) }, tr(R.string.idc_rules_folders), singleLine = false, ltr = true,
                hint = tr(R.string.idc_rules_folders_hint))
            Caption(tr(R.string.idc_rules_folders_note))
            val list = folders.lines().map { it.trim().trimEnd('/').removePrefix("./") }.filter { it.isNotEmpty() && !it.startsWith("/") && ".." !in it.split('/') }.distinct().take(20)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action(tr(R.string.common_action_cancel), Modifier.weight(1f)) { close() }
                Action(tr(R.string.common_action_save), Modifier.weight(1f), kind = Kind.Primary, enabled = !busy) {
                    close(); save(DeviceRules(readonly, deny.toList().sorted(), list, workspaceOnly, filesHome && !workspaceOnly, screen))
                }
            }
        }
    }
}

/** Access by schedule: the app opens it by itself on the chosen days and hours (needs the notifications service). */
@Composable
private fun ScheduleButton(l: IdcLink, d: IdcDevice, show: Boolean, close: () -> Unit) {
    val c = LocalContext.current
    val p = LocalPalette.current
    var current by remember(d.id) { mutableStateOf(ScheduleStore.of(c, l.origin, d.id)) }
    val label = current?.let { s ->
        val days = java.time.DayOfWeek.entries.filter { s.days and (1 shl (it.value - 1)) != 0 }
            .joinToString(" ") { it.getDisplayName(java.time.format.TextStyle.SHORT, L10n.current().locale) }
        tr(R.string.idc_schedule_on, days, AccessSchedule.formatTime(s.startMin), AccessSchedule.formatTime(s.endMin))
    }
    label?.let { Caption(it, p.info) }
    if (!show) return
    var days by remember(d.id) { mutableIntStateOf(current?.days ?: 31) }
    var from by remember(d.id) { mutableStateOf(AccessSchedule.formatTime(current?.startMin ?: 540)) }
    var to by remember(d.id) { mutableStateOf(AccessSchedule.formatTime(current?.endMin ?: 1080)) }
    var readonly by remember(d.id) { mutableStateOf(current?.readonly ?: false) }
    AppDialog(onDismissRequest = { close() }, wide = true) {
        val shape = RoundedCornerShape(22.dp)
        Column(Modifier.fillMaxWidth().padding(12.dp).clip(shape).background(p.surface).border(1.dp, p.line, shape)
            .verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Txt(tr(R.string.idc_schedule_title, d.label), 18, display = true, bold = true)
            Caption(tr(R.string.idc_schedule_note))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                java.time.DayOfWeek.entries.forEach { day ->
                    val bit = 1 shl (day.value - 1)
                    Action(day.getDisplayName(java.time.format.TextStyle.SHORT, L10n.current().locale), Modifier.weight(1f),
                        selected = days and bit != 0) { days = days xor bit }
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Field(from, { from = it.take(5) }, tr(R.string.idc_schedule_from), singleLine = true, modifier = Modifier.weight(1f), ltr = true)
                Field(to, { to = it.take(5) }, tr(R.string.idc_schedule_to), singleLine = true, modifier = Modifier.weight(1f), ltr = true)
            }
            CheckRow(readonly, tr(R.string.idc_rules_readonly), tr(R.string.idc_rules_readonly_note)) { readonly = !readonly }
            if (!IdcWatch.enabled(c)) Caption(tr(R.string.idc_schedule_needs_watch), p.bad)
            val a = AccessSchedule.parseTime(from); val b = AccessSchedule.parseTime(to)
            val ok = a != null && b != null && a != b && days in 1..127
            if (!ok) Caption(tr(R.string.idc_schedule_bad), p.bad)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (current != null) Action(tr(R.string.common_action_delete), Modifier.weight(1f), kind = Kind.Danger) {
                    ScheduleStore.remove(c, l.origin, d.id); current = null; close()
                }
                Action(tr(R.string.common_action_save), Modifier.weight(1f), kind = Kind.Primary, enabled = ok) {
                    val s = AccessSchedule(l.origin, d.id, days, a!!, b!!, readonly)
                    ScheduleStore.put(c, s); current = s; close()
                }
            }
            Action(tr(R.string.common_action_cancel), Modifier.fillMaxWidth()) { close() }
        }
    }
}

/** C326: one-tap scenarios for all the owner's Linux computers (over SSH, no AI). */
/** C377: the jobs of "All computers" live outside the screen: switching tabs or leaving the app does not stop them. */
object ScenarioRun {
    val scope = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Main)
    var busy by mutableStateOf(false)
    var title by mutableStateOf("")
    var lines by mutableStateOf<List<Pair<String, Boolean>>>(emptyList())
    /** C413: the check of every computer: its name and its facts; null = no answer. */
    var health by mutableStateOf<List<Pair<String, List<MachineAlerts.Finding>?>>>(emptyList())
    var progress by mutableIntStateOf(-1)
}

/** "UPDATED a -> b", "UPDATED b", "INSTALLED b", "BUSY" from the install script, in the app's language. */
internal fun updateLine(name: String, raw: String): String {
    Regex("""CODE:\s*(\S+)""").find(raw)?.let { return str(R.string.c443_installed, name, it.groupValues[1]) }
    Regex("""(?:UPDATED|INSTALLED)\s+(\S+)\s*->\s*(\S+)""").find(raw)?.let { m ->
        val (a, b) = m.destructured
        return if (a == b) str(R.string.idc_scen_upd_same, name, b) else str(R.string.idc_scen_upd_from_to, name, a, b)
    }
    Regex("""(?:UPDATED|INSTALLED)\s+(\S+)""").find(raw)?.let { return str(R.string.idc_scen_upd_done, name, it.groupValues[1]) }
    if (raw.contains("BUSY")) return str(R.string.idc_scen_upd_busy, name)
    return "$name: $raw"
}

@Composable
private fun Scenarios() {
    val c = LocalContext.current.applicationContext
    val p = LocalPalette.current
    var ask by remember { mutableStateOf(false) }
    var open by rememberSaveable { mutableStateOf(false) }
    var target by rememberSaveable { mutableStateOf("") }
    val all by remember { KassentraData.devices(c) }.collectAsState(initial = emptyList())
    val one = all.firstOrNull { it.id == target }
    suspend fun chosen(): List<Device> = runCatching { KassentraData.devices(c).first() }.getOrDefault(emptyList()).filter { one == null || it.id == one.id }
    Panel {
        Collapse(tr(R.string.c443_title), if (ScenarioRun.busy) ScenarioRun.title else tr(R.string.c443_summary), open) { open = !open }
        if (open) {
        Caption(tr(R.string.idc_scen_note))
        if (all.size > 1) Dropdown(one?.name ?: tr(R.string.idc_scen_title), listOf(DropdownItem(tr(R.string.idc_scen_title), one == null)) + all.map { DropdownItem(it.name, it.id == one?.id) },
            { target = if (it == 0) "" else all[it - 1].id; ask = false }, Modifier.fillMaxWidth(), tr(R.string.c443_computer), enabled = !ScenarioRun.busy)
        Action(tr(R.string.c443_check), Modifier.fillMaxWidth(), enabled = !ScenarioRun.busy) {
            ScenarioRun.busy = true; ScenarioRun.title = str(R.string.c443_check); ScenarioRun.lines = emptyList(); ScenarioRun.health = emptyList()
            ScenarioRun.scope.launch {
                // C347: Linux scripts; Windows is told apart by the computer itself, not by the owner's "OS" words.
                val list = chosen().filter { !it.os.contains("windows", true) && runCatching { !ServiceUpdate.isWindows(c, it) }.getOrDefault(true) }
                for (d in list) {
                    val found = runCatching { MachineAlerts.findings(MachineAlerts.parse(ShellChannel.run(c, d.id, MachineAlerts.SCRIPT, max = 8192, timeoutSec = 15))) }.getOrNull()
                    ScenarioRun.health = ScenarioRun.health + (d.name to found)
                }
                if (list.isEmpty()) ScenarioRun.lines = listOf(str(R.string.idc_scen_no_machines) to false)
                ScenarioRun.busy = false
            }
        }
        Action(tr(R.string.c443_version), Modifier.fillMaxWidth(), enabled = !ScenarioRun.busy) {
            ScenarioRun.busy = true; ScenarioRun.title = str(R.string.c443_version); ScenarioRun.lines = emptyList(); ScenarioRun.health = emptyList(); ScenarioRun.progress = -1
            ScenarioRun.scope.launch {
                val latest = ServiceUpdate.latest(c)
                val out = mutableListOf((latest?.let { str(R.string.c443_newest, it) } ?: str(R.string.idc_scen_no_bundle)) to (latest != null))
                ScenarioRun.lines = out.toList()
                for (d in chosen()) {
                    out += runCatching {
                        val win = ServiceUpdate.isWindows(c, d)
                        val now = ServiceUpdate.installed(c, d, win)
                        when {
                            now == null -> str(if (win) R.string.c443_none_windows else R.string.c443_none, d.name) to false
                            !now.running -> str(R.string.c443_stopped, d.name, now.version) to false
                            latest == null -> "${d.name}: ${now.version}" to true
                            now.version == latest -> str(R.string.idc_scen_upd_same, d.name, now.version) to true
                            else -> str(R.string.c443_old, d.name, now.version) to false
                        }
                    }.getOrElse { str(R.string.idc_scen_unreachable, d.name) to false }
                    ScenarioRun.lines = out.toList()
                }
                ScenarioRun.busy = false
            }
        }
        if (!ask) Action(tr(R.string.c443_update), Modifier.fillMaxWidth(), enabled = !ScenarioRun.busy) { ask = true }
        else {
            Caption(tr(R.string.idc_scen_update_note))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action(tr(R.string.common_action_cancel), Modifier.weight(1f)) { ask = false }
                Action(tr(R.string.idc_scen_update_go), Modifier.weight(1f), kind = Kind.Primary, enabled = !ScenarioRun.busy) {
                    ask = false; ScenarioRun.busy = true; ScenarioRun.title = str(R.string.c443_update); ScenarioRun.health = emptyList(); ScenarioRun.progress = 0; ScenarioRun.lines = listOf(str(R.string.idc_scen_downloading) to true)
                    ScenarioRun.scope.launch {
                        var failure = R.string.idc_scen_no_bundle
                        val b = ServiceUpdate.fetch(c) { failure = R.string.c420_signature }
                        if (b == null) { ScenarioRun.lines = listOf(str(failure) to false); ScenarioRun.busy = false; ScenarioRun.progress = -1; return@launch }
                        ScenarioRun.progress = 10
                        val out = mutableListOf(str(R.string.idc_scen_bundle, ServiceUpdate.version(b.name)) to true)
                        ScenarioRun.lines = out.toList()
                        // C345: Windows machines too; the system is asked from the computer, the Windows service is fetched once.
                        val list = chosen()
                        var winBundle: ServiceUpdate.Bundle? = null
                        var done = 0; var good = 0
                        for (d in list) {
                            if (done > 0) ScenarioRun.progress = 10 + 90 * done / list.size.coerceAtLeast(1)
                            done++
                            val win = runCatching { ServiceUpdate.isWindows(c, d) }.getOrNull()
                            if (win == null) { out += str(R.string.idc_scen_unreachable, d.name) to false; ScenarioRun.lines = out.toList(); continue }
                            if (win && winBundle == null) {
                                failure = R.string.idc_scen_no_bundle
                                winBundle = ServiceUpdate.fetch(c, windows = true) { failure = R.string.c420_signature }
                            }
                            val wb = winBundle
                            if (win && wb == null) { out += (d.name + ": " + str(failure)) to false; ScenarioRun.lines = out.toList(); continue }
                            if (win && runCatching { ServiceUpdate.installed(c, d, true) == null }.getOrDefault(false)) {
                                out += str(R.string.c443_none_windows, d.name) to false; ScenarioRun.lines = out.toList(); continue
                            }
                            val r = runCatching { if (win && wb != null) ServiceUpdate.installWindows(c, d, wb) else ServiceUpdate.install(c, d, b) }
                            out += r.fold({ t ->
                                val last = t.lines().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("RC=") }
                                val ok = last.any { it.startsWith("UPDATED") || it.startsWith("INSTALLED") || it.startsWith("CODE:") }
                                if (ok) good++
                                updateLine(d.name, last.lastOrNull { it.startsWith("CODE:") } ?: last.lastOrNull { it.startsWith("UPDATED") || it.startsWith("INSTALLED") || it.contains("BUSY") || it.contains("ERROR") } ?: last.lastOrNull() ?: "?") to ok
                            }, { str(R.string.idc_scen_unreachable, d.name) to false })
                            ScenarioRun.lines = out.toList()
                        }
                        // Computers of the servers that have no SSH profile here are named, or the count looks as if they were forgotten.
                        val known = if (one != null) emptyList() else Idc.links(c).flatMap { l -> runCatching { Idc.state(l).devices.map { it.label } }.getOrDefault(emptyList()) }
                        known.distinct().filter { sshProfileFor(it, list) == null }.forEach { out += str(R.string.c433_no_profile, it) to false }
                        ScenarioRun.lines = out.toList()
                        ScenarioRun.progress = 100
                        ScenarioRun.title = str(R.string.idc_scen_upd_title_done, good, list.size)
                        ScenarioRun.busy = false
                        notifyServicesUpdated(c, str(R.string.idc_scen_upd_notify_title), str(R.string.idc_scen_upd_notify_text, good, list.size))
                    }
                }
            }
        }
        var query by remember { mutableStateOf("") }
        Field(query, { query = it.take(80) }, tr(R.string.idc_scen_find_hint), singleLine = true, ltr = true)
        Action(tr(R.string.c443_find), Modifier.fillMaxWidth(), enabled = !ScenarioRun.busy && query.isNotBlank()) {
            ScenarioRun.busy = true; ScenarioRun.title = str(R.string.c443_find); ScenarioRun.lines = emptyList(); ScenarioRun.health = emptyList()
            val q = query.trim()
            ScenarioRun.scope.launch {
                val out = mutableListOf<Pair<String, Boolean>>()
                // C347: Linux scripts; Windows is told apart by the computer itself, not by the owner's "OS" words.
                val list = chosen().filter { !it.os.contains("windows", true) && runCatching { !ServiceUpdate.isWindows(c, it) }.getOrDefault(true) }
                // The name goes in single quotes; a quote inside it is closed, escaped and opened again.
                val pat = "'*" + q.replace("'", "'\\''") + "*'"
                val script = "find \"\$HOME\" -xdev \\( -name .cache -o -name node_modules -o -name .git -o -name .gradle \\) -prune -o -iname $pat -print 2>/dev/null | head -n 40"
                for (d in list) {
                    val r = runCatching { ShellChannel.run(c, d.id, script, max = 16 * 1024, timeoutSec = 30) }
                    r.fold({ text ->
                        val found = text.lines().filter { it.isNotBlank() }
                        out += str(R.string.idc_scen_found, d.name, found.size) to found.isNotEmpty()
                        found.forEach { out += ("   " + it) to true }
                    }, { out += str(R.string.idc_scen_unreachable, d.name) to false })
                    ScenarioRun.lines = out.toList()
                }
                ScenarioRun.busy = false
            }
        }
        }
        if (ScenarioRun.busy && ScenarioRun.progress in 0..100) {
            Txt(tr(R.string.idc_scen_upd_progress, ScenarioRun.progress), 14, p.accent, bold = true)
            Box(Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(3.dp)).background(p.raised)) {
                Box(Modifier.fillMaxWidth(ScenarioRun.progress / 100f).height(6.dp).clip(RoundedCornerShape(3.dp)).background(p.accent))
            }
        }
        if (open && ScenarioRun.health.isNotEmpty()) {
            Txt(ScenarioRun.title, 14, bold = true)
            ScenarioRun.health.forEach { (name, found) -> HealthList(name, found) }
        }
        if (open && ScenarioRun.lines.isNotEmpty()) {
            Txt(ScenarioRun.title, 14, bold = true)
            ScenarioRun.lines.forEach { (t, ok) -> Ltr { Caption(t, if (ok) p.ok else p.bad) } }
        }
    }
}

/** C413: one computer of the check: a dot and a line for every fact, each in the colour of what it means. */
@Composable
private fun HealthList(name: String, found: List<MachineAlerts.Finding>?) {
    val p = LocalPalette.current
    fun color(l: MachineAlerts.Level) = when (l) {
        MachineAlerts.Level.Ok -> p.ok; MachineAlerts.Level.Note -> p.warn; MachineAlerts.Level.High -> p.high
        MachineAlerts.Level.Bad -> p.bad; MachineAlerts.Level.Off -> p.muted
    }
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.raised).padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Txt(name, 15, bold = true)
        val rows = found?.map { f ->
            f.level to when (f.kind) {
                "disk" -> tr(R.string.idc_health_disk, f.name, f.value)
                "unmounted" -> tr(R.string.idc_health_unmounted, f.name, f.value)
                "temp" -> tr(R.string.idc_health_temp, f.value)
                "service" -> tr(R.string.idc_health_service, f.name)
                "more" -> tr(R.string.mach_master_detail_more, f.value)
                else -> tr(R.string.idc_health_services_ok)
            }
        } ?: listOf(MachineAlerts.Level.Off to tr(R.string.idc_health_unreachable))
        rows.forEach { (level, text) ->
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Box(Modifier.padding(top = 6.dp).size(8.dp).clip(RoundedCornerShape(4.dp)).background(color(level)))
                Txt(text, 13, if (level == MachineAlerts.Level.Ok) p.ink else color(level), modifier = Modifier.weight(1f))
            }
        }
    }
}

/** "What the AI did": the button opens the journal of this machine in a window of its own. */
@Composable
private fun AiJournal(l: IdcLink, d: IdcDevice, show: Boolean, close: () -> Unit) {
    if (show) AiJournalDialog(l, d, close)
}

/** The journal window: a scrollable list, an AI app filter, day separators and a refresh button. */
@Composable
private fun AiJournalDialog(l: IdcLink, d: IdcDevice, onClose: () -> Unit) {
    val p = LocalPalette.current
    var round by remember(d.id) { mutableIntStateOf(0) }
    var rows by remember(d.id) { mutableStateOf<List<JournalEntry>?>(null) }
    var err by remember(d.id) { mutableStateOf<String?>(null) }
    var loading by remember(d.id) { mutableStateOf(false) }
    var filter by remember(d.id) { mutableStateOf<String?>(null) }
    LaunchedEffect(d.id, round) {
        loading = true
        err = null
        try {
            rows = Idc.journal(l, d.id)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            err = e.message ?: e.javaClass.simpleName
        } finally {
            loading = false
        }
    }
    val clients = remember(rows) {
        rows.orEmpty().mapNotNull { it.client?.takeIf { c -> c.isNotBlank() } }.distinct().sortedBy { it.lowercase() }
    }
    val activeFilter = filter?.takeIf { it in clients }
    val options = listOf<String?>(null) + clients
    val selectedIndex = options.indexOf(activeFilter).let { if (it < 0) 0 else it }
    val shown = remember(rows, activeFilter) {
        rows.orEmpty().filter { activeFilter == null || it.client == activeFilter }
    }
    AppDialog(onDismissRequest = onClose, wide = true) {
        val shape = RoundedCornerShape(22.dp)
        Column(Modifier.fillMaxSize().padding(12.dp).clip(shape).background(p.surface)
            .border(1.dp, p.line, shape).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Txt(tr(R.string.idc_journal_show), 18, display = true, bold = true)
            Txt(tr(R.string.idc_journal_note), 12, p.muted)
            Dropdown(
                value = activeFilter ?: tr(R.string.idc_journal_filter_all),
                items = options.mapIndexed { i, c -> DropdownItem(c ?: tr(R.string.idc_journal_filter_all), i == selectedIndex) },
                onSelect = { i -> filter = options.getOrNull(i) },
                label = tr(R.string.idc_journal_filter),
                modifier = Modifier.fillMaxWidth(),
            )
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action(tr(R.string.common_action_refresh), Modifier.weight(1f), enabled = !loading) { round++ }
                Action(tr(R.string.common_action_close), Modifier.weight(1f)) { onClose() }
            }
            val ctx = LocalContext.current
            val sshDevices by KassentraData.devices(ctx).collectAsState(initial = emptyList())
            sshProfileFor(d.label, sshDevices)?.takeIf { !it.os.contains("windows", true) }?.let { AiFramesButton(it) }
            err?.let { Txt(tr(R.string.idc_journal_error, it), 13, p.bad) }
            when {
                rows == null && err == null -> Caption(tr(R.string.idc_journal_loading))
                rows != null && shown.isEmpty() -> Caption(tr(R.string.idc_journal_empty))
                rows != null -> LazyColumn(Modifier.fillMaxWidth().weight(1f),
                    verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    itemsIndexed(shown, key = { i, e -> i.toString() + "-" + e.created + "-" + e.op }) { i, e ->
                        val prev = shown.getOrNull(i - 1)
                        Column(Modifier.fillMaxWidth().padding(vertical = 4.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            if (prev == null || L10n.date(prev.created) != L10n.date(e.created)) {
                                Txt(L10n.date(e.created), 13, p.accent, bold = true)
                            }
                            JournalRow(d, e)
                        }
                    }
                }
            }
        }
    }
}

/** One action: when, what, by which AI and how it ended. */
@Composable
private fun JournalRow(d: IdcDevice, e: JournalEntry) {
    val p = LocalPalette.current
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Txt(L10n.time(e.created), 12, p.muted)
        Txt(journalOp(e.op), 12, p.muted, mono = !e.op.startsWith("owner_"))
        e.client?.let { Txt(it, 12, p.muted, maxLines = 1) }
    }
    if (e.summary.isNotBlank()) Ltr { Txt(localStamps(journalText(e.summary)), 13, mono = true, maxLines = 3) }
    Caption(when (e.result) {
        "running" -> tr(R.string.idc_journal_running)
        "no_result" -> tr(R.string.idc_journal_no_result)
        else -> tr(R.string.idc_journal_result, localStamps(journalText(e.result)))
    })
    BackupRestore.idIn(e.result)?.let { id -> JournalRestore(d, id) }
}

/** "Put the file back": the service's backup of a file the AI changed, restored over the machine's SSH profile. */
@Composable
private fun JournalRestore(d: IdcDevice, id: String) {
    val p = LocalPalette.current
    val c = LocalContext.current
    val scope = rememberCoroutineScope()
    val devices by KassentraData.devices(c).collectAsState(initial = emptyList())
    val profile = sshProfileFor(d.label, devices)
    var confirm by remember(id) { mutableStateOf(false) }
    var busy by remember(id) { mutableStateOf(false) }
    var note by remember(id) { mutableStateOf<Pair<String, Boolean>?>(null) }
    if (profile == null) {
        Caption(tr(R.string.idc_journal_restore_ssh), p.muted)
        return
    }
    if (profile.os.contains("windows", ignoreCase = true)) return
    Action(if (confirm) tr(R.string.idc_journal_restore_confirm) else tr(R.string.idc_journal_restore),
        Modifier.fillMaxWidth(), kind = if (confirm) Kind.Danger else Kind.Normal, enabled = !busy) {
        if (!confirm) { confirm = true; return@Action }
        confirm = false; busy = true; note = null
        scope.launch {
            val r = runCatching { ShellChannel.run(c, profile.id, BackupRestore.script(id), max = 4096, timeoutSec = 20) }
            busy = false
            note = r.fold({ out ->
                val (path, why) = BackupRestore.parse(out)
                if (path != null) L10n.str(R.string.idc_journal_restored, path) to true
                else L10n.str(R.string.idc_journal_restore_failed,
                    if (why == "missing") L10n.str(R.string.idc_journal_restore_missing) else why ?: "") to false
            }, { L10n.str(R.string.idc_journal_restore_failed, it.message ?: it.javaClass.simpleName) to false })
        }
    }
    note?.let { (text, ok) -> Caption(text, if (ok) p.ok else p.bad) }
}

data class RemoteMachine(val link: IdcLink, val device: IdcDevice, val fresh: Boolean = true,
                         val requests: List<IdcRequest> = emptyList()) {
    val priority = when {
        !fresh -> -1
        device.shiftUntil != null -> 2
        device.online -> 1
        else -> 0
    }
    val id = "idc:" + machineNameKey(device.label)
}

@Composable
private fun MachineAction(directory: MachineDirectory,
    content: @Composable (Boolean, Throwable?, (suspend () -> Unit) -> Unit) -> Unit) {
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<Throwable?>(null) }
    fun act(block: suspend () -> Unit) {
        if (busy) return
        busy = true
        scope.launch {
            try { block(); error = null; directory.refresh++ }
            catch (e: kotlinx.coroutines.CancellationException) { throw e }
            catch (e: Exception) { error = e }
            finally { busy = false }
        }
    }
    content(busy, error, ::act)
}

@Composable
fun MachineRequests(machine: RemoteMachine, directory: MachineDirectory) = key(machine.link.origin, machine.device.id) {
    MachineAction(directory) { busy, error, act ->
        AccessRequests(machine.link, machine.requests, busy, act)
        error?.let { Caption(idcMessage(it)) }
    }
}

@Composable
fun RemoteCard(machine: RemoteMachine, directory: MachineDirectory, add: (String) -> Unit,
               select: (() -> Unit)? = null) = key(machine.link.origin, machine.device.id) {
    val c = LocalContext.current
    MachineAction(directory) { busy, error, act ->
        ShiftPanel(machine.link, machine.device, busy || !machine.fresh, IdcPrefs.minutes(c), IdcPrefs.what(c), act, removable = false) { _, _ ->
            if (!machine.fresh) Caption(tr(R.string.idc_server_unavailable))
            error?.let { Caption(idcMessage(it)) }
            if (select != null) Action(tr(R.string.common_action_select), Modifier.fillMaxWidth()) { select() }
            Caption(tr(R.string.idc_add_ssh_hint))
            Action(tr(R.string.idc_add_ssh), Modifier.fillMaxWidth()) { add(machine.device.label) }
        }
    }
}

/** C354: the owner's own steps (extend, open, close) get words; AI tools keep their short technical name. */
@Composable
private fun journalOp(op: String): String = when {
    op == "owner_extend" -> tr(R.string.idc_journal_owner_extend)
    op == "owner_phone" -> tr(R.string.idc_journal_owner_phone)
    op.startsWith("owner_") -> tr(R.string.idc_journal_owner_other)
    else -> op.removePrefix("idc_")
}

private val utcStamp = Regex("""(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2})(:\d{2})?(\.\d+)?\s?(UTC|Z)""")

/** C354: "2026-12-23 20:21:32 UTC" from the server becomes the phone's own date and time. */
fun localStamps(text: String): String = utcStamp.replace(text) { m ->
    runCatching {
        val t = java.time.LocalDateTime.parse(m.groupValues[1] + "T" + m.groupValues[2] + (m.groupValues[3].ifEmpty { ":00" }))
            .toInstant(java.time.ZoneOffset.UTC).toEpochMilli()
        L10n.date(t) + " " + L10n.time(t)
    }.getOrDefault(m.value)
}

/**
 * C354: an AI request or a dangerous action waiting for the owner shows on every screen, above its content,
 * with one button to the place where it is answered.
 */
@Composable
fun RequestBar(directory: MachineDirectory, open: () -> Unit) {
    val h = directory.hero ?: return
    if (h.error != null || (h.pending == 0 && h.confirms == 0)) return
    val p = LocalPalette.current
    val shape = RoundedCornerShape(18.dp)
    Row(Modifier.fillMaxWidth().clip(shape).background(p.warn.copy(alpha = .12f)).border(1.dp, p.warn.copy(alpha = .5f), shape)
        .clickable(role = Role.Button, onClick = open).padding(start = 14.dp, end = 8.dp, top = 8.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Txt(if (h.confirms > 0) trPlural(R.plurals.idc_hero_actions_to_confirm, h.confirms, h.confirms)
                else trPlural(R.plurals.idc_hero_requests_waiting, h.pending, h.pending), 15, bold = true)
            Caption(tr(if (h.confirms > 0) R.string.idc_hero_risky_action else R.string.idc_hero_access_requested))
        }
        Spacer(Modifier.width(8.dp))
        Action(tr(R.string.idc_hero_review), kind = Kind.Primary) { open() }
    }
}

@Composable
private fun ConnectAi(origin: String) {
    val context = androidx.compose.ui.platform.LocalContext.current
    val commands = remember(origin) { aiCommands(origin, Idc.isCloud(origin)) }
    Section(tr(R.string.c418_ai))
    Panel {
        val rows = listOf(tr(R.string.c418_address) to commands.address,
            "Claude Code" to commands.claude, "Codex" to commands.codex)
        for ((label, value) in rows) {
            if (value == null) continue
            Caption(label)
            Ltr { Txt(value, 14, mono = true) }
            Action(tr(R.string.c418_copy)) {
                context.getSystemService(android.content.ClipboardManager::class.java)
                    ?.setPrimaryClip(android.content.ClipData.newPlainText(label, value))
            }
        }
        if (commands.claude != null) Caption(tr(R.string.c418_hint))
    }
}

@Composable
private fun AccessProtection(l: IdcLink, d: IdcDevice, busy: Boolean, act: (suspend () -> Unit) -> Unit) {
    val c = LocalContext.current
    var review by remember(d.id) { mutableStateOf<Leftover?>(null) }
    d.leftovers.forEach { report ->
        Panel {
            Txt(tr(R.string.c430_left, d.label), 15, bold = true)
            report.changes.take(3).forEach { Caption(changeKind(it) + " · " + it.path.substringAfterLast('\\')) }
            if (report.changes.size > 3) Caption(tr(R.string.c432_more, report.changes.size - 3))
            Action(tr(R.string.c432_review), Modifier.fillMaxWidth(), kind = Kind.Primary) { review = report }
        }
    }
    review?.let { LeftoverDialog(l, d, it, busy) { review = null; act { Idc.seen(l, d.id, it.epoch) } } }
    val keys = d.ownerKeys ?: return
    var identity by remember { mutableStateOf<Pair<String, String>?>(null) }
    LaunchedEffect(Unit) {
        identity = withContext(Dispatchers.IO) { runCatching { ownerId(OwnerKey.der) to OwnerKey.spki }.getOrNull() }
    }
    val (id, spki) = identity ?: return
    if (id in keys) {
        Caption(tr(R.string.c430_protected, ownerCode(id)))
    } else if (keys.isNotEmpty()) {
        val devices by KassentraData.devices(c).collectAsState(initial = emptyList())
        val profile = sshProfileFor(d.label, devices)
        val args = "owner-key add $spki"
        val command = "idc-agent $args"
        Caption(tr(R.string.c430_other))
        Caption(command)
        Action(tr(R.string.c418_copy)) {
            c.getSystemService(android.content.ClipboardManager::class.java)
                ?.setPrimaryClip(android.content.ClipData.newPlainText("idc-agent", command))
        }
        if (profile != null) Action(tr(R.string.c430_add, profile.name), enabled = !busy) {
            act {
                val cmd = if (profile.os.contains("windows", true))
                    """cmd.exe /d /c ""%LOCALAPPDATA%\KassentraIDC\idc-agent.exe" $args && echo IDC_OK""""
                else "~/.local/lib/kassentra-idc/idc-agent $args && echo IDC_OK"
                check(ShellChannel.run(c, profile.id, cmd).trimEnd().endsWith("IDC_OK"))
            }
        }
    }
}

@Composable
private fun changeKind(item: AccessChange) = when (item.kind) {
    "task" -> R.string.c430_task
    "registry" -> R.string.c430_registry
    "autostart" -> R.string.c430_auto
    "systemd" -> R.string.c430_systemd
    "crontab", "at" -> R.string.c430_cron
    "shell" -> R.string.c430_shell
    "ssh" -> R.string.c430_ssh
    "git", "git_hook", "git-hook" -> R.string.c430_git
    else -> null
}?.let { tr(it) } ?: item.kind

/** What was left after one access and what the AI did in it. Closing it is the owner's "I have seen this". */
@Composable
private fun LeftoverDialog(l: IdcLink, d: IdcDevice, report: Leftover, busy: Boolean, onClose: () -> Unit) {
    val p = LocalPalette.current
    var rows by remember { mutableStateOf<List<JournalEntry>?>(null) }
    var err by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(report.epoch) {
        try { rows = Idc.journal(l, d.id, report.epoch) }
        catch (e: kotlinx.coroutines.CancellationException) { throw e }
        catch (e: Exception) { err = e.message ?: e.javaClass.simpleName }
    }
    AppDialog(onDismissRequest = { if (!busy) onClose() }, wide = true) {
        val shape = RoundedCornerShape(22.dp)
        Column(Modifier.fillMaxSize().padding(12.dp).clip(shape).background(p.surface)
            .border(1.dp, p.line, shape).padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Txt(d.label, 18, display = true, bold = true, modifier = Modifier.weight(1f))
                Action(tr(R.string.common_action_close), enabled = !busy) { onClose() }
            }
            LazyColumn(Modifier.fillMaxWidth().weight(1f), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                item {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        if (report.ended > 0) Caption(tr(R.string.c432_ended, L10n.date(report.ended) + ", " + L10n.time(report.ended)))
                        Caption(tr(R.string.c432_note))
                    }
                }
                itemsIndexed(report.changes) { _, item ->
                    Panel(console = true) {
                        Txt(changeKind(item) + " · " + when (item.change) {
                            "added" -> tr(R.string.c432_added)
                            "removed" -> tr(R.string.c432_removed)
                            else -> tr(R.string.c432_changed)
                        }, 14, bold = true)
                        Ltr { Txt(item.path, 13, mono = true) }
                        if (item.detail.isNotBlank()) {
                            Caption(tr(R.string.c432_starts))
                            Ltr { Txt(item.detail, 13, mono = true) }
                        }
                    }
                }
                item { Txt(tr(R.string.c432_journal), 15, bold = true) }
                val list = rows
                when {
                    err != null -> item { Txt(tr(R.string.idc_journal_error, err.orEmpty()), 13, p.bad) }
                    list == null -> item { Caption(tr(R.string.idc_journal_loading)) }
                    list.isEmpty() -> item { Caption(tr(R.string.idc_journal_empty)) }
                    else -> itemsIndexed(list) { _, e ->
                        Column(Modifier.fillMaxWidth().padding(vertical = 4.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) { JournalRow(d, e) }
                    }
                }
            }
        }
    }
}
