package com.kassentra.idc

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

/** C366: network analysis. The scan runs on the chosen computer (python3, standard library), the phone only shows it. */
enum class NetKind { Computer, Phone, Tv, Console, Router, Printer, Smart, Unknown }

data class NetDevice(
    val ip: String, val mac: String, val up: Boolean, val names: List<String>, val vendor: String,
    val kind: NetKind, val custom: String, val customKind: NetKind?, val firstSeen: Long, val isNew: Boolean,
    val isGateway: Boolean, val randomMac: Boolean,
) {
    val title: String get() = custom.ifBlank { names.firstOrNull() ?: vendor.ifBlank { ip } }
    val shownKind: NetKind get() = customKind ?: kind
}

data class NetScanResult(val selfIp: String, val selfHost: String, val gateway: String, val cidr: String, val time: Long, val devices: List<NetDevice>)
data class PingResult(val sent: Int, val recv: Int, val min: Double?, val avg: Double?, val max: Double?) {
    val lossPct: Int get() = if (sent == 0) 100 else ((sent - recv) * 100) / sent
}
data class Hop(val n: Int, val ip: String, val ms: Double?)
data class NetHealth(val gateway: String?, val router: PingResult?, val net1: PingResult?, val net2: PingResult?, val dnsMs: Int?)

class NetError(val code: String) : Exception(code)

object NetScan {
    /** C382: names that tell nothing: chip stacks, "Android", "unknown", random tokens like 68WFA0Z8. */
    internal fun junkName(n: String): Boolean {
        val l = n.lowercase()
        if (l in setOf("android", "localhost", "espressif", "lwip0", "esp32", "esp8266") || l.startsWith("unknow")) return true
        if (Regex("^(android|esp)[-_]?[0-9a-f]{6,}$").matches(l)) return true
        return n.length in 6..16 && Regex("^[A-Z0-9]+$").matches(n) && n.count { it.isDigit() } >= 3 && n.count { it.isLetter() } >= 2 &&
            Regex("[0-9][A-Z]+[0-9]").containsMatchIn(n)
    }

    /** C382: "Galaxy-S24-Ultra" -> "Galaxy S24 Ultra", "roborock_vacuum_s7x" -> "Roborock vacuum s7x". */
    internal fun prettyName(n: String): String {
        val t = n.replace('_', ' ').replace(Regex("(?<=[A-Za-z0-9])-(?=[A-Za-z])"), " ").trim()
        return if (t.isNotEmpty() && t[0].isLowerCase() && t.contains(' ')) t.replaceFirstChar { it.uppercase() } else t
    }

    private const val PREFS = "netscan"
    private var oui: Map<String, String>? = null
    /** Last scans by computer, kept while the app runs. */
    val last = androidx.compose.runtime.mutableStateMapOf<String, NetScanResult>()
    val lastHealth = androidx.compose.runtime.mutableStateMapOf<String, NetHealth>()

    private fun script(context: Context): ByteArray = context.assets.open("netscan.py").use { it.readBytes() }

    private suspend fun call(context: Context, deviceId: String, mode: String, arg: String = "", timeoutSec: Long = 60): JSONObject {
        require(arg.isEmpty() || Regex("[0-9A-Fa-f:.\\-]{7,17}").matches(arg))
        val out = try {
            ShellChannel.run(context, deviceId, "command -v python3 >/dev/null 2>&1 || { echo '{\"error\":\"no_python\"}'; exit 0; }; python3 - $mode $arg",
                input = script(context), timeoutSec = timeoutSec)
        } catch (e: kotlinx.coroutines.CancellationException) { throw e } catch (e: Throwable) { throw NetError("connect:" + RemoteFs.explain(e)) }
        val line = out.lineSequence().lastOrNull { it.trim().startsWith("{") } ?: throw NetError("bad_output")
        val j = try { JSONObject(line) } catch (_: Exception) { throw NetError("bad_output") }
        j.optString("error").takeIf { it.isNotEmpty() }?.let { throw NetError(it) }
        return j
    }

    fun vendor(context: Context, mac: String): String {
        val key = mac.replace(":", "").uppercase().take(6)
        if (key.length < 6) return ""
        val map = oui ?: runCatching {
            context.assets.open("oui.txt").bufferedReader().useLines { lines ->
                lines.mapNotNull { l -> val t = l.indexOf('\t'); if (t == 6) l.substring(0, 6) to l.substring(7) else null }.toMap()
            }
        }.getOrDefault(emptyMap()).also { oui = it }
        return map[key].orEmpty()
    }

    /** A locally administered address: phones and tablets use a random one per network. */
    fun randomMac(mac: String): Boolean = mac.length >= 2 && (mac[1].digitToIntOrNull(16) ?: 0) and 2 != 0

    private val PHONE = listOf("android", "iphone", "ipad", "poco", "oppo", "galaxy", "pixel", "redmi", "oneplus", "realme", "huawei-p", "honor", "vivo", "phone", "moto")
    private val TV = listOf("tv", "bravia", "chromecast", "shield", "firetv", "roku", "appletv", "webos", "tizen", "mibox", "kodi")
    private val CONSOLE = listOf("steamdeck", "playstation", "ps4", "ps5", "xbox", "switch")
    private val PRINTER = listOf("printer", "epson", "canon", "brother", "laserjet", "deskjet", "officejet", "kyocera")
    private val SMART = listOf("vacuum", "dreame", "roborock", "twinkly", "esp", "lwip", "tasmota", "shelly", "bulb", "plug", "sonoff", "yeelight", "tuya", "camera", "cam-", "bespot", "hue", "echo", "alexa", "nest")
    private val PC = listOf("pc", "desktop", "laptop", "notebook", "macbook", "imac", "workstation", "server", "nas", "raspberry", "ubuntu", "debian", "fedora", "arch")
    private val V_PC = listOf("intel", "realtek", "micro-star", "asustek", "giga-byte", "gigabyte", "dell", "lenovo", "hewlett", "raspberry", "synology", "qnap", "acer", "liteon")
    private val V_SMART = listOf("espressif", "tuya", "shenzhen", "hangzhou", "dreame", "roborock", "signify", "philips lighting", "amazon")
    private val V_ROUTER = listOf("tp-link", "netgear", "ubiquiti", "mikrotik", "zyxel", "keenetic", "d-link", "arcadyan", "sagemcom", "technicolor", "huawei")
    private val V_CONSOLE = listOf("valve", "nintendo", "sony interactive")

    fun guess(name: String, vendor: String, gateway: Boolean, random: Boolean, netbios: Boolean = false): NetKind {
        val n = name.lowercase(); val v = vendor.lowercase()
        fun any(list: List<String>, s: String) = list.any { s.contains(it) }
        return when {
            gateway -> NetKind.Router
            any(CONSOLE, n) || any(V_CONSOLE, v) -> NetKind.Console
            n.contains("android") && !random && !any(PHONE.filter { it != "android" }, n) -> NetKind.Tv
            any(PHONE, n) -> NetKind.Phone
            any(TV, n) -> NetKind.Tv
            any(PRINTER, n) -> NetKind.Printer
            any(SMART, n) -> NetKind.Smart
            any(PC, n) || netbios -> NetKind.Computer
            random -> NetKind.Phone
            any(V_SMART, v) -> NetKind.Smart
            any(V_PC, v) -> NetKind.Computer
            any(V_ROUTER, v) -> NetKind.Router
            else -> NetKind.Unknown
        }
    }

    // ---- What the phone remembers about each network: first seen, the owner's names and types.
    private fun store(context: Context, deviceId: String): JSONObject =
        runCatching { JSONObject(context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("dev:$deviceId", "{}")!!) }.getOrDefault(JSONObject())
    private fun save(context: Context, deviceId: String, j: JSONObject) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString("dev:$deviceId", j.toString()).apply()

    fun rename(context: Context, deviceId: String, mac: String, name: String, kind: NetKind?) {
        if (mac.isBlank()) return
        val j = store(context, deviceId); val known = j.optJSONObject("known") ?: JSONObject()
        val e = known.optJSONObject(mac) ?: JSONObject().put("first", System.currentTimeMillis())
        e.put("name", name.trim().take(40)); if (kind == null) e.remove("kind") else e.put("kind", kind.name)
        known.put(mac, e); j.put("known", known); save(context, deviceId, j)
        last[deviceId]?.let { r -> last[deviceId] = r.copy(devices = r.devices.map { d -> if (d.mac == mac) d.copy(custom = name.trim().take(40), customKind = kind) else d }) }
    }

    fun acknowledge(context: Context, deviceId: String, mac: String) {
        val j = store(context, deviceId); val known = j.optJSONObject("known") ?: return
        known.optJSONObject(mac)?.put("new", false); save(context, deviceId, j)
        last[deviceId]?.let { r -> last[deviceId] = r.copy(devices = r.devices.map { d -> if (d.mac == mac) d.copy(isNew = false) else d }) }
    }

    suspend fun scan(context: Context, deviceId: String): NetScanResult {
        val j = call(context, deviceId, "scan", timeoutSec = 90)
        val gw = j.optString("gw"); val now = System.currentTimeMillis()
        val st = store(context, deviceId); val known = st.optJSONObject("known") ?: JSONObject()
        val baseline = known.length() == 0
        val arr: JSONArray = j.optJSONArray("devices") ?: JSONArray()
        val list = (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i); val mac = o.optString("mac").lowercase(); val ip = o.optString("ip")
            // C382: the router's own name (DHCP, via its DNS) is the one the owner knows; then Windows, then mDNS.
            val names = listOf(o.optString("dns").removeSuffix(".local").removeSuffix(".lan").removeSuffix(".home"), o.optString("nb"), o.optString("mdns"))
                .map { it.trim() }.filter { it.isNotEmpty() && it.lowercase() != ip && !junkName(it) }.map { prettyName(it) }.distinctBy { it.lowercase() }
            val e = if (mac.isNotEmpty()) known.optJSONObject(mac) else null
            val entry = e ?: JSONObject().put("first", now).put("new", !baseline)
            if (mac.isNotEmpty()) { entry.put("ip", ip).put("seen", now); known.put(mac, entry) }
            val vendor = if (randomMac(mac)) "" else vendor(context, mac)
            val random = randomMac(mac)
            NetDevice(ip, mac, o.optBoolean("up"), names, vendor, guess(names.joinToString(" "), vendor, ip == gw, random, o.optString("nb").isNotBlank()),
                entry.optString("name"), entry.optString("kind").takeIf { it.isNotEmpty() }?.let { k -> NetKind.entries.firstOrNull { it.name == k } },
                entry.optLong("first", now), entry.optBoolean("new"), ip == gw, random)
        }
        st.put("known", known); save(context, deviceId, st)
        val self = j.optJSONObject("self") ?: JSONObject()
        return NetScanResult(self.optString("ip"), self.optString("host"), gw, j.optString("cidr"), now, list).also { last[deviceId] = it }
    }

    suspend fun ports(context: Context, deviceId: String, ip: String): List<Int> {
        val a = call(context, deviceId, "ports", ip).optJSONArray("open") ?: JSONArray()
        return (0 until a.length()).map { a.getInt(it) }
    }

    private fun ping(o: JSONObject?): PingResult? = o?.let {
        PingResult(it.optInt("sent"), it.optInt("recv"), it.optDouble("min").takeIf { d -> !d.isNaN() },
            it.optDouble("avg").takeIf { d -> !d.isNaN() }, it.optDouble("max").takeIf { d -> !d.isNaN() })
    }

    suspend fun ping(context: Context, deviceId: String, ip: String): PingResult = ping(call(context, deviceId, "ping", ip))!!

    suspend fun trace(context: Context, deviceId: String, ip: String): List<Hop> {
        val a = call(context, deviceId, "trace", ip, timeoutSec = 60).optJSONArray("hops") ?: JSONArray()
        return (0 until a.length()).map { val o = a.getJSONObject(it); Hop(o.optInt("n"), o.optString("ip"), o.optDouble("ms").takeIf { d -> !d.isNaN() }) }
    }

    suspend fun wake(context: Context, deviceId: String, mac: String) { call(context, deviceId, "wol", mac) }

    suspend fun health(context: Context, deviceId: String): NetHealth {
        val j = call(context, deviceId, "health", timeoutSec = 40)
        return NetHealth(j.optString("gw").ifEmpty { null }, ping(j.optJSONObject("router")), ping(j.optJSONObject("net1")),
            ping(j.optJSONObject("net2")), j.optInt("dns_ms", -1).takeIf { it >= 0 }).also { lastHealth[deviceId] = it }
    }

    val PORT_NAMES = mapOf(22 to "SSH", 53 to "DNS", 80 to "HTTP", 139 to "NetBIOS", 443 to "HTTPS", 445 to "SMB", 548 to "AFP",
        554 to "RTSP", 631 to "IPP", 3389 to "RDP", 5000 to "HTTP", 5353 to "mDNS", 5555 to "ADB", 5900 to "VNC", 8008 to "Cast",
        8009 to "Cast", 8080 to "HTTP", 8443 to "HTTPS", 9100 to "JetDirect", 32400 to "Plex", 62078 to "iOS")
}
