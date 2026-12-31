package com.kassentra.idc

import android.content.Context
import com.kassentra.idc.core.design.R
import com.kassentra.idc.reports.ErrorCapture
import com.kassentra.idc.reports.ReportKind
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Security
import java.util.Base64
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import net.schmizz.sshj.SSHClient
import net.schmizz.sshj.common.Buffer
import net.schmizz.sshj.common.KeyType
import net.schmizz.sshj.userauth.password.PasswordUtils
import net.schmizz.sshj.transport.verification.HostKeyVerifier
import net.schmizz.sshj.userauth.password.PasswordFinder
import org.bouncycastle.jce.provider.BouncyCastleProvider

data class Metrics(
    val at: Long, val host: String, val cpu: Float, val cores: Int, val load: String,
    val memUsed: Long, val memTotal: Long, val swapUsed: Long, val swapTotal: Long,
    val diskUsed: Long, val diskTotal: Long, val uptimeSec: Long, val temps: Map<String, Float>,
    val rxRate: Long, val txRate: Long, val cpuHistory: List<Float>, val cpuTimes: List<Long>,
    val disks: List<DiskInfo>, val gpus: List<GpuInfo> = emptyList()
)

/** One GPU; null = the driver does not report it. fan: "1200 rpm" or "40%". */
data class GpuInfo(val id: String, val name: String, val busy: Float?, val vramUsed: Long?, val vramTotal: Long?,
    val tempC: Float?, val powerW: Float?, val clockMhz: Int?, val fan: String?, val primary: Boolean,
    val history: List<Float>, val times: List<Long>)

data class SmartInfo(val passed: Boolean? = null, val temp: Int? = null, val hours: Long? = null,
    val reallocated: Long? = null, val pending: Long? = null, val uncorrectable: Long? = null,
    val wearPercent: Int? = null, val mediaErrors: Long? = null, val standby: Boolean = false,
    /** The disk answers, but without SMART data: it is not asked again during this session. */
    val unsupported: Boolean = false, val error: String? = null)

data class PartInfo(val name: String, val fstype: String, val label: String, val mount: String, val used: Long, val size: Long)

data class DiskInfo(val name: String, val model: String, val size: Long, val tran: String, val rotational: Boolean,
    val temp: Float?, val readRate: Long, val writeRate: Long, val ioErrors: Long?, val parts: List<PartInfo>,
    val ioErrorsSession: Long? = null)

data class TmuxSession(val name: String, val windows: Int, val ageSec: Long, val attached: Boolean,
    val command: String, val tail: List<String>)

data class Proc(val pid: Int, val elapsedSec: Long, val cpu: Float, val mem: Float, val command: String)

data class TaskSnapshot(val at: Long, val sessions: List<TmuxSession>, val procs: List<Proc>, val noTmux: Boolean)

sealed interface Conn {
    data object Idle : Conn
    data class Connecting(val route: String) : Conn
    data class Online(val route: String, val pin: String, val firstPin: Boolean, val note: String? = null) : Conn
    /** [appKeyRejected] is a stable flag, not a text: the screen decides by it, not by the language of the reason. */
    data class Failed(val reason: String, val publicKey: String?, val appKeyRejected: Boolean = false) : Conn
    /** First contact: the user must compare and confirm the host key fingerprint. */
    data class NeedsTrust(val device: String, val route: String, val pin: String, val keyType: String) : Conn
    /** Saved host key differs: connection blocked until the user explicitly replaces the pin. */
    data class HostChanged(val device: String, val saved: String, val presented: String, val keyType: String) : Conn
}

enum class HostDecision { Trusted, Unknown, Mismatch }

/** Pure host-key policy (unit-tested): no pin → ask; equal → trust; different → block. */
object HostTrust {
    fun decide(saved: String?, presented: String): HostDecision = when {
        saved.isNullOrBlank() -> HostDecision.Unknown
        saved == presented -> HostDecision.Trusted
        else -> HostDecision.Mismatch
    }
}

/**
 * One persistent SSH connection to the chosen computer (LAN first, then Tailscale) that polls read-only
 * system data every 2 s. Host key is pinned on first connect (TOFU) and enforced afterwards.
 */
object SshHub {
    val conn = MutableStateFlow<Conn>(Conn.Idle)
    val metrics = MutableStateFlow<Metrics?>(null)
    val tasks = MutableStateFlow<TaskSnapshot?>(null)
    val smart = MutableStateFlow<Map<String, SmartInfo>>(emptyMap())
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var job: Job? = null
    private var prevNet: LongArray? = null
    private var prevAt = 0L
    /** Per-device graph history; kept across device switches until the app process ends. */
    private class DevHist {
        var prevCpu: LongArray? = null
        val cpu = ArrayDeque<Pair<Long, Float>>()
        val gpu = HashMap<String, ArrayDeque<Pair<Long, Float>>>()
        /** Last summed amdgpu gfx engine time (ns) and when it was read. */
        var fdPrev: LongArray? = null
    }
    private val hists = java.util.concurrent.ConcurrentHashMap<String, DevHist>()
    private fun hist(id: String) = hists.getOrPut(id) { DevHist() }
    /** Devices opened earlier in this session: their CPU/GPU graphs keep running in the background. */
    private val sampled = java.util.Collections.synchronizedSet(LinkedHashSet<String>())
    private val samplers = HashMap<String, Job>()
    private val prevIo = HashMap<String, LongArray>()
    private var prevIoAt = 0L

    fun start(context: Context) {
        if (deviceId.isEmpty() || job?.isActive == true) return
        val app = context.applicationContext
        watchNetwork(app)
        job = scope.launch { loop(app) }
    }
    fun stop() { job?.cancel(); job = null }
    fun restart(context: Context) { stop(); start(context) }

    @Volatile private var deviceId: String = ""
    @Volatile private var usedKeyLine: String? = null

    /** Switch monitoring to another device (clears samples) or (re)start for the current one. */
    fun target(context: Context, id: String) {
        if (id == deviceId && job?.isActive == true) return
        if (id != deviceId) {
            val old = deviceId
            deviceId = id; metrics.value = null; tasks.value = null; smart.value = emptyMap()
            prevNet = null; prevIo.clear()
            if (conn.value is Conn.Online) sampled += old
            conn.value = Conn.Idle
            sampled -= id
            syncSamplers(context)
        }
        restart(context)
    }
    // ---- P1.9: network awareness -------------------------------------------------------------
    @Volatile private var pendingNote: String? = null
    @Volatile private var changeAt = 0L
    @Volatile private var lastNetwork: android.net.Network? = null
    private var watching = false
    private var debounce: Job? = null

    /** Restart promptly when Android switches the default network (Wi-Fi ↔ other, VPN up/down). */
    @Synchronized fun watchNetwork(context: Context) {
        if (watching) return
        watching = true
        val app = context.applicationContext
        val cm = app.getSystemService(android.net.ConnectivityManager::class.java) ?: return
        runCatching { cm.registerDefaultNetworkCallback(object : android.net.ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: android.net.Network) {
                val previous = lastNetwork
                lastNetwork = network
                if (previous != null && previous != network) networkChanged(app, str(R.string.term_note_network_changed))
                else if (previous == null && changeAt > 0) networkChanged(app, str(R.string.term_note_network_back))
            }
            override fun onLost(network: android.net.Network) {
                if (network == lastNetwork) { lastNetwork = null; changeAt = System.currentTimeMillis() }
            }
        }) }.onFailure { watching = false }  // never crash the app over network watching
    }

    private fun networkChanged(context: Context, why: String) {
        if (job?.isActive != true && conn.value !is Conn.Failed) return   // nothing running (e.g. waiting for host-key trust)
        pendingNote = why; changeAt = System.currentTimeMillis()
        debounce?.cancel()
        debounce = scope.launch { delay(800); restart(context) }
    }

    private fun takeNote(): String? {
        val n = pendingNote ?: return null
        val text = if (changeAt > 0) str(R.string.term_note_reconnected, n, (System.currentTimeMillis() - changeAt) / 1000.0) else n
        pendingNote = null; changeAt = 0
        return text
    }

    /** TCP reachability of host:port within [ms]. */
    private fun reachable(host: String, port: Int, ms: Int): Boolean =
        runCatching { java.net.Socket().use { it.connect(java.net.InetSocketAddress(host, port), ms) }; true }.getOrDefault(false)

    /** Check all routes in parallel; reachable ones first, keeping the LAN → Tailscale preference. */
    private suspend fun orderRoutes(routes: List<Pair<String, String>>, port: Int): List<Pair<String, String>> = coroutineScope {
        val ok = routes.map { r -> async(Dispatchers.IO) { r to reachable(r.first, port, 1_500) } }.awaitAll()
        ok.filter { it.second }.map { it.first } + ok.filterNot { it.second }.map { it.first }
    }

    fun restartIfTarget(context: Context, id: String) { if (id == deviceId) restart(context) }
    suspend fun trust(context: Context, pin: String) { KassentraData.setHostPin(context, deviceId, pin); restart(context) }
    fun reject() { stop(); conn.value = Conn.Failed(str(R.string.term_error_key_rejected), null) }

    private suspend fun loop(context: Context) {
        var attempt = 0
        while (currentCoroutineContext().isActive) {
            try {
                KeyVault.ensureBouncyCastle()
                connectAndPoll(context) { attempt = 0 }
                return
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                conn.value = Conn.Failed(reason(e), usedKeyLine, appKeyRejected(e))
            }
            delay(retryDelayMs(attempt++))
        }
    }

    /** Return when user action is required. Throw on a retryable disconnect. */
    private suspend fun connectAndPoll(context: Context, connected: () -> Unit) {
        var dev = KassentraData.device(context, deviceId) ?: run { conn.value = Conn.Failed(str(R.string.term_error_device_not_found), null); return }
        val routes = listOfNotNull(dev.lanHost.ifBlank { null }?.let { it to "LAN" }, dev.tailscaleHost.ifBlank { null }?.let { it to "Tailscale" })
        if (routes.isEmpty() || dev.user.isBlank()) { conn.value = Conn.Failed(str(R.string.term_error_no_address_or_user), null); return }
        val key = KeyVault.list(context).firstOrNull { it.id == dev.keyId } ?: KeyVault.ensureDefault(context)
        usedKeyLine = key.publicLine
        val pem = KeyVault.privatePem(context, key.id)
        val pass = KeyVault.passphrase(context, key.id)
        var last: Exception? = null
        for ((host, label) in orderRoutes(routes, dev.port)) {
            currentCoroutineContext().ensureActive()
            if (conn.value !is Conn.Failed) conn.value = Conn.Connecting("$label · $host")
            val client = SSHClient()
            var pin = ""; var type = ""; var decision: HostDecision? = null
            try {
                val saved = dev.hostPin
                client.addHostKeyVerifier(object : HostKeyVerifier {
                    override fun verify(hostname: String, port: Int, k: PublicKey): Boolean {
                        pin = sha256(k); type = KeyType.fromKey(k).toString()
                        decision = HostTrust.decide(saved, pin)
                        return decision == HostDecision.Trusted
                    }
                    override fun findExistingAlgorithms(hostname: String, port: Int): List<String> = emptyList()
                })
                client.setConnectTimeout(4_000)
                client.setTimeout(8_000)
                client.connect(host, dev.port)
                client.authPublickey(dev.user, client.loadKeys(pem, null as String?, pass?.let { PasswordUtils.createOneOff(it.toCharArray()) }))
                client.connection.keepAlive.keepAliveInterval = 5
                currentCoroutineContext().ensureActive()
                connected()
                conn.value = Conn.Online("$label · $host", pin, false, takeNote())
                val win = isWindows(client)
                // The system in the profile is typed by hand; the computer itself has just answered that it is Windows.
                if (win && !dev.os.contains("windows", true)) KassentraData.setOs(context, dev.id, "Windows")
                coroutineScope {
                    // Tasks (top needs 0.5 s) run on their own channel so metrics keep a steady 2 s rhythm.
                    val taskLoop = launch {
                        var n = 0
                        while (isActive && client.isConnected) {
                            tasks.value = parseTasks(exec(client, if (win) WIN_TASKS else TASKS))
                            if (!win && (n++ % 450 == 0 || smartNow)) { smartNow = false; smart.value = parseSmart(exec(client, smartScript()), smart.value) }
                            delay(4_000)
                        }
                    }
                    var next = System.currentTimeMillis()
                    var tick = 0
                    val lan = routes.firstOrNull { it.second == "LAN" }
                    while (isActive && client.isConnected) {
                        // On Tailscale: once a minute check whether home LAN is reachable again and switch back.
                        if (label != "LAN" && lan != null && ++tick % 30 == 0 && reachable(lan.first, dev.port, 1_000)) {
                            pendingNote = str(R.string.term_note_back_on_lan); changeAt = System.currentTimeMillis(); break
                        }
                        metrics.value = parseMetrics(exec(client, if (win) WIN_METRICS else METRICS), hist(dev.id))
                        next += 2_000
                        delay(maxOf(0L, next - System.currentTimeMillis()))
                    }
                    taskLoop.cancel()
                }
                throw java.io.IOException(str(R.string.term_error_connection_closed))
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                when (decision) {
                    HostDecision.Unknown -> { conn.value = Conn.NeedsTrust(dev.name, "$label · $host", pin, type); return }
                    HostDecision.Mismatch -> { conn.value = Conn.HostChanged(dev.name, dev.hostPin.orEmpty(), pin, type); return }
                    else -> if (last?.let { isAuthFailure(it) } != true) last = e
                }
            } finally {
                runCatching { client.disconnect() }
            }
        }
        throw last ?: IllegalStateException("no route")
    }

    /** One-shot check of every route of a device: latency, host-key state, auth, and the server's identity. */
    suspend fun probe(context: Context, d: Device): List<String> = withContext(Dispatchers.IO) {
        KeyVault.ensureBouncyCastle()
        val key = KeyVault.list(context).firstOrNull { it.id == d.keyId } ?: KeyVault.ensureDefault(context)
        val pem = KeyVault.privatePem(context, key.id); val pass = KeyVault.passphrase(context, key.id)
        listOfNotNull(d.lanHost.ifBlank { null }?.let { it to "LAN" }, d.tailscaleHost.ifBlank { null }?.let { it to "Tailscale" }).map { (host, label) ->
            val c = SSHClient(); var pin = ""; var decision: HostDecision? = null
            val t0 = System.currentTimeMillis()
            try {
                c.addHostKeyVerifier(object : HostKeyVerifier {
                    override fun verify(hostname: String, port: Int, k: PublicKey): Boolean {
                        pin = sha256(k); decision = HostTrust.decide(d.hostPin, pin); return decision == HostDecision.Trusted
                    }
                    override fun findExistingAlgorithms(hostname: String, port: Int): List<String> = emptyList()
                })
                c.setConnectTimeout(4_000); c.setTimeout(8_000)
                c.connect(host, d.port)
                val ms = System.currentTimeMillis() - t0
                c.authPublickey(d.user, c.loadKeys(pem, null as String?, pass?.let { PasswordUtils.createOneOff(it.toCharArray()) }))
                val who = exec(c, "uname -sr; hostname").trim().replace("\n", " · ")
                str(R.string.term_probe_ok, label, host, ms, who)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                when (decision) {
                    HostDecision.Unknown -> str(R.string.term_probe_needs_trust, label, host, pin)
                    HostDecision.Mismatch -> str(R.string.term_probe_host_changed, label, host)
                    else -> str(R.string.term_probe_failed, label, host,
                        if (generateSequence<Throwable>(e) { it.cause }.any { it is java.net.ConnectException ||
                            it is java.net.SocketTimeoutException || it is java.net.NoRouteToHostException || it is java.net.UnknownHostException })
                            str(R.string.term_probe_no_route) else reason(e))
                }
            } finally {
                runCatching { c.disconnect() }
            }
        }.ifEmpty { listOf(str(R.string.term_probe_no_address)) }
    }

    private fun cpuSample(h: DevHist, f: List<String>): Float? = synchronized(h) {
        val v = f.drop(2).take(8).map { it.toLongOrNull() ?: 0L }
        val total = v.sum(); val idle = v.getOrElse(3) { 0L } + v.getOrElse(4) { 0L }
        val r = h.prevCpu?.let { p -> val dt = total - p[0]; if (dt > 0) 100f * (dt - (idle - p[1])) / dt else null }
        h.prevCpu = longArrayOf(total, idle)
        r
    }

    /** Start/stop background samplers to match [sampled] (called on switch, app start/stop). */
    @Synchronized fun syncSamplers(context: Context, running: Boolean = true) {
        val app = context.applicationContext
        val want = if (running) synchronized(sampled) { sampled.toSet() } else emptySet()
        samplers.keys.filter { it !in want }.forEach { samplers.remove(it)?.cancel() }
        want.filter { samplers[it]?.isActive != true }.forEach { id ->
            samplers[id] = scope.launch {
                // sample holds a session and tries both routes. Only a new main
                // connection can re-enable sampling after the session ends.
                try {
                    sample(app, id)
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    // Local profile or key loading can also fail before trying routes.
                } finally {
                    if (isActive) sampled -= id
                }
            }
        }
    }

    /** CPU/GPU history only, over its own connection; never prompts: requires the already trusted host key. */
    private suspend fun sample(context: Context, id: String) {
        KeyVault.ensureBouncyCastle()
        val dev = KassentraData.device(context, id) ?: return
        val pin = dev.hostPin ?: return
        val key = KeyVault.list(context).firstOrNull { it.id == dev.keyId } ?: KeyVault.ensureDefault(context)
        val pem = KeyVault.privatePem(context, key.id); val pass = KeyVault.passphrase(context, key.id)
        for (host in listOfNotNull(dev.lanHost.ifBlank { null }, dev.tailscaleHost.ifBlank { null })) {
            val c = SSHClient()
            try {
                c.addHostKeyVerifier(object : HostKeyVerifier {
                    override fun verify(hostname: String, port: Int, k: PublicKey): Boolean = sha256(k) == pin
                    override fun findExistingAlgorithms(hostname: String, port: Int): List<String> = emptyList()
                })
                c.setConnectTimeout(4_000); c.setTimeout(8_000)
                c.connect(host, dev.port)
                c.authPublickey(dev.user, c.loadKeys(pem, null as String?, pass?.let { PasswordUtils.createOneOff(it.toCharArray()) }))
                c.connection.keepAlive.keepAliveInterval = 5
                val h = hist(id)
                synchronized(h) { h.prevCpu = null }
                val light = if (isWindows(c)) WIN_METRICS else LIGHT
                var next = System.currentTimeMillis()
                while (currentCoroutineContext().isActive && c.isConnected && id != deviceId) {
                    val text = exec(c, light); val now = System.currentTimeMillis()
                    val gpus = ArrayList<String>(); val names = HashMap<String, String>()
                    for (line in text.lineSequence()) {
                        val f = line.trim().split(Regex("\\s+"))
                        when {
                            f.firstOrNull() == "CPUP" -> f.getOrNull(1)?.toFloatOrNull()?.let { v -> synchronized(h) { h.cpu.addLast(now to v); while (h.cpu.size > 70) h.cpu.removeFirst() } }
                            f.firstOrNull() == "CPU" -> cpuSample(h, f)?.let { v -> synchronized(h) { h.cpu.addLast(now to v); while (h.cpu.size > 70) h.cpu.removeFirst() } }
                            line.startsWith("NV,") || f.firstOrNull() == "GPU" || f.firstOrNull() == "GPUF" -> gpus += line.trim()
                            line.startsWith("GPUN ") -> names[line.substringAfter(" ").substringBefore(" ")] = line.substringAfter(" ").substringAfter(" ", "")
                        }
                    }
                    runCatching { parseGpus(now, gpus, names, h) }
                    next += 2_000
                    delay(maxOf(0L, next - System.currentTimeMillis()))
                }
                return
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
            } finally {
                runCatching { c.disconnect() }
            }
        }
    }

    /** Windows OpenSSH (C214): no uname; `cmd /c ver` answers from both cmd and PowerShell default shells. */
    private fun isWindows(client: SSHClient): Boolean {
        val u = runCatching { exec(client, "uname -s") }.getOrDefault("")
        if (Regex("Linux|Darwin|BSD").containsMatchIn(u)) return false
        return runCatching { exec(client, "cmd /c ver") }.getOrDefault("").contains("Windows")
    }

    /** PowerShell script passed as -EncodedCommand: works whatever the default SSH shell is. */
    private fun ps(script: String): String =
        "powershell -NoProfile -NonInteractive -EncodedCommand " +
            android.util.Base64.encodeToString(script.toByteArray(Charsets.UTF_16LE), android.util.Base64.NO_WRAP)

    /** Same line format as METRICS; CPUP is a ready percentage (Windows has no /proc/stat). */
    private val WIN_METRICS = ps("""
${D}o=Get-CimInstance Win32_OperatingSystem
"CPUP " + (Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'").PercentProcessorTime
"MEM MemTotal: " + ${D}o.TotalVisibleMemorySize + " kB"
"MEM MemAvailable: " + ${D}o.FreePhysicalMemory + " kB"
"MEM SwapTotal: " + ${D}o.SizeStoredInPagingFiles + " kB"
"MEM SwapFree: " + ${D}o.FreeSpaceInPagingFiles + " kB"
${D}d=Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"
"DISK " + ${D}d.Size + " " + (${D}d.Size - ${D}d.FreeSpace)
"UP " + [int]((Get-Date) - ${D}o.LastBootUpTime).TotalSeconds
"CORES " + [Environment]::ProcessorCount
# The thermal zones of the board, in tenths of a kelvin; readable without administrator rights. Boards without a sensor give a constant or nothing.
Get-CimInstance Win32_PerfFormattedData_Counters_ThermalZoneInformation -ErrorAction SilentlyContinue | ForEach-Object { ${D}c=[int](${D}_.HighPrecisionTemperature * 100 - 273150); if (${D}c -gt 10000 -and ${D}c -lt 125000) { "TEMP acpitz " + ${D}c } }
"HOST " + ${D}env:COMPUTERNAME
${D}n=@(Get-NetAdapterStatistics -ErrorAction SilentlyContinue)
"NET " + (${D}n | Measure-Object ReceivedBytes -Sum).Sum + " " + (${D}n | Measure-Object SentBytes -Sum).Sum
if (Get-Command nvidia-smi -ErrorAction SilentlyContinue) { nvidia-smi --query-gpu=index,name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw,clocks.gr,fan.speed --format=csv,noheader,nounits | ForEach-Object { "NV," + ${D}_ } }
""".trimIndent())

    private val WIN_TASKS = ps("\"NOW \" + [DateTimeOffset]::UtcNow.ToUnixTimeSeconds(); \"NOTMUX\"")

    private fun exec(client: SSHClient, script: String): String = client.startSession().use { s ->
        val cmd = s.exec(script)
        val text = cmd.inputStream.bufferedReader().readText()
        cmd.join(10, TimeUnit.SECONDS)
        text
    }

    internal fun sha256(k: PublicKey): String {
        val blob = Buffer.PlainBuffer().putPublicKey(k).compactData
        return "SHA256:" + Base64.getEncoder().withoutPadding()
            .encodeToString(MessageDigest.getInstance("SHA-256").digest(blob))
    }

    /** True when the server refused the key of the app: the screen then shows the public key to add. */
    internal fun appKeyRejected(e: Throwable): Boolean =
        generateSequence(e) { it.cause }.any { it.javaClass.simpleName == "UserAuthException" }

    /** C400: the computer answered but refused the key. Kept over a later network error of another route, so the
     *  owner reads "key not accepted" instead of "no connection" when LAN worked and only Tailscale was down. */
    internal fun isAuthFailure(e: Throwable) = generateSequence(e) { it.cause }.any { it.javaClass.simpleName == "UserAuthException" }

    internal fun reason(e: Throwable): String {
        if (e !is ShellError && e !is RemoteError) ErrorCapture.caught(ReportKind.Connection, e)
        val chain = generateSequence(e) { it.cause }.toList()
        val text = chain.joinToString(" ") { (it.javaClass.simpleName) + " " + (it.message ?: "") }
        return when {
            "HOST_KEY_NOT_VERIFIABLE" in text -> str(R.string.term_error_host_key_changed)
            chain.any { it.javaClass.simpleName == "UserAuthException" } -> str(R.string.term_error_key_not_accepted)
            chain.any { it is java.net.ConnectException || it is java.net.SocketTimeoutException ||
                it is java.net.NoRouteToHostException || it is java.net.UnknownHostException } -> str(R.string.term_error_no_connection)
            else -> str(R.string.term_error_ssh, chain.last().javaClass.simpleName)
        }
    }

    private const val D = "$"
    // Read-only probes: /proc, /sys, df, tmux, ps. Nothing on the server is changed.
    private val GPU_CMDS = listOf(
        // GPUs: amdgpu/i915/xe expose load in sysfs; NVIDIA via nvidia-smi. No root needed.
        "for c in /sys/class/drm/card[0-9] /sys/class/drm/card[0-9][0-9]; do d=${D}c/device; [ -r ${D}d/gpu_busy_percent ] || continue; " +
            "h=${D}(ls -d ${D}d/hwmon/hwmon* 2>/dev/null | head -1); v() { cat \"${D}@\" 2>/dev/null || echo -; }; " +
            "echo \"GPU ${D}{c##*/} ${D}(v ${D}d/gpu_busy_percent) ${D}(v ${D}d/mem_info_vram_used) ${D}(v ${D}d/mem_info_vram_total) ${D}(v ${D}h/temp1_input) " +
            "${D}(v ${D}h/power1_average) ${D}(v ${D}h/freq1_input) ${D}(v ${D}h/fan1_input) ${D}(v ${D}d/boot_vga)\"; " +
            "echo \"GPUN ${D}{c##*/} ${D}(lspci -s ${D}(basename ${D}(readlink -f ${D}d)) 2>/dev/null | sed 's/^[^ ]* [^:]*: //')\"; done",
        // Summed gfx engine time of all amdgpu clients this user can see (one value per client id).
        // grep -s skips fdinfo of processes that just exited (mawk would stop on them).
        "echo \"GPUF ${D}(grep -s -H -E '^drm-(driver|client-id|engine-gfx):' /proc/[0-9]*/fdinfo/* | awk '{split(${D}0,p,\":\"); f=p[1]; k=p[2]; v=${D}0; " +
            "sub(/^[^\\t]*\\t/,\"\",v); if(k==\"drm-driver\")d[f]=v; else if(k==\"drm-client-id\")i[f]=v; else if(k==\"drm-engine-gfx\"){split(v,q,\" \"); g[f]=q[1]}} " +
            "END{for(f in g) if(d[f]==\"amdgpu\" && i[f]!=\"\") s[i[f]]=g[f]; t=0; for(k in s)t+=s[k]; printf \"%d\",t}')\"",
        "command -v nvidia-smi >/dev/null && nvidia-smi --query-gpu=index,name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw,clocks.gr,fan.speed " +
            "--format=csv,noheader,nounits 2>/dev/null | sed 's/^/NV,/'",
    )
    private val CPU_CMD = "echo \"CPU ${D}(head -1 /proc/stat)\""
    /** Background sampling for devices not on screen: CPU + GPU only. */
    private val LIGHT = (listOf(CPU_CMD) + GPU_CMDS).joinToString("; ")

    private val METRICS = (listOf(
        CPU_CMD,
        "grep -E '^(MemTotal|MemAvailable|SwapTotal|SwapFree):' /proc/meminfo | sed 's/^/MEM /'",
        "echo \"DISK ${D}(df -B1 --output=size,used / | tail -1)\"",
        "echo \"UP ${D}(cat /proc/uptime)\"",
        "echo \"LOAD ${D}(cat /proc/loadavg)\"",
        "for h in /sys/class/hwmon/hwmon*; do n=${D}(cat ${D}h/name 2>/dev/null); for t in ${D}h/temp*_input; do [ -r \"${D}t\" ] && echo \"TEMP ${D}n ${D}(cat ${D}t)\"; done; done",
        "awk 'NR>2 && ${D}1!=\"lo:\" {rx+=${D}2; tx+=${D}10} END {print \"NET\", rx, tx}' /proc/net/dev",
        "echo \"CORES ${D}(nproc)\"",
        "echo \"HOST ${D}(hostname 2>/dev/null || cat /proc/sys/kernel/hostname)\"",
        "lsblk -b -P -o NAME,PKNAME,MODEL,SIZE,TYPE,TRAN,ROTA,FSTYPE,FSUSED,FSSIZE,MOUNTPOINT,LABEL 2>/dev/null | grep -v 'TYPE=\"loop\"' | sed 's/^/BLK /'",
        "for d in /sys/block/sd* /sys/block/nvme*n*; do [ -e \"${D}d\" ] && echo \"BIO ${D}{d##*/} ${D}(cat ${D}d/stat) ${D}(cat ${D}d/device/ioerr_cnt 2>/dev/null || echo -)\"; done"
    ) + GPU_CMDS).joinToString("; ")

    /** Disks whose bridge rejected SMART: never asked again this session (each rejection bumps the kernel ioerr counter). */
    @Volatile private var smartNow = false
    /** Read SMART at the next task tick (≤4 s) instead of waiting for the 30-minute schedule. */
    fun requestSmart() { smartNow = true }

    private val smartSkip = java.util.Collections.synchronizedSet(HashSet<String>())
    /** First ioerr_cnt seen per disk this session, to show growth instead of a lifetime total. */
    private val ioBase = HashMap<String, Long>()

    /** One smartctl call per disk: USB bridges get SAT directly (the plain probe always fails on them). */
    private fun smartScript(): String {
        val skip = smartSkip.joinToString(" ")
        return "for d in /dev/sd? /dev/nvme?; do [ -e \"${D}d\" ] || continue; n=${D}{d##*/}; case \" $skip \" in *\" ${D}n \"*) continue;; esac; " +
            "if [ \"${D}(lsblk -dno TRAN ${D}d 2>/dev/null)\" = usb ]; then o=${D}(sudo -n /usr/sbin/smartctl -n standby -j -a -d sat ${D}d 2>/dev/null); " +
            "else o=${D}(sudo -n /usr/sbin/smartctl -n standby -j -a ${D}d 2>/dev/null); fi; " +
            "echo \"SMART ${D}n ${D}(printf %s \"${D}o\" | tr -d '\\n')\"; done"
    }

    private val TASKS = listOf(
        "echo \"NOW ${D}(date +%s)\"",
        "command -v tmux >/dev/null || echo NOTMUX",
        "tmux ls -F '#{session_name}|#{session_windows}|#{session_created}|#{session_attached}|#{pane_current_command}' 2>/dev/null | sed 's/^/S|/'",
        "tmux ls -F '#{session_name}' 2>/dev/null | while IFS= read -r s; do tmux capture-pane -p -t \"${D}s\" 2>/dev/null | grep -v '^[[:space:]]*${D}' | tail -3 | sed \"s/^/L|${D}s|/\"; done",
        // Current CPU per process: second top sample (0.5 s window), excluding the probe itself.
        "LC_ALL=C top -b -n 2 -d 0.5 -w 200 -o %CPU | awk '/^ *PID/{b++; next} b==2 && NF>=12 && ${D}12!=\"top\" {print \"P|\"${D}1\"|0|\"${D}9\"|\"${D}10\"|\"${D}12; if(++c==6) exit}'"
    ).joinToString("; ")

    private fun parseMetrics(text: String, h: DevHist): Metrics {
        val now = System.currentTimeMillis()
        var cpu = 0f; var cpuValid = false; var cores = 1; var load = ""; var host = ""
        val mem = HashMap<String, Long>()
        var diskTotal = 0L; var diskUsed = 0L; var up = 0L; var rx = 0L; var tx = 0L
        val temps = LinkedHashMap<String, Float>()
        val blk = ArrayList<Map<String, String>>()
        val gpuLines = ArrayList<String>(); val gpuNames = HashMap<String, String>()
        val io = HashMap<String, Pair<LongArray, Long?>>()
        for (line in text.lineSequence()) runCatching {
            if (line.startsWith("NV,")) { gpuLines += line; return@runCatching }
            if (line.startsWith("GPUN ")) { gpuNames[line.substringAfter(" ").substringBefore(" ")] = line.substringAfter(" ").substringAfter(" ", ""); return@runCatching }
            if (line.startsWith("BLK ")) { blk += Regex("(\\w+)=\"([^\"]*)\"").findAll(line).associate { it.groupValues[1] to it.groupValues[2] }; return@runCatching }
            val f = line.trim().split(Regex("\\s+"))
            when (f.firstOrNull()) {
                "CPU" -> cpuSample(h, f)?.let { cpu = it; cpuValid = true }
                "CPUP" -> f[1].toFloatOrNull()?.let { cpu = it; cpuValid = true }
                "MEM" -> mem[f[1].trimEnd(':')] = (f[2].toLongOrNull() ?: 0L) * 1024
                "DISK" -> { diskTotal = f[1].toLong(); diskUsed = f[2].toLong() }
                "UP" -> up = f[1].toDouble().toLong()
                "LOAD" -> load = f.drop(1).take(3).joinToString(" ")
                "TEMP" -> {
                    val c = (f[2].toLongOrNull() ?: 0L) / 1000f
                    if (c > (temps[f[1]] ?: -1f)) temps[f[1]] = c
                }
                "NET" -> { rx = f[1].toLong(); tx = f[2].toLong() }
                "CORES" -> cores = f[1].toIntOrNull() ?: 1
                "HOST" -> host = f.getOrElse(1) { "" }
                "GPU", "GPUF" -> gpuLines += line.trim()
                "BIO" -> io[f[1]] = longArrayOf(f[4].toLong(), f[8].toLong()) to f.last().let { e -> if (e == "-") null else java.lang.Long.decode(e) }
            }
        }
        var rxRate = 0L; var txRate = 0L
        prevNet?.let { p ->
            val sec = (now - prevAt) / 1000.0
            if (sec > 0) {
                rxRate = ((rx - p[0]) / sec).toLong().coerceAtLeast(0)
                txRate = ((tx - p[1]) / sec).toLong().coerceAtLeast(0)
            }
        }
        prevNet = longArrayOf(rx, tx); prevAt = now
        if (cpuValid) synchronized(h) { h.cpu.addLast(now to cpu); while (h.cpu.size > 70) h.cpu.removeFirst() }
        val ioSec = (now - prevIoAt) / 1000.0
        val disks = blk.filter { it["TYPE"] == "disk" }.map { d ->
            val name = d["NAME"].orEmpty(); val cur = io[name]; val prev = prevIo[name]
            val rate = { i: Int -> if (cur != null && prev != null && ioSec > 0) (((cur.first[i] - prev[i]) * 512) / ioSec).toLong().coerceAtLeast(0) else 0L }
            DiskInfo(name, d["MODEL"].orEmpty().trim(), d["SIZE"]?.toLongOrNull() ?: 0L, d["TRAN"].orEmpty(), d["ROTA"] == "1",
                if (name.startsWith("nvme")) temps["nvme"] else null, rate(0), rate(1), cur?.second,
                blk.filter { it["TYPE"] == "part" && it["PKNAME"] == name }.map { p ->
                    PartInfo(p["NAME"].orEmpty(), p["FSTYPE"].orEmpty(), p["LABEL"].orEmpty(), p["MOUNTPOINT"].orEmpty(),
                        p["FSUSED"]?.toLongOrNull() ?: 0L, p["FSSIZE"]?.toLongOrNull() ?: 0L) })
        }
        io.forEach { (k, v) -> prevIo[k] = v.first; v.second?.let { e -> ioBase.putIfAbsent(k, e) } }; prevIoAt = now
        val disksWithGrowth = disks.map { d -> d.copy(ioErrorsSession = d.ioErrors?.let { e -> e - (ioBase[d.name] ?: e) }) }
        val memTotal = mem["MemTotal"] ?: 0L
        val swapTotal = mem["SwapTotal"] ?: 0L
        return Metrics(now, host, cpu, cores, load, memTotal - (mem["MemAvailable"] ?: 0L), memTotal,
            swapTotal - (mem["SwapFree"] ?: 0L), swapTotal, diskUsed, diskTotal, up, temps, rxRate, txRate,
            synchronized(h) { h.cpu.map { it.second } }, synchronized(h) { h.cpu.map { it.first } }, disksWithGrowth, parseGpus(now, gpuLines, gpuNames, h))
    }

    private fun gpuName(raw: String?, fallback: String): String {
        val r = raw?.substringBefore(" (rev")?.trim().orEmpty()
        if (r.isEmpty()) return fallback
        Regex("\\[([^\\]]+)]$").find(r)?.let { return it.groupValues[1] }
        return r.substringAfterLast("] ").ifEmpty { r }
    }

    private fun parseGpus(now: Long, lines: List<String>, names: Map<String, String>, dh: DevHist): List<GpuInfo> {
        fun n(s: String?) = s?.trim()?.takeIf { it != "-" && it.isNotEmpty() && !it.startsWith("[") }
        val out = ArrayList<GpuInfo>()
        // Engine-time load from fdinfo (null on the first sample or when no amdgpu client is visible).
        val fdBusy: Float? = lines.firstOrNull { it.startsWith("GPUF") }?.split(Regex("\\s+"))?.getOrNull(1)?.toLongOrNull()?.let { ns ->
            synchronized(dh) {
                val prev = dh.fdPrev; dh.fdPrev = longArrayOf(ns, now)
                if (prev == null || now <= prev[1] || ns < prev[0]) null
                else ((ns - prev[0]) / ((now - prev[1]) * 1_000_000.0) * 100).toFloat().coerceIn(0f, 100f)
            }
        }
        for (l in lines.filter { !it.startsWith("GPUF") }) runCatching {
            val g = if (l.startsWith("NV,")) {
                val f = l.split(",").map { it.trim() }
                GpuInfo("nv" + f[1], f[2], n(f[3])?.toFloatOrNull(), n(f[4])?.toLongOrNull()?.times(1L shl 20), n(f[5])?.toLongOrNull()?.times(1L shl 20),
                    n(f[6])?.toFloatOrNull(), n(f[7])?.toFloatOrNull(), n(f[8])?.toFloatOrNull()?.toInt(), n(f[9])?.let { "$it%" }, f[1] == "0", emptyList(), emptyList())
            } else {
                val f = l.split(Regex("\\s+"))
                // gpu_busy_percent stuck at 100 at the lowest clock = APU in GFXOFF: use the engine time instead.
                val raw = n(f[2])?.toFloatOrNull(); val mhz = n(f[7])?.toLongOrNull()?.div(1_000_000)
                val busy = if (raw != null && raw >= 99.5f && (mhz ?: Long.MAX_VALUE) <= 400 && fdBusy != null) fdBusy
                    else if (raw != null && raw >= 99.5f && (mhz ?: Long.MAX_VALUE) <= 400) null else raw
                GpuInfo(f[1], gpuName(names[f[1]], f[1]), busy, n(f[3])?.toLongOrNull(), n(f[4])?.toLongOrNull(),
                    n(f[5])?.toLongOrNull()?.div(1000f), n(f[6])?.toLongOrNull()?.div(1_000_000f), n(f[7])?.toLongOrNull()?.div(1_000_000)?.toInt(),
                    n(f[8])?.let { "$it rpm" }, f.getOrNull(9) == "1", emptyList(), emptyList())
            }
            out += synchronized(dh) {
                val h = dh.gpu.getOrPut(g.id) { ArrayDeque() }
                g.busy?.let { h.addLast(now to it); while (h.size > 70) h.removeFirst() }
                g.copy(history = h.map { it.second }, times = h.map { it.first })
            }
        }
        return out.sortedByDescending { it.primary }
    }

    private fun parseSmart(text: String, prev: Map<String, SmartInfo>): Map<String, SmartInfo> {
        val out = HashMap<String, SmartInfo>()
        for (line in text.lineSequence().filter { it.startsWith("SMART ") }) {
            val rest = line.removePrefix("SMART "); val name = rest.substringBefore(' '); val json = rest.substringAfter(' ', "").trim()
            out[name] = runCatching { smartFrom(json, prev[name]) }.getOrElse { SmartInfo(error = str(R.string.term_smart_unparsed)) }
            if (out[name]?.unsupported == true) smartSkip += name
        }
        smartSkip.forEach { n -> prev[n]?.let { out.putIfAbsent(n, it) } }  // keep showing the verdict without asking again
        return out
    }

    private fun smartFrom(json: String, prev: SmartInfo?): SmartInfo {
        if (json.isEmpty()) return SmartInfo(error = str(R.string.term_smart_no_access))
        if ("STANDBY" in json) return (prev ?: SmartInfo()).copy(standby = true, error = null)
        val o = org.json.JSONObject(json)
        val attrs = HashMap<Int, Long>()
        o.optJSONObject("ata_smart_attributes")?.optJSONArray("table")?.let { a ->
            for (i in 0 until a.length()) a.getJSONObject(i).let { r -> attrs[r.getInt("id")] = r.optJSONObject("raw")?.optLong("value") ?: 0L }
        }
        val nv = o.optJSONObject("nvme_smart_health_information_log")
        val status = o.optJSONObject("smart_status")
        // A disk that answers without any SMART data does not support it: it is not asked again.
        val unsupported = status == null && nv == null && attrs.isEmpty()
        return SmartInfo(
            passed = if (status?.has("passed") == true) status.getBoolean("passed") else null,
            temp = o.optJSONObject("temperature")?.takeIf { it.has("current") }?.getInt("current"),
            hours = o.optJSONObject("power_on_time")?.takeIf { it.has("hours") }?.getLong("hours"),
            reallocated = attrs[5], pending = attrs[197], uncorrectable = attrs[198],
            wearPercent = nv?.takeIf { it.has("percentage_used") }?.getInt("percentage_used"),
            mediaErrors = nv?.takeIf { it.has("media_errors") }?.getLong("media_errors"),
            unsupported = unsupported,
            error = if (unsupported) str(R.string.term_smart_unsupported) else null)
    }

    private fun parseTasks(text: String): TaskSnapshot {
        var now = System.currentTimeMillis() / 1000
        var noTmux = false
        val sessions = ArrayList<TmuxSession>()
        val tails = HashMap<String, MutableList<String>>()
        val procs = ArrayList<Proc>()
        for (line in text.lineSequence()) runCatching {
            when {
                line.startsWith("NOW ") -> now = line.substring(4).trim().toLong()
                line == "NOTMUX" -> noTmux = true
                line.startsWith("S|") -> line.split('|').let { p ->
                    if (p.size >= 6) sessions += TmuxSession(p[1], p[2].toIntOrNull() ?: 0,
                        now - (p[3].toLongOrNull() ?: now), p[4] != "0", p[5], emptyList())
                }
                line.startsWith("L|") -> line.split('|', limit = 3).let { p ->
                    if (p.size == 3) tails.getOrPut(p[1]) { mutableListOf() } += p[2]
                }
                line.startsWith("P|") -> line.split('|').let { p ->
                    if (p.size >= 6) procs += Proc(p[1].toIntOrNull() ?: 0, p[2].toLongOrNull() ?: 0L,
                        p[3].toFloatOrNull() ?: 0f, p[4].toFloatOrNull() ?: 0f, p[5])
                }
            }
        }
        return TaskSnapshot(System.currentTimeMillis(), sessions.map { it.copy(tail = tails[it.name].orEmpty()) }, procs, noTmux)
    }
}
