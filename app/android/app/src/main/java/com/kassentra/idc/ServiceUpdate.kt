package com.kassentra.idc

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/**
 * C326: "Update the service" — the newest device service bundle from the owner's self-hosted server,
 * copied to a Linux or SteamOS computer over SSH and installed there. The bundle's own checksums are
 * checked on the computer; the installer refuses while the AI is working (no --force here).
 */
object ServiceUpdate {
    data class Bundle(val name: String, val bytes: ByteArray, val sha256: String, val origin: String)

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    private val LINUX_NAME = Regex("""^kassentra-idc-device-[A-Za-z0-9._-]+\.tar\.gz$""")
    private val WINDOWS_NAME = Regex("""^kassentra-idc-device-[A-Za-z0-9._-]+-windows-x86_64\.exe$""")

    /** C345: [windows] = the Windows service (one .exe) instead of the Linux bundle. */
    suspend fun fetch(c: Context, windows: Boolean = false, onInvalidSignature: () -> Unit = {}): Bundle? = withContext(Dispatchers.IO) {
        var invalid = false
        for (l in Idc.links(c)) {
            val b = runCatching {
                val con = URL(l.origin + "/app/v1/device-bundle" + if (windows) "?os=windows" else "").openConnection() as HttpURLConnection
                con.connectTimeout = 10_000; con.readTimeout = 60_000
                con.setRequestProperty("Authorization", "Bearer ${l.token}")
                try {
                    if (con.responseCode != 200) return@runCatching null
                    val name = con.getHeaderField("X-IDC-Bundle-Name") ?: return@runCatching null
                    val sum = con.getHeaderField("X-IDC-Bundle-Sha256") ?: return@runCatching null
                    // Not readNBytes(): it exists only since Android 13, on older phones the update was silently "not there".
                    val out = java.io.ByteArrayOutputStream()
                    con.inputStream.use { input ->
                        val part = ByteArray(64 * 1024)
                        while (true) {
                            val n = input.read(part)
                            if (n < 0) break
                            out.write(part, 0, n)
                            if (out.size() > 64 * 1024 * 1024) return@runCatching null
                        }
                    }
                    val bytes = out.toByteArray()
                    if (!UpdateSignature.verify(bytes, con.getHeaderField("X-IDC-Bundle-Signature"))) {
                        invalid = true
                        return@runCatching null
                    }
                    if (hex(MessageDigest.getInstance("SHA-256").digest(bytes)) != sum) return@runCatching null
                    if (!(if (windows) WINDOWS_NAME else LINUX_NAME).matches(name)) return@runCatching null
                    Bundle(name, bytes, sum, l.origin)
                } finally { con.disconnect() }
            }.getOrNull()
            if (b != null) return@withContext b
        }
        if (invalid) onInvalidSignature()
        null
    }

    /** The version text of the bundle name, e.g. "rust-747afc9". */
    fun version(name: String) = name.removePrefix("kassentra-idc-device-").removeSuffix(".tar.gz").removeSuffix("-windows-x86_64.exe")

    /** The newest version on the owner's server; only the name is read, nothing is downloaded. */
    suspend fun latest(c: Context): String? = withContext(Dispatchers.IO) {
        Idc.links(c).firstNotNullOfOrNull { l ->
            runCatching {
                val con = URL(l.origin + "/app/v1/device-bundle").openConnection() as HttpURLConnection
                con.connectTimeout = 10_000; con.readTimeout = 15_000
                con.setRequestProperty("Authorization", "Bearer ${l.token}")
                try { if (con.responseCode == 200) con.getHeaderField("X-IDC-Bundle-Name")?.takeIf { LINUX_NAME.matches(it) }?.let(::version) else null }
                finally { con.disconnect() }
            }.getOrNull()
        }
    }

    data class Installed(val version: String, val running: Boolean)
    private const val VERSION_LINUX = """: "${'$'}{XDG_RUNTIME_DIR:=/run/user/${'$'}(id -u)}"; export XDG_RUNTIME_DIR; H="${'$'}HOME/.local/lib/kassentra-idc"
if [ -f "${'$'}H/idc-agent" ]; then echo "IDC ${'$'}(cat "${'$'}H/VERSION" 2>/dev/null || echo ?) ${'$'}(systemctl --user is-active kassentra-idc-device.service 2>/dev/null)"; else echo "IDC none"; fi"""
    private const val VERSION_WINDOWS = """${'$'}h="${'$'}env:LOCALAPPDATA\KassentraIDC";if(Test-Path "${'$'}h\idc-agent.exe"){
${'$'}v=if(Test-Path "${'$'}h\VERSION"){(Get-Content "${'$'}h\VERSION" -Raw).Trim()}else{'?'}
${'$'}r=if(Get-Process idc-agent -EA SilentlyContinue | Where-Object {${'$'}_.Path -like "${'$'}h\*"}){'active'}else{'inactive'}
Write-Output "IDC ${'$'}v ${'$'}r"}else{Write-Output 'IDC none'}"""

    /** What is installed on the computer; null = there is no service. */
    suspend fun installed(c: Context, d: Device, windows: Boolean): Installed? = parseInstalled(ShellChannel.run(c, d.id,
        if (windows) encodedPowerShell(VERSION_WINDOWS) else VERSION_LINUX, max = 4096, timeoutSec = 25))

    fun parseInstalled(raw: String): Installed? {
        val line = raw.lines().map { it.trim() }.lastOrNull { it.startsWith("IDC ") } ?: error("no answer")
        if (line == "IDC none") return null
        val part = line.split(' ')
        return Installed(part.getOrElse(1) { "?" }, part.getOrNull(2) == "active")
    }

    /** A computer without the service gets the address of the server it is installed from; an installed one keeps its own. */
    fun firstServer(origin: String): String {
        require(Regex("^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$").matches(origin)) { "unexpected address" }
        return """S="${'$'}HOME/.config/kassentra-idc"; [ -f "${'$'}HOME/.local/lib/kassentra-idc/idc-agent" ] || [ -s "${'$'}S/server" ] || [ -f "${'$'}S/service-token" ] || (umask 077; mkdir -p "${'$'}S" && echo '$origin' > "${'$'}S/server"); """
    }

    // An SSH session on SteamOS has no XDG_RUNTIME_DIR, so systemctl --user cannot reach the user bus without it.
    const val SCRIPT = """: "${'$'}{XDG_RUNTIME_DIR:=/run/user/${'$'}(id -u)}"; export XDG_RUNTIME_DIR; : "${'$'}{DBUS_SESSION_BUS_ADDRESS:=unix:path=${'$'}XDG_RUNTIME_DIR/bus}"; export DBUS_SESSION_BUS_ADDRESS
D="${'$'}HOME/.cache/kassentra-idc-update"; rm -rf "${'$'}D"; mkdir -p "${'$'}D" && cat > "${'$'}D/b.tgz" && cd "${'$'}D" && tar xzf b.tgz && cd kassentra-idc-device && sha256sum -c SHA256SUMS --quiet && { sh ./install.sh > "${'$'}D/log" 2>&1; r=${'$'}?; tail -n 8 "${'$'}D/log"; echo "RC=${'$'}r"; }; cd /; rm -rf "${'$'}D"
"""

    /** Copies and installs; returns the installer's last lines. */
    suspend fun install(c: Context, d: Device, b: Bundle): String =
        ShellChannel.run(c, d.id, firstServer(b.origin) + SCRIPT, max = 16 * 1024, input = b.bytes, timeoutSec = 180)

    /** Linux/SteamOS or Windows, asked from the computer itself (the "OS" field is the owner's own words). */
    suspend fun isWindows(c: Context, d: Device): Boolean =
        ScreenCast.osOf(ShellChannel.run(c, d.id, ScreenCast.PROBE + " 2>&1", max = 4096, timeoutSec = 15)) == ScreenCast.Os.Windows

    /**
     * C345: Windows. Binary input through the Windows SSH shell is not reliable, so the new idc-agent.exe goes by SFTP
     * into the service folder under a fresh name, then a PowerShell script checks its SHA-256 and swaps it in, with the
     * same rules as on Linux: skipped while the AI runs background processes, rolled back if it does not come up.
     */
    suspend fun installWindows(c: Context, d: Device, b: Bundle): String {
        val name = "idc-agent-new-" + (100000..999999).random() + ".exe"
        val target = RemoteFs.upload(c, d.id, "AppData/Local/KassentraIDC", name, b.bytes.inputStream())
        val sent = target.substringAfterLast('/')
        require(Regex("""^idc-agent-new-[0-9]{6}(?: \([0-9]+\))?\.exe$""").matches(sent)) { "unexpected name" }
        val script = c.resources.openRawResource(com.kassentra.idc.app.R.raw.win_service_update).use { String(it.readBytes(), Charsets.UTF_8) }
            .replace("__NAME__", sent).replace("__SHA__", b.sha256.uppercase()).replace("__VER__", version(b.name))
        return ShellChannel.run(c, d.id, encodedPowerShell(script), max = 16 * 1024, timeoutSec = 180)
    }

    /** A PowerShell script as one short command line (cmd allows 8191 characters): gzip + base64, UTF-16 for -EncodedCommand. */
    fun encodedPowerShell(script: String): String {
        val buf = java.io.ByteArrayOutputStream()
        java.util.zip.GZIPOutputStream(buf).use { it.write(script.toByteArray(Charsets.UTF_8)) }
        val packed = java.util.Base64.getEncoder().encodeToString(buf.toByteArray())
        val loader = "\$m=New-Object IO.MemoryStream(,[Convert]::FromBase64String('$packed'));" +
            "\$z=New-Object IO.Compression.GZipStream(\$m,[IO.Compression.CompressionMode]::Decompress);" +
            "\$r=New-Object IO.StreamReader(\$z,[Text.Encoding]::UTF8);iex \$r.ReadToEnd()"
        return "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -InputFormat None -EncodedCommand " +
            java.util.Base64.getEncoder().encodeToString(loader.toByteArray(Charsets.UTF_16LE))
    }
}
