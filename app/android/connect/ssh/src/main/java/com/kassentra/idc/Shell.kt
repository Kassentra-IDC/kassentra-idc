package com.kassentra.idc

import android.content.Context
import com.kassentra.idc.core.design.R
import com.kassentra.idc.reports.ErrorCapture
import com.kassentra.idc.reports.ReportKind
import java.io.InputStream
import java.security.PublicKey
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.schmizz.sshj.SSHClient
import net.schmizz.sshj.connection.channel.direct.Session
import net.schmizz.sshj.transport.verification.HostKeyVerifier
import net.schmizz.sshj.userauth.password.PasswordUtils

/** User-facing reason why a shell could not be opened. */
class ShellError(message: String) : Exception(message)

/**
 * Interactive SSH shell with a pseudo-terminal (xterm-256color) for the terminal screen.
 * Own connection, separate from monitoring. Connects only when the server key matches the
 * pin the user already confirmed; never asks for trust itself. Nothing is executed automatically.
 */
class ShellChannel private constructor(
    private val client: SSHClient, private val session: Session, private val shell: Session.Shell, val route: String
) {
    val input: InputStream get() = shell.inputStream
    private val out = shell.outputStream

    @Synchronized fun write(b: ByteArray, off: Int = 0, len: Int = b.size) { out.write(b, off, len); out.flush() }
    fun resize(cols: Int, rows: Int) { runCatching { shell.changeWindowDimensions(cols, rows, 0, 0) } }
    fun close() {
        runCatching { shell.close() }; runCatching { session.close() }; runCatching { client.disconnect() }
    }

    companion object {
        const val TERM = "xterm-256color"

        /** Connects with the pinned host key (LAN first, then Tailscale); never asks for trust itself. */
        internal suspend fun connect(context: Context, deviceId: String, reportKind: ReportKind = ReportKind.Terminal): Pair<SSHClient, String> {
            KeyVault.ensureBouncyCastle()
            val dev = KassentraData.device(context, deviceId) ?: throw ShellError(str(R.string.term_error_device_not_found))
            val pin = dev.hostPin ?: throw ShellError(str(R.string.term_error_key_not_confirmed))
            val routes = listOfNotNull(dev.lanHost.ifBlank { null }?.let { it to "LAN" },
                dev.tailscaleHost.ifBlank { null }?.let { it to "Tailscale" })
            if (routes.isEmpty() || dev.user.isBlank()) throw ShellError(str(R.string.term_error_no_address_or_user))
            val key = KeyVault.list(context).firstOrNull { it.id == dev.keyId } ?: KeyVault.ensureDefault(context)
            val pem = KeyVault.privatePem(context, key.id); val pass = KeyVault.passphrase(context, key.id)
            var last: Exception? = null
            for ((host, label) in routes) {
                val c = SSHClient(); var mismatch = false
                try {
                    c.addHostKeyVerifier(object : HostKeyVerifier {
                        override fun verify(hostname: String, port: Int, k: PublicKey): Boolean =
                            (SshHub.sha256(k) == pin).also { mismatch = !it }
                        override fun findExistingAlgorithms(hostname: String, port: Int): List<String> = emptyList()
                    })
                    c.setConnectTimeout(4_000); c.setTimeout(15_000)
                    c.connect(host, dev.port)
                    c.authPublickey(dev.user, c.loadKeys(pem, null as String?, pass?.let { PasswordUtils.createOneOff(it.toCharArray()) }))
                    return c to "$label · $host"
                } catch (e: CancellationException) {
                    runCatching { c.disconnect() }; throw e
                } catch (e: Exception) {
                    runCatching { c.disconnect() }
                    if (mismatch) {
                        ErrorCapture.caught(reportKind, ShellError(str(R.string.term_error_host_key_blocked)))
                        throw ShellError(str(R.string.term_error_host_key_blocked))
                    }
                    if (last?.let { SshHub.isAuthFailure(it) } != true) last = e
                }
            }
            val failure = last ?: IllegalStateException("no route")
            ErrorCapture.caught(reportKind, failure)
            throw ShellError(SshHub.reason(failure))
        }

        suspend fun open(context: Context, deviceId: String, cols: Int, rows: Int): ShellChannel = withContext(Dispatchers.IO) {
            val (c, route) = connect(context, deviceId)
            try {
                c.connection.keepAlive.keepAliveInterval = 5
                val s = c.startSession()
                s.allocatePTY(TERM, cols, rows, 0, 0, emptyMap())
                ShellChannel(c, s, s.startShell(), route)
            } catch (e: Exception) {
                if (e !is CancellationException && e !is ShellError) ErrorCapture.caught(ReportKind.Terminal, e)
                runCatching { c.disconnect() }; throw e
            }
        }

        /**
         * A long command without a PTY whose output is read line by line (each line at most [maxLine] chars)
         * until it ends or the caller is cancelled; cancelling closes the channel, which stops the command.
         */
        suspend fun stream(context: Context, deviceId: String, script: String, maxLine: Int = 8 * 1024 * 1024,
                           onLine: suspend (String) -> Unit): Unit = withContext(Dispatchers.IO) {
            val (c, _) = connect(context, deviceId)
            val job = coroutineContext[kotlinx.coroutines.Job]
            val stop = job?.invokeOnCompletion { runCatching { c.disconnect() } }
            try {
                c.startSession().use { s ->
                    val cmd = s.exec(script)
                    val r = cmd.inputStream.bufferedReader(Charsets.UTF_8)
                    val sb = StringBuilder()
                    while (true) {
                        if (job?.isActive == false) throw CancellationException()
                        val ch = r.read(); if (ch < 0) break
                        if (ch == '\n'.code) { onLine(sb.toString()); sb.setLength(0) }
                        else if (sb.length < maxLine) sb.append(ch.toChar())
                    }
                    if (sb.isNotEmpty()) onLine(sb.toString())
                }
            } finally { stop?.dispose(); runCatching { c.disconnect() } }
        }

        /** One command without a PTY; output capped at [max] bytes. [input] goes to stdin (the engine takes JSON there). */
        suspend fun run(context: Context, deviceId: String, script: String, max: Int = 256 * 1024,
                        input: ByteArray? = null, timeoutSec: Long = 20): String = withContext(Dispatchers.IO) {
            val (c, _) = connect(context, deviceId)
            try {
                c.startSession().use { s ->
                    val cmd = s.exec(script)
                    // The input can be large (a photo); it is written while the answer is read, so neither side waits.
                    coroutineScope {
                        val writer = launch(Dispatchers.IO) {
                            runCatching { cmd.outputStream.use { out -> if (input != null && input.isNotEmpty()) out.write(input) } }
                        }
                        val out = cmd.inputStream.use { inp ->
                            val bo = java.io.ByteArrayOutputStream(); val buf = ByteArray(8192)
                            while (bo.size() < max) { val n = inp.read(buf, 0, minOf(buf.size, max - bo.size())); if (n < 0) break; bo.write(buf, 0, n) }
                            bo.toByteArray()
                        }
                        writer.join()
                        cmd.join(timeoutSec, java.util.concurrent.TimeUnit.SECONDS)
                        String(out, Charsets.UTF_8)
                    }
                }
            } finally { runCatching { c.disconnect() } }
        }
    }
}
