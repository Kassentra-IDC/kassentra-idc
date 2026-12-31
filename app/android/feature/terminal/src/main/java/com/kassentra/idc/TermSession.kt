package com.kassentra.idc

import android.content.Context
import com.kassentra.idc.core.design.R
import com.kassentra.idc.reports.ErrorCapture
import com.kassentra.idc.reports.ReportKind
import com.kassentra.idc.core.terminal.emulator.ColorScheme
import com.kassentra.idc.core.terminal.emulator.TerminalEmulator
import com.kassentra.idc.core.terminal.emulator.TerminalOutput
import com.kassentra.idc.core.terminal.emulator.TranscriptScreen
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * One live terminal: SSH shell (PTY) + emulator. Lives in [TermSessions], so it survives screen
 * changes and rotation. Network I/O and parsing run on IO threads; the UI only reads under [lock].
 */
class TermSession(val deviceId: String, cols: Int, rows: Int, private val initial: String? = null) : TerminalOutput {
    sealed interface State {
        data object Connecting : State
        data class Online(val route: String) : State
        /** [lost]: the connection broke by itself (the phone slept, the network changed), the owner did not end it. */
        data class Closed(val reason: String, val lost: Boolean = false) : State
    }

    val state = MutableStateFlow<State>(State.Connecting)
    /** Bumped after every chunk of output; the canvas redraws on change. */
    val version = MutableStateFlow(0L)
    val title = MutableStateFlow("")
    val lock = Any()
    @Volatile var cols = cols; private set
    @Volatile var rows = rows; private set
    private val scheme = ColorScheme(0xffffffff.toInt(), 0xff000000.toInt())
    val emu = TerminalEmulator(this, TranscriptScreen(cols, SCROLLBACK, rows, scheme), cols, rows, scheme)
        .apply { setDefaultUTF8Mode(true) }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val outbox = Channel<ByteArray>(Channel.UNLIMITED)
    @Volatile private var channel: ShellChannel? = null
    private var job: Job? = null

    init {
        // Single writer keeps keystroke order and keeps network writes off the UI thread.
        scope.launch { for (b in outbox) runCatching { channel?.write(b) } }
    }

    fun start(context: Context) {
        if (job?.isActive == true) return
        val app = context.applicationContext
        job = scope.launch {
            state.value = State.Connecting
            val ch = try {
                ShellChannel.open(app, deviceId, cols, rows)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (e !is ShellError) ErrorCapture.caught(ReportKind.Terminal, e)
                closed(e.message ?: str(R.string.term_error_connect_failed)); return@launch
            }
            channel = ch
            val began = System.currentTimeMillis()
            ch.resize(cols, rows)  // size may have changed while connecting
            state.value = State.Online(ch.route)
            if (resumed) { resumed = false; local("\u001b[0m— ${str(R.string.term_connection_restored)} —\r\n") }
            initial?.let { send(it) }  // agent tab: attach to its tmux session
            val buf = ByteArray(32 * 1024)
            var reason = str(R.string.term_session_ended)
            var lost = false
            try {
                while (isActive) {
                    val n = ch.input.read(buf)
                    if (n < 0) break
                    if (n == 0) continue
                    synchronized(lock) { emu.append(buf, 0, n) }
                    watchModes(buf, n)
                    version.value = version.value + 1
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                ErrorCapture.caught(ReportKind.Terminal, e)
                reason = str(R.string.term_connection_lost)
                lost = true
            } finally {
                channel = null
                ch.close()
            }
            closed(reason, lost)
            // C361: "exit" closes the shell, not the terminal: a new shell opens by itself and waits for commands.
            // Not for agent tabs, and not when the shell ends at once (a broken login must not loop).
            if (!lost && initial == null && System.currentTimeMillis() - began > 3_000) {
                val me = coroutineContext[Job]
                scope.launch { me?.join(); local("\u001b[0m— ${str(R.string.term_new_session)} —\r\n"); reconnect(app) }
            }
        }
    }

    private fun closed(reason: String, lost: Boolean = false) {
        state.value = State.Closed(reason, lost)
        // Plain style: a dim one left a black strip to the end of the line.
        local("\r\n\u001b[0m— $reason —\r\n")
    }

    /** Print text locally (not sent to the host). */
    private fun local(s: String) {
        val b = s.toByteArray()
        synchronized(lock) { emu.append(b, 0, b.size) }
        version.value = version.value + 1
    }

    /** Bracketed paste (ESC[?2004h/l) is not tracked by the emulator core; follow it from the output. */
    @Volatile var bracketedPaste = false; private set
    private var modeTail = ""
    private fun watchModes(buf: ByteArray, n: Int) {
        val t = modeTail + String(buf, 0, n, Charsets.ISO_8859_1)
        val on = t.lastIndexOf("\u001b[?2004h"); val off = t.lastIndexOf("\u001b[?2004l")
        if (on >= 0 || off >= 0) bracketedPaste = on > off
        modeTail = t.takeLast(8)
    }

    @Volatile private var resumed = false
    private var lastAuto = 0L

    /**
     * The terminal is on the screen again and the connection broke meanwhile: connect by itself. Once in 15 seconds
     * at most, so a machine that is off is not asked without end; after that the button stays.
     */
    fun resume(context: Context) {
        val closed = state.value as? State.Closed ?: return
        val now = System.currentTimeMillis()
        if (!closed.lost || now - lastAuto < 15_000) return
        lastAuto = now; resumed = true
        reconnect(context)
    }

    fun reconnect(context: Context) {
        if (state.value !is State.Closed) return
        job = null
        start(context)
    }

    fun send(s: String) { if (s.isNotEmpty()) send(s.toByteArray(Charsets.UTF_8)) }
    fun send(b: ByteArray) { if (channel != null) outbox.trySend(b) }
    val online get() = channel != null

    fun resize(cols: Int, rows: Int) {
        if (cols == this.cols && rows == this.rows) return
        synchronized(lock) { emu.updateSize(cols, rows) }
        this.cols = cols; this.rows = rows
        version.value = version.value + 1
        scope.launch { channel?.resize(cols, rows) }
    }

    fun close() {
        job?.cancel(); channel?.close(); channel = null
        outbox.close(); scope.coroutineContext[Job]?.cancel()
    }

    // TerminalOutput: replies from the emulator (cursor position, device attributes) go back to the host.
    override fun write(data: ByteArray, offset: Int, count: Int) { send(data.copyOfRange(offset, offset + count)) }
    override fun setTitle(title: String) { this.title.value = title }

    companion object { const val SCROLLBACK = 10_000 }
}

/** Live terminal sessions: the windows of every computer and the agent sessions. */
object TermSessions {
    private val map = HashMap<String, TermSession>()
    /** [key] is the device id for the plain shell, or an agent key from [AgentPick.key]. */
    @Synchronized fun peek(key: String): TermSession? = map[key]
    @Synchronized fun obtain(context: Context, key: String, deviceId: String, cols: Int, rows: Int, initial: String? = null): TermSession =
        map.getOrPut(key) { TermSession(deviceId, cols, rows, initial).also { it.start(context) } }
    @Synchronized fun close(key: String) { map.remove(key)?.close() }
    @Synchronized fun closeAll() { map.values.forEach { it.close() }; map.clear() }
}
