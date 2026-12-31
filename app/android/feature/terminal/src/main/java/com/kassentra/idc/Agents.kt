package com.kassentra.idc

import android.content.Context
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.draw.clip
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.foundation.layout.widthIn
import androidx.compose.ui.unit.dp
import com.kassentra.idc.core.design.R
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeoutOrNull

/** AI agents (Codex, Claude Code, MiniMax, Gemini…) running on a machine, found in tmux panes and in the process list. */
enum class AgentState { Working, Waiting, Stopped }
data class AgentInfo(
    val target: String, val session: String, val kind: String?, val uptimeSec: Long?,
    val state: AgentState, val lines: List<String>, val inTmux: Boolean, val pid: Int?,
    /** All windows of this tmux session: target to window name. One card per session, not per window. */
    val windows: List<Pair<String, String>> = emptyList()
) {
    /** "View" opens the window with the agent's progress ("live" or "log") when there is one, else the agent itself. */
    fun viewTarget(): String = windows.firstOrNull { it.second.lowercase() in LIVE_NAMES }?.first ?: target
}
private val LIVE_NAMES = setOf("live", "log", "progress")

/** Which live session the terminal shows: a tmux pane, read-only ("Смотреть") or with input ("Управлять"). */
data class AgentPick(val target: String, val control: Boolean) {
    fun key(deviceId: String) = "$deviceId#agent#" + (if (control) "rw#" else "ro#") + target
    /** Typed into a fresh shell: the shell is replaced by the tmux client; detaching ends this tab's session. */
    fun command(): String {
        val q = "'" + target.replace("'", "'\\''") + "'"
        return "exec tmux attach " + (if (control) "" else "-r ") + "-t $q\r"
    }
}

object Agents {
    // Read-only discovery: tmux panes, the process list and the last lines of every pane.
    private val SCRIPT = """export LC_ALL=C
echo "NOW $(date +%s)"
if command -v tmux >/dev/null 2>&1; then
  echo "---PANES"
  tmux list-panes -a -F '#{session_name}:#{window_index}.#{pane_index}|#{pane_pid}|#{pane_dead}|#{window_activity}|#{session_name}|#{window_name}' 2>/dev/null
fi
echo "---PS"
ps -e -o pid=,ppid=,etimes=,args= 2>/dev/null | cut -c1-300
if command -v tmux >/dev/null 2>&1; then
  tmux list-panes -a -F '#{session_name}:#{window_index}.#{pane_index}' 2>/dev/null | while IFS= read -r t; do
    echo "---CAP ${'$'}t"
    tmux capture-pane -p -J -t "${'$'}t" 2>/dev/null | grep -v '^[[:space:]]*${'$'}' | tail -n 3 | cut -c1-160
  done
fi
"""
    private val KINDS = listOf(
        "Codex" to Regex("""(^|[\s/])codex(\s|$)"""),
        "Claude" to Regex("""claude-code|(^|[\s/])claude(\s|$)"""),
        "MiniMax" to Regex("""minimax|(^|[\s/])(mmx|mcode)(\s|$)"""),
        "Gemini" to Regex("""gemini-cli|(^|[\s/])gemini(\s|$)"""),
    )
    /** Background helpers that are not interactive agents. */
    private val SKIP = Regex("""app-server|code-mode-host|--version|\bmcp\b|tmux|capture-pane""")

    /** Agents run without a chat (codex exec, claude -p…) never wait for input: they work until they exit. */
    private val BATCH = Regex("""(\s)(exec|-p|--print)(\s|$)""")
    fun kindOf(args: String): String? {
        val a = args.lowercase()
        if (SKIP.containsMatchIn(a)) return null
        return KINDS.firstOrNull { it.second.containsMatchIn(a) }?.first
    }

    private data class Proc(val pid: Int, val ppid: Int, val etimes: Long, val args: String)

    suspend fun scan(context: Context, deviceId: String): List<AgentInfo> = parse(ShellChannel.run(context, deviceId, SCRIPT))

    fun parse(text: String): List<AgentInfo> {
        var now = 0L; var section = ""; var capTarget = ""
        val panes = ArrayList<List<String>>(); val procs = ArrayList<Proc>(); val caps = HashMap<String, MutableList<String>>()
        for (line in text.lineSequence()) {
            when {
                line.startsWith("NOW ") -> now = line.substring(4).trim().toLongOrNull() ?: 0
                line == "---PANES" -> section = "panes"
                line == "---PS" -> section = "ps"
                line.startsWith("---CAP ") -> { section = "cap"; capTarget = line.substring(7); caps[capTarget] = ArrayList() }
                section == "panes" -> line.split('|').takeIf { it.size >= 5 }?.let { panes += it }
                section == "ps" -> {
                    val f = line.trim().split(Regex("\\s+"), limit = 4)
                    if (f.size == 4) {
                        val pid = f[0].toIntOrNull(); val ppid = f[1].toIntOrNull(); val et = f[2].toLongOrNull()
                        if (pid != null && ppid != null && et != null) procs += Proc(pid, ppid, et, f[3])
                    }
                }
                section == "cap" -> caps[capTarget]?.add(line.replace(Regex("[\\u0000-\\u001f\\u007f]"), ""))
            }
        }
        val children = procs.groupBy { it.ppid }
        fun tree(root: Int): List<Proc> {
            val out = ArrayList<Proc>(); val queue = ArrayDeque(listOf(root)); val seen = HashSet<Int>()
            procs.firstOrNull { it.pid == root }?.let { out += it }
            while (queue.isNotEmpty() && out.size < 500) {
                val p = queue.removeFirst(); if (!seen.add(p)) continue
                children[p]?.forEach { out += it; queue += it.pid }
            }
            return out
        }
        val inPanes = HashSet<Int>()
        val perPane = ArrayList<AgentInfo>()
        val names = HashMap<String, String>()
        for (f in panes) {
            val target = f[0]; val panePid = f[1].toIntOrNull() ?: continue
            val t = tree(panePid); t.forEach { inPanes += it.pid }
            val agent = t.firstOrNull { kindOf(it.args) != null }
            val activity = f[3].toLongOrNull() ?: 0
            val state = when {
                f[2] == "1" || agent == null -> AgentState.Stopped
                BATCH.containsMatchIn(" " + agent.args) -> AgentState.Working
                now > 0 && now - activity <= 30 -> AgentState.Working
                else -> AgentState.Waiting
            }
            names[target] = f.getOrNull(5).orEmpty()
            perPane += AgentInfo(target, f[4], agent?.let { kindOf(it.args) }, agent?.etimes, state, caps[target].orEmpty(), true, agent?.pid)
        }
        // One card per tmux session: the agent's pane is the main one, the other windows are listed inside the card.
        val result = ArrayList<AgentInfo>()
        perPane.groupBy { it.session }.forEach { (_, same) ->
            val main = same.firstOrNull { it.kind != null } ?: same.first()
            val windows = same.map { it.target to (names[it.target] ?: "") }
            val liveLines = same.firstOrNull { (names[it.target] ?: "").lowercase() in LIVE_NAMES }?.lines.orEmpty()
            val state = if (same.any { it.state == AgentState.Working }) AgentState.Working else main.state
            result += main.copy(state = state, windows = if (windows.size > 1) windows else emptyList(),
                lines = main.lines.ifEmpty { liveLines })
        }
        // Agents started outside tmux (e.g. by an AI through IDC): visible, but there is no live session to attach.
        val agentPids = procs.filter { kindOf(it.args) != null }.map { it.pid }.toSet()
        procs.filter { it.pid in agentPids && it.pid !in inPanes && it.ppid !in agentPids }.forEach {
            result += AgentInfo("pid ${it.pid}", "", kindOf(it.args), it.etimes, AgentState.Working, listOf(it.args.take(160)), false, it.pid)
        }
        // Agents first, plain shells last. The state does not change the order: a card must not move under the finger.
        return result.sortedWith(compareBy({ it.kind == null }, { !it.inTmux }, { it.target }))
    }
}

@Composable
private fun AgentDot(color: Color) = androidx.compose.foundation.layout.Box(
    Modifier.size(9.dp).clip(RoundedCornerShape(5.dp)).background(color))

@Composable
private fun since(sec: Long?): String {
    if (sec == null) return ""
    val d = sec / 86400; val h = sec % 86400 / 3600; val m = sec % 3600 / 60
    return when {
        d > 0 -> tr(R.string.term_uptime_days, d, h)
        h > 0 -> tr(R.string.term_uptime_hours, h, m)
        else -> tr(R.string.term_uptime_minutes, maxOf(m, 1))
    }
}

@Composable
private fun stateText(a: AgentInfo): String = when {
    a.kind == null -> tr(R.string.term_agent_none)
    !a.inTmux -> tr(R.string.term_agent_outside_tmux)
    a.state == AgentState.Working -> tr(R.string.term_agent_working)
    a.state == AgentState.Waiting -> tr(R.string.term_agent_waiting)
    else -> tr(R.string.term_agent_stopped)
}

@Composable
private fun stateColor(a: AgentInfo): Color {
    val p = LocalPalette.current
    return when {
        a.kind == null || a.state == AgentState.Stopped -> p.muted
        a.state == AgentState.Working -> p.ok
        else -> p.warn
    }
}

/** "View" on Home: the terminal of that machine opens this session once. */
object AgentJump { var request by mutableStateOf<Pair<String, AgentPick>?>(null) }

private data class RunningAgent(val device: String, val machine: String, val info: AgentInfo)

/**
 * Home: which AI agents work right now, on every machine with SSH. Nothing is shown when none work.
 * One line per agent and machine: a live session wins over a process that cannot be opened.
 */
@Composable
fun RunningAgents(machines: List<Pair<String, String>>, view: (device: String, pick: AgentPick) -> Unit) {
    val context = LocalContext.current
    val p = LocalPalette.current
    var found by remember { mutableStateOf<Map<String, List<AgentInfo>>>(emptyMap()) }
    LaunchedEffect(machines) {
        found = found.filterKeys { id -> machines.any { it.first == id } }
        while (true) {
            machines.forEach { (id, _) ->
                val list = try { withTimeoutOrNull(15_000) { Agents.scan(context, id) } }
                    catch (e: kotlinx.coroutines.CancellationException) { throw e }
                    catch (e: Exception) { null }
                found = found + (id to list.orEmpty())
            }
            delay(30_000)
        }
    }
    val rows = machines.flatMap { (id, name) ->
        found[id].orEmpty().filter { it.kind != null && it.state != AgentState.Stopped }.groupBy { it.kind }.map { (_, same) ->
            val best = same.firstOrNull { it.inTmux } ?: same.first()
            RunningAgent(id, name, best.copy(uptimeSec = same.mapNotNull { it.uptimeSec }.maxOrNull()))
        }
    }
    if (rows.isEmpty()) return
    Panel(highlight = true) {
        Txt(tr(R.string.term_home_agents_title), 16, bold = true)
        rows.forEach { r ->
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                AgentDot(stateColor(r.info))
                androidx.compose.foundation.layout.Column(Modifier.weight(1f)) {
                    Txt(tr(R.string.term_agent_line, r.info.kind.orEmpty(), r.machine), 15, bold = true)
                    val state = tr(if (r.info.state == AgentState.Waiting) R.string.term_agent_waiting else R.string.term_agent_working)
                    Caption(if (r.info.uptimeSec == null) state else tr(R.string.term_agent_line, state, since(r.info.uptimeSec)))
                    if (!r.info.inTmux) Caption(tr(R.string.term_home_agents_no_view))
                }
                if (r.info.inTmux) Action(tr(R.string.term_action_view)) { view(r.device, AgentPick(r.info.viewTarget(), false)) }
                ScreenWatchButton(r.device, r.machine, short = true)
            }
        }
    }
}

/** Buttons above the terminal: the plain shell and every live agent session; a summary with View / Control. */
@Composable
fun androidx.compose.foundation.layout.ColumnScope.AgentBar(deviceId: String, pick: AgentPick?, panelOpen: Boolean = false,
    onOpened: () -> Unit = {}, shells: @Composable (close: () -> Unit) -> Unit, onPick: (AgentPick?) -> Unit) {
    val context = LocalContext.current
    val p = LocalPalette.current
    var agents by remember(deviceId) { mutableStateOf<List<AgentInfo>?>(null) }
    var err by remember(deviceId) { mutableStateOf<String?>(null) }
    var open by rememberSaveable { mutableStateOf(false) }
    var round by remember { mutableIntStateOf(0) }
    LaunchedEffect(panelOpen) { if (panelOpen) open = false }
    LaunchedEffect(deviceId, round) {
        while (true) {
            try { agents = Agents.scan(context, deviceId); err = null } catch (e: Exception) { err = e.message ?: e.javaClass.simpleName }
            delay(15_000)
        }
    }
    val list = agents.orEmpty()
    val live = list.count { it.kind != null }
    val current = pick?.let { pk -> list.firstOrNull { a -> a.target == pk.target || a.windows.any { it.first == pk.target } } }
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
        androidx.compose.foundation.layout.Box(Modifier.weight(1f)) { shells { open = false } }
        val label = when {
            current != null -> tr(R.string.term_agent_line, current.kind ?: tr(R.string.term_shell), current.session)
            pick != null -> pick.target.substringBeforeLast(":")
            agents == null -> tr(R.string.term_agents_loading)
            else -> tr(R.string.term_agents_count, live)
        }
        Action(label + if (open) "  ▴" else "  ▾", Modifier.widthIn(max = 180.dp), selected = pick != null || open,
            dot = current?.let { stateColor(it) }) { open = !open; if (open) onOpened() }
    }
    if (!open) return
    // The list takes at most its share of the screen and scrolls inside: a long one squeezed the last card.
    Panel(Modifier.weight(1.6f, fill = false)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Txt(tr(R.string.term_sessions_title), 15, bold = true, modifier = Modifier.weight(1f))
            Action(tr(R.string.common_action_refresh)) { round++ }
        }
        err?.let { Txt(tr(R.string.term_agents_list_error, it), 13, p.bad) }
        if (agents == null && err == null) Caption(tr(R.string.term_searching))
        if (agents != null && list.isEmpty()) Caption(tr(R.string.term_agents_empty))
        androidx.compose.foundation.layout.Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(10.dp)) {
            list.forEach { a ->
                androidx.compose.runtime.key(a.target) {
                    // Only the buttons open a session: a touch that scrolls the list must not choose one.
                    Panel(console = true) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            AgentDot(stateColor(a))
                            Txt(tr(R.string.term_agent_line, a.kind ?: tr(R.string.term_shell), a.target), 14, bold = true)
                        }
                        Caption(if (a.uptimeSec == null) stateText(a)
                            else if (a.inTmux && a.state == AgentState.Working) tr(R.string.term_agent_line, stateText(a), since(a.uptimeSec))
                            else tr(R.string.term_agent_status_line, stateText(a), since(a.uptimeSec)))
                        // Always two lines, so that a card keeps its height when the output changes.
                        val shown = a.lines.takeLast(2)
                        if (a.kind != null && shown.isEmpty()) Caption(tr(R.string.term_agent_no_output))
                        else repeat(2) { i -> Txt(shown.getOrElse(i) { " " }, 12, p.muted, mono = true, maxLines = 1) }
                        if (a.inTmux) Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Action(tr(R.string.term_action_view), Modifier.weight(1f), selected = pick == AgentPick(a.viewTarget(), false)) { onPick(AgentPick(a.viewTarget(), false)); open = false }
                            Action(tr(R.string.term_action_control), Modifier.weight(1f), selected = pick == AgentPick(a.target, true)) { onPick(AgentPick(a.target, true)); open = false }
                        } else Caption(tr(R.string.term_agent_not_in_tmux))
                        if (a.windows.size > 1) {
                            Caption(tr(R.string.term_session_windows))
                            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                a.windows.forEach { (t, name) ->
                                    Action(name.ifBlank { t.substringAfter(":") }, selected = pick?.target == t) { onPick(AgentPick(t, false)); open = false }
                                }
                            }
                        }
                    }
                }
            }
            Caption(tr(R.string.term_agents_help))
        }
    }
}
