package com.kassentra.idc

import android.content.Context
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.kassentra.idc.core.design.R
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

private fun prefs(c: Context) = c.getSharedPreferences("ai_tasks", Context.MODE_PRIVATE)

/** The agents a task can be given to. Claude is the first one. */
private val AGENTS = listOf("claude" to "Claude", "codex" to "Codex", "minimax" to "MiniMax")

/**
 * The agents in a row that scrolls sideways: six or eight agents do not have to shrink, and the chosen one is
 * brought into sight.
 */
@Composable
private fun AgentRow(names: List<String>, selected: Int, onSelect: (Int) -> Unit) {
    val p = LocalPalette.current
    val state = rememberLazyListState()
    LaunchedEffect(selected) { if (selected >= 0 && selected < names.size) state.animateScrollToItem(selected) }
    LazyRow(Modifier.fillMaxWidth(), state = state, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        items(names.size) { i ->
            val on = i == selected
            Box(Modifier.heightIn(min = 44.dp).clip(RoundedCornerShape(12.dp))
                .then(if (on) Modifier.background(p.accentSoft) else Modifier)
                .border(1.dp, if (on) p.accent.copy(alpha = .8f) else p.line, RoundedCornerShape(12.dp))
                .semantics { this.selected = on }
                .clickable(role = Role.Tab) { onSelect(i) }
                .padding(horizontal = 16.dp, vertical = 10.dp), contentAlignment = Alignment.Center) {
                Txt(names[i], 15, if (on) p.accent else p.ink, bold = on, maxLines = 1)
            }
        }
    }
}

/** "AI tasks" block of Machines → Tasks: start an agent with a task, follow it, stop it, review its changes. */
/** A prompt handed over from the prompt library: opens "New task" with this text (taken once). */
object AiDraft { @Volatile var text: String? = null; fun take(): String? = text.also { text = null } }

@Composable
fun AiTasksPanel(deviceId: String) {
    val c = LocalContext.current
    val p = LocalPalette.current
    val scope = rememberCoroutineScope()
    var tasks by remember(deviceId) { mutableStateOf<List<AiTask>?>(null) }
    var err by remember { mutableStateOf<String?>(null) }
    var creating by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(Unit) { if (AiDraft.text != null) creating = true }
    var round by remember { mutableIntStateOf(0) }
    LaunchedEffect(deviceId, round) {
        while (true) {
            try { tasks = AiTasks.list(c, deviceId); err = null } catch (e: Throwable) { err = RemoteFs.explain(e) }
            delay(if (tasks?.any { it.running } == true) 3_000 else 15_000)
        }
    }
    Section(tr(R.string.task_section_title), trailing = { if (!creating) Action(tr(R.string.task_action_new_task), icon = Glyph.Plus, kind = Kind.Primary) { creating = true } })
    Caption(tr(R.string.task_panel_caption))
    if (creating) NewTask(deviceId, onDone = { creating = false; round++ }, onCancel = { creating = false })
    err?.let { Txt(it, 14, p.bad) }
    val list = tasks
    when {
        list == null -> Caption(tr(R.string.common_state_loading))
        list.isEmpty() -> Caption(tr(R.string.task_none))
        else -> list.forEach { t -> key(t.id) { TaskCard(deviceId, t) { round++ } } }
    }
}

@Composable
private fun NewTask(deviceId: String, onDone: () -> Unit, onCancel: () -> Unit) {
    val c = LocalContext.current
    val p = LocalPalette.current
    val scope = rememberCoroutineScope()
    var agent by rememberSaveable { mutableStateOf(prefs(c).getString("agent", "claude")?.takeIf { a -> a in AGENTS.map { it.first } } ?: "claude") }
    var dir by rememberSaveable { mutableStateOf(prefs(c).getString("dir", "") ?: "") }
    var prompt by rememberSaveable { mutableStateOf("") }
    LaunchedEffect(Unit) { AiDraft.take()?.let { prompt = it } }
    var copy by rememberSaveable { mutableStateOf(true) }
    var busy by remember { mutableStateOf(false) }
    var err by remember { mutableStateOf<String?>(null) }
    var missing by remember { mutableStateOf<String?>(null) }
    // The names of the programs stay as they are.
    val agents = AGENTS
    Panel(highlight = true) {
        Txt(tr(R.string.task_action_new_task), 18, display = true)
        AgentRow(agents.map { it.second }, agents.indexOfFirst { it.first == agent }.coerceAtLeast(0)) { agent = agents[it].first }
        Caption(when (agent) {
            "codex" -> tr(R.string.task_agent_codex_caption)
            "minimax" -> tr(R.string.task_agent_minimax_caption)
            else -> tr(R.string.task_agent_claude_caption)
        })
        Caption(tr(R.string.task_guard_caption), LocalPalette.current.ok)
        Field(dir, { dir = it.trim() }, tr(R.string.task_field_folder), singleLine = true, hint = tr(R.string.task_hint_folder), ltr = true)
        Field(prompt, { prompt = it.take(4000) }, tr(R.string.task_field_task), singleLine = false, hint = tr(R.string.task_hint_task))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Action(tr(R.string.task_action_separate_copy), Modifier.weight(1f), selected = copy) { copy = true }
            Action(tr(R.string.task_action_in_folder), Modifier.weight(1f), selected = !copy) { copy = false }
        }
        if (!copy) Caption(tr(R.string.task_copy_warning), p.warn)
        missing?.let { m ->
            Panel {
                Txt(tr(R.string.task_folder_missing), 15, p.warn, bold = true)
                Caption(m)
                Caption(tr(R.string.task_folder_missing_question))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Action(tr(R.string.task_action_not_create), Modifier.weight(1f)) { missing = null }
                    Action(tr(R.string.task_action_create_and_run), Modifier.weight(1f), kind = Kind.Primary, enabled = !busy) {
                        busy = true; err = null
                        scope.launch {
                            try { AiTasks.mkdir(c, deviceId, m); copy = false; missing = null
                                AiTasks.start(c, deviceId, agent, m, prompt, false); onDone() }
                            catch (e: Throwable) { err = RemoteFs.explain(e) } finally { busy = false }
                        }
                    }
                }
            }
        }
        err?.let { Txt(it, 14, p.bad) }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Action(tr(R.string.common_action_cancel), Modifier.weight(1f)) { onCancel() }
            Action(if (busy) tr(R.string.task_action_starting) else tr(R.string.task_action_start), Modifier.weight(1f), kind = Kind.Primary,
                enabled = !busy && dir.isNotBlank() && prompt.isNotBlank()) {
                busy = true; err = null
                prefs(c).edit().putString("agent", agent).putString("dir", dir).apply()
                // "~/x" and "x" are inside the home folder; only "/x" is taken as is.
                val path = when { dir.startsWith("/") -> dir; dir.startsWith("~/") -> "\$HOME/" + dir.removePrefix("~/"); else -> "\$HOME/" + dir }
                scope.launch {
                    try {
                        val full = expandHome(c, deviceId, path)
                        if (!AiTasks.exists(c, deviceId, full)) { missing = full; return@launch }
                        AiTasks.start(c, deviceId, agent, full, prompt, copy); onDone()
                    }
                    catch (e: Throwable) { err = RemoteFs.explain(e) } finally { busy = false }
                }
            }
        }
    }
}

private suspend fun expandHome(c: Context, deviceId: String, path: String): String =
    if (path.startsWith("\$HOME/")) RemoteFs.home(c, deviceId) + "/" + path.removePrefix("\$HOME/") else path

@Composable
private fun TaskCard(deviceId: String, t: AiTask, changed: () -> Unit) {
    val c = LocalContext.current
    val p = LocalPalette.current
    val scope = rememberCoroutineScope()
    var view by remember { mutableStateOf<String?>(null) }   // "log" or "diff"
    var text by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf(false) }
    var err by remember { mutableStateOf<String?>(null) }
    val (state, color) = when {
        t.running -> tr(R.string.task_state_running) to p.info
        t.exit == "0" -> tr(R.string.task_state_done) to p.ok
        t.exit == "stopped" -> tr(R.string.task_state_stopped) to p.warn
        t.exit == null -> tr(R.string.task_state_not_started) to p.bad
        else -> tr(R.string.task_state_error_code, t.exit) to p.bad
    }
    val loading = tr(R.string.common_state_loading)
    val empty = tr(R.string.task_empty)
    fun show(kind: String) {
        if (view == kind) { view = null; return }
        view = kind; text = loading
        scope.launch {
            text = try { if (kind == "log") AiTasks.log(c, deviceId, t.id) else AiTasks.diff(c, deviceId, t.work) }
                catch (e: Throwable) { RemoteFs.explain(e) }
        }
    }
    // The names of the programs stay as they are; an old task of the dry run keeps the name it was given.
    val agent = when (t.agent) { "claude" -> "Claude"; "codex" -> "Codex"; "minimax" -> "MiniMax"; else -> tr(R.string.task_agent_dry_run) }
    val folder = t.dir.substringAfterLast('/')
    val since = if (t.started > 0) duration(System.currentTimeMillis() / 1000 - t.started, true) else ""
    val head = if (t.copy) tr(R.string.task_card_copy, folder) else folder
    val meta = if (since.isEmpty()) head else tr(R.string.task_meta_pair, head, since)
    Panel(highlight = t.running) {
        Row {
            Column(Modifier.weight(1f)) {
                Txt(tr(R.string.task_card_title, agent, t.id), 16, bold = true, maxLines = 1)
                Caption(meta)
            }
            Badge(state, color)
        }
        if (t.tail.isNotEmpty()) Box(Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).background(p.console).padding(10.dp)) {
            Ltr { Txt(t.tail.takeLast(4).joinToString("\n"), 12, mono = true) }
        }
        if (t.changes.isNotEmpty()) Caption(trPlural(R.plurals.task_changes, t.changes.size, t.changes.size,
            t.changes.take(3).joinToString(", ") { it.drop(3) }))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Action(if (view == "log") tr(R.string.task_action_hide_log) else tr(R.string.task_action_log), Modifier.weight(1f), selected = view == "log") { show("log") }
            if (t.copy) Action(if (view == "diff") tr(R.string.task_action_hide_changes) else tr(R.string.task_action_changes), Modifier.weight(1f), selected = view == "diff") { show("diff") }
        }
        if (t.running) Action(if (confirm) tr(R.string.task_action_really_stop) else tr(R.string.task_action_stop), Modifier.fillMaxWidth(), kind = Kind.Danger) {
            if (!confirm) { confirm = true; return@Action }
            scope.launch { try { AiTasks.stop(c, deviceId, t.id); changed() } catch (e: Throwable) { err = RemoteFs.explain(e) } }
        } else Action(when {
            confirm && t.copy -> tr(R.string.task_action_really_delete_task_copy)
            confirm -> tr(R.string.task_action_really_delete_task)
            else -> tr(R.string.task_action_delete_task)
        }, Modifier.fillMaxWidth(), kind = Kind.Danger) {
            if (!confirm) { confirm = true; return@Action }
            scope.launch { try { AiTasks.discard(c, deviceId, t); changed() } catch (e: Throwable) { err = RemoteFs.explain(e) } }
        }
        err?.let { Txt(it, 13, p.bad) }
        view?.let {
            Box(Modifier.fillMaxWidth().heightIn(max = 420.dp).clip(RoundedCornerShape(10.dp)).background(p.console)
                .horizontalScroll(rememberScrollState()).padding(10.dp)) {
                Ltr { Txt(text.ifBlank { empty }, 12, mono = true) }
            }
        }
    }
}
