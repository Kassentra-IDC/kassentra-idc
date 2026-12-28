package com.kassentra.idc

import android.content.Intent
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import com.kassentra.idc.core.design.R
import com.kassentra.idc.reports.JournalEntry
import com.kassentra.idc.reports.ReportKind
import com.kassentra.idc.reports.ReportPayloads
import com.kassentra.idc.reports.SecretHint
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private fun kindRes(kind: ReportKind): Int = when (kind) {
    ReportKind.Crash -> R.string.report_kind_crash
    ReportKind.Hang -> R.string.report_kind_hang
    ReportKind.ProcessKill -> R.string.report_kind_process_kill
    ReportKind.Connection -> R.string.report_kind_connection
    ReportKind.Files -> R.string.report_kind_files
    ReportKind.Terminal -> R.string.report_kind_terminal
    ReportKind.AiAccess -> R.string.report_kind_ai_access
}

private fun kindRes(name: String): Int = ReportKind.byWire(name)?.let { kindRes(it) } ?: R.string.report_kind_manual

/** Readable lines of one journal record; the texts are the same in the list and in the share preview. */
fun journalLines(e: JournalEntry): List<String> {
    val lines = ArrayList<String>()
    val kind = str(kindRes(e.kind))
    lines.add(str(R.string.report_journal_header, L10n.dateTime(e.time), kind, e.screen.name, e.count))
    val chain = listOf(e.exception).filter { it.isNotBlank() } + e.causes
    if (chain.isNotEmpty()) lines.add(str(R.string.report_journal_error, chain.joinToString(" ← ")))
    if (e.frames.isNotEmpty()) lines.add(str(R.string.report_journal_frames, e.frames.joinToString("\n")))
    lines.add(str(R.string.report_journal_device, e.appVersion, e.buildNumber, e.deviceModel, e.androidVersion, e.appLanguage))
    return lines
}

/** The consent question: two equal buttons, nothing chosen in advance; closing the window means "do not send". */
@Composable
fun ConsentDialog(onAllow: () -> Unit, onDeny: () -> Unit) {
    val p = LocalPalette.current
    AppDialog(onDismissRequest = onDeny) {
        val shape = RoundedCornerShape(22.dp)
        Column(Modifier.fillMaxWidth().clip(shape).background(p.surface).border(1.dp, p.line, shape).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)) {
            Txt(tr(R.string.report_consent_text), 15, p.ink)
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Action(tr(R.string.report_consent_deny), Modifier.weight(1f)) { onDeny() }
                Action(tr(R.string.report_consent_allow), Modifier.weight(1f)) { onAllow() }
            }
        }
    }
}

@Composable
fun JournalDialog(entries: List<JournalEntry>, onClose: () -> Unit) {
    val p = LocalPalette.current
    AppDialog(onDismissRequest = onClose) {
        val shape = RoundedCornerShape(22.dp)
        Column(Modifier.fillMaxWidth().clip(shape).background(p.surface).border(1.dp, p.line, shape).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Txt(tr(R.string.report_journal_title), 18, display = true, bold = true)
            if (entries.isEmpty()) Caption(tr(R.string.report_settings_journal_empty))
            else Column(Modifier.fillMaxWidth().heightIn(max = 480.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)) {
                entries.asReversed().forEach { e ->
                    Panel {
                        var more by remember { mutableStateOf(false) }
                        val lines = journalLines(e)
                        lines.take(if (more) lines.size else 2).forEachIndexed { i, line ->
                            Txt(line, if (i == 0) 13 else 12, if (i == 0) p.ink else p.muted, bold = i == 0, mono = i > 0)
                        }
                        if (lines.size > 2) Txt(tr(if (more) R.string.report_journal_less else R.string.report_journal_more), 13, p.accent,
                            modifier = Modifier.clickable { more = !more }.padding(vertical = 6.dp))
                    }
                }
            }
            Action(tr(R.string.report_action_close), Modifier.fillMaxWidth()) { onClose() }
        }
    }
}

/** The switch of the "Error reports" settings section. */
@Composable
fun ReportToggleRow(checked: Boolean, label: String, note: String?, toggle: () -> Unit) {
    val p = LocalPalette.current
    Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp))
        .toggleable(value = checked, role = Role.Switch, onValueChange = { toggle() }).padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Box(Modifier.width(46.dp).height(26.dp).clip(RoundedCornerShape(13.dp))
            .background(if (checked) p.accent else p.raised)
            .border(1.dp, if (checked) p.accent else p.line, RoundedCornerShape(13.dp))) {
            Box(Modifier.align(if (checked) Alignment.CenterEnd else Alignment.CenterStart).padding(3.dp).size(20.dp)
                .clip(CircleShape).background(if (checked) p.onAccent else p.muted))
        }
        Column(Modifier.weight(1f)) { Txt(label); note?.let { Caption(it) } }
    }
}

@Composable
private fun CheckLine(checked: Boolean, label: String, note: String?, toggle: () -> Unit) {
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

/** "Report a problem": description, optional contact, journal checkbox, exact preview and Send. */
@Composable
fun TroubleReportScreen(onBack: () -> Unit) {
    val p = LocalPalette.current
    val c = LocalContext.current
    val scope = rememberCoroutineScope()
    val configured = ReportsConfig.configured
    var description by remember { mutableStateOf("") }
    var contact by remember { mutableStateOf("") }
    var attach by remember { mutableStateOf(true) }
    var busy by remember { mutableStateOf(false) }
    var errorRes by remember { mutableStateOf<Int?>(null) }
    var resultRes by remember { mutableStateOf<Int?>(null) }
    var resultSent by remember { mutableStateOf(false) }
    var recheck by remember { mutableStateOf<String?>(null) }
    val journal = remember { ErrorReports.journalEntries() }
    val built = remember(description, contact, attach, journal) {
        ReportPayloads.buildManual(description, contact, attach, journal, ErrorReports.deviceInfo())
    }

    fun share(payload: String) {
        try {
            val send = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_TEXT, payload)
            }
            c.startActivity(Intent.createChooser(send, str(R.string.report_trouble_share_title)))
        } catch (_: Throwable) {
            resultSent = false; resultRes = R.string.report_trouble_failed
        }
    }

    fun sendNow(payload: String) {
        if (!configured) { share(payload); return }
        if (busy) return
        busy = true; errorRes = null
        scope.launch {
            val result = withContext(Dispatchers.IO) { ReportSender.sendManual(c, payload) }
            busy = false
            when (result) {
                is ManualSendResult.Sent -> { resultSent = true; resultRes = R.string.report_trouble_sent }
                is ManualSendResult.SavedOffline -> { resultSent = false; resultRes = R.string.report_trouble_saved }
                is ManualSendResult.Failed -> {
                    resultSent = false
                    resultRes = if (result.code == 429) R.string.report_trouble_too_many else R.string.report_trouble_failed
                }
            }
        }
    }

    fun attempt() {
        if (description.isBlank()) { errorRes = R.string.report_trouble_required; return }
        val text = description + " " + contact
        if (SecretHint.looksSensitive(text)) recheck = built.json else sendNow(built.json)
    }

    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Caption(tr(R.string.report_trouble_caption))
        Panel {
            Txt(tr(R.string.report_trouble_warning), 13, p.warn, bold = true)
        }
        Field(description, { description = it.take(ReportPayloads.MAX_DESCRIPTION) }, tr(R.string.report_trouble_description),
            singleLine = false, hint = tr(R.string.report_trouble_description))
        Field(contact, { contact = it.take(ReportPayloads.MAX_CONTACT) }, tr(R.string.report_trouble_contact), singleLine = true)
        Caption(tr(R.string.report_trouble_contact_note))
        CheckLine(attach, tr(R.string.report_trouble_attach), tr(R.string.report_trouble_attach_note)) { attach = !attach }
        if (!configured) Caption(tr(R.string.report_trouble_share_note), p.warn)
        Section(tr(R.string.report_trouble_preview_title))
        val info = remember { ErrorReports.deviceInfo() }
        var raw by remember { mutableStateOf(false) }
        Panel {
            Txt(tr(R.string.report_preview_desc), 12, p.muted)
            Txt(description.ifBlank { tr(R.string.report_preview_none) }, 14, if (description.isBlank()) p.muted else p.ink, maxLines = 4)
            Txt(tr(R.string.report_preview_contact), 12, p.muted)
            Txt(contact.ifBlank { tr(R.string.report_preview_none) }, 14, if (contact.isBlank()) p.muted else p.ink)
            Txt(tr(R.string.report_preview_device, info.model, info.android, info.appVersion), 13)
            Txt(if (attach) tr(R.string.report_preview_journal, journal.size) else tr(R.string.report_preview_journal_off), 13)
            Action(tr(if (raw) R.string.report_preview_raw_hide else R.string.report_preview_raw_show), Modifier.fillMaxWidth()) { raw = !raw }
            if (raw) Panel(console = true) {
                Box(Modifier.fillMaxWidth().heightIn(max = 260.dp).verticalScroll(rememberScrollState())) {
                    SelectionContainer { Txt(built.json, 11, p.ink, mono = true) }
                }
            }
        }
        errorRes?.let { Txt(tr(it), 14, p.bad) }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Action(tr(R.string.common_action_cancel), Modifier.weight(1f)) { if (!busy) onBack() }
            Action(tr(R.string.report_trouble_send), Modifier.weight(1f), kind = Kind.Primary, enabled = !busy) { attempt() }
        }
    }

    if (recheck != null) ConfirmDialog(
        title = tr(R.string.report_trouble_recheck_title),
        body = listOf(tr(R.string.report_trouble_recheck_body)),
        actions = listOf(
            DialogAction(tr(R.string.report_trouble_send_anyway), Kind.Danger) {
                val payload = recheck; recheck = null
                if (payload != null) sendNow(payload)
            },
            DialogAction(tr(R.string.common_action_cancel)) { recheck = null },
        ),
        onDismiss = { recheck = null },
    )
    resultRes?.let { res ->
        ConfirmDialog(
            title = tr(R.string.report_trouble_title),
            body = listOf(tr(res)),
            actions = listOf(DialogAction(tr(R.string.report_action_close), Kind.Primary) {
                val done = resultSent
                resultRes = null; resultSent = false
                if (done) onBack()
            }),
            onDismiss = {
                val done = resultSent
                resultRes = null; resultSent = false
                if (done) onBack()
            },
        )
    }
}

/** The key inside whatever was copied from the terminal: line breaks of a narrow screen and the text around it go. */
internal fun findAuthorKey(text: String): String? =
    Regex("(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])").find(text.filterNot { it.isWhitespace() || it.category == CharCategory.FORMAT }.lowercase())?.value

/** Why the reports did not load, in words the author can act on. */
private fun authorProblem(e: Throwable): String = when {
    e is ReportHttpError && e.code == 401 -> str(R.string.report_author_error_key)
    e is ReportHttpError -> str(R.string.report_author_error_server, e.code)
    else -> str(R.string.report_author_error_net, e.javaClass.simpleName)
}

@Composable
fun AuthorKeyDialog(onClose: () -> Unit) {
    val p = LocalPalette.current
    val c = LocalContext.current
    var key by remember { mutableStateOf("") }
    var problem by remember { mutableStateOf<String?>(null) }
    var checking by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    AppDialog(onDismissRequest = onClose) {
        val shape = RoundedCornerShape(22.dp)
        Column(Modifier.fillMaxWidth().clip(shape).background(p.surface).border(1.dp, p.line, shape).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Txt(tr(R.string.report_author_key), 18, display = true, bold = true)
            Field(key, { key = it; problem = null }, tr(R.string.report_author_key), singleLine = true, secret = true, ltr = true)
            problem?.let { Txt(it, 13, p.bad) }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Action(tr(R.string.common_action_cancel), Modifier.weight(1f)) { onClose() }
                Action(tr(R.string.common_action_save), Modifier.weight(1f), kind = Kind.Primary, enabled = key.isNotBlank() && !checking) {
                    val clean = findAuthorKey(key)
                    if (clean == null) { problem = str(R.string.report_author_key_format); return@Action }
                    checking = true; problem = null
                    scope.launch {
                        // The key is kept only when the server has taken it: a wrong one is told at once.
                        try {
                            withContext(Dispatchers.IO) { ReportClient.authorGroups(clean); AuthorKey.save(c, clean) }
                            Toast.makeText(c, str(R.string.report_author_key_saved), Toast.LENGTH_SHORT).show()
                            onClose()
                        } catch (e: kotlinx.coroutines.CancellationException) { throw e }
                        catch (e: Exception) { problem = authorProblem(e) }
                        finally { checking = false }
                    }
                }
            }
        }
    }
}

@Composable
fun UserReportsScreen() {
    val p = LocalPalette.current
    val c = LocalContext.current
    val scope = rememberCoroutineScope()
    var groups by remember { mutableStateOf<List<RemoteGroup>?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var reload by remember { mutableIntStateOf(0) }
    var deleteFor by remember { mutableStateOf<RemoteGroup?>(null) }

    LaunchedEffect(reload) {
        busy = true; error = null
        val key = AuthorKey.read(c)
        if (key == null || !ReportsConfig.configured) {
            groups = emptyList(); error = str(R.string.report_author_error_key); busy = false; return@LaunchedEffect
        }
        try {
            groups = withContext(Dispatchers.IO) { ReportClient.authorGroups(key) }
        } catch (e: kotlinx.coroutines.CancellationException) { throw e
        } catch (e: Exception) {
            error = authorProblem(e); groups = groups ?: emptyList()
        } finally { busy = false }
    }

    fun act(block: suspend (String) -> Unit) {
        val key = AuthorKey.read(c) ?: return
        if (busy) return
        busy = true; error = null
        scope.launch {
            try { withContext(Dispatchers.IO) { block(key) }; reload++ }
            catch (e: Exception) { error = authorProblem(e) }
            finally { busy = false }
        }
    }

    Action(tr(R.string.common_action_refresh), Modifier.fillMaxWidth(), enabled = !busy) { reload++ }
    if (busy && groups == null) Caption(tr(R.string.common_state_loading))
    error?.let { Panel { Txt(it, 14, p.bad) } }
    val list = groups.orEmpty()
    if (!busy && error == null && list.isEmpty()) Caption(tr(R.string.report_author_empty))
    list.forEach { g ->
        Panel {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Txt(tr(kindRes(g.kind)), 16, p.ink, bold = true, modifier = Modifier.weight(1f))
                if (g.resolved) Badge(tr(R.string.report_author_resolved), p.ok)
            }
            if (g.exception.isNotBlank()) Txt(g.exception, 13, p.ink, mono = true)
            if (g.frames.isNotEmpty()) Caption(g.frames.take(3).joinToString("\n"))
            Caption(tr(R.string.report_author_count, g.count))
            Caption(tr(R.string.report_author_versions_models, g.versions.joinToString(", "), g.models.joinToString(", ")))
            val first = L10n.dateTime(g.firstSeen)
            val last = L10n.dateTime(g.lastSeen)
            Caption(if (first == last) first else tr(R.string.report_author_times, first, last))
            if (g.messages.isNotEmpty()) {
                // A message without an error already has this title.
                if (g.kind != "manual") Txt(tr(R.string.report_author_messages), 14, p.ink, bold = true)
                g.messages.forEach { m ->
                    Panel(console = true) {
                        Txt(m.text, 14, p.ink)
                        val meta = listOf(m.appVersion + " (" + m.build + ")", m.model, "Android " + m.android, m.lang,
                            L10n.dateTime(m.createdAt)).filter { it.isNotBlank() }.joinToString(" · ")
                        Caption(meta)
                        if (m.contact.isNotBlank()) Caption("↩ " + m.contact, p.accent)
                    }
                }
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action(if (g.resolved) tr(R.string.report_author_unresolve) else tr(R.string.report_author_resolve),
                    Modifier.weight(1f), enabled = !busy) { act { ReportClient.resolve(it, g.id, !g.resolved) } }
                Action(tr(R.string.common_action_delete), Modifier.weight(1f), kind = Kind.Danger, enabled = !busy) { deleteFor = g }
            }
        }
    }
    deleteFor?.let { g ->
        ConfirmDialog(
            title = tr(R.string.report_author_title),
            body = listOf(tr(R.string.report_author_delete_confirm)),
            actions = listOf(
                DialogAction(tr(R.string.common_action_delete), Kind.Danger) { deleteFor = null; act { ReportClient.delete(it, g.id) } },
                DialogAction(tr(R.string.common_action_cancel)) { deleteFor = null },
            ),
            onDismiss = { deleteFor = null },
        )
    }
}
