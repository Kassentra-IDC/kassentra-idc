package com.kassentra.idc

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.kassentra.idc.core.design.R
import kotlinx.coroutines.delay

/** Help and FAQ: how the app and the Kassentra IDC server work, and what to do when something fails. */
private class Faq(val q: Int, val a: Int)

/** The system a part of the guide belongs to. The filter at the top of the screen chooses one. */
private enum class HelpSystem { App, Linux, SteamOs, Windows }

private class Topic(val title: Int, val system: HelpSystem, val items: List<Faq>)

private val topics = listOf(
    Topic(R.string.help_topic_project, HelpSystem.App, listOf(
        Faq(R.string.help_q_project_what, R.string.help_a_project_what),
        Faq(R.string.help_q_project_who, R.string.help_a_project_who),
        Faq(R.string.help_q_project_vs_remote, R.string.help_a_project_vs_remote),
        Faq(R.string.help_q_project_parts, R.string.help_a_project_parts),
        Faq(R.string.c418_q_update, R.string.c418_a_update),
    )),
    Topic(R.string.help_topic_access, HelpSystem.App, listOf(
        Faq(R.string.help_q_access_shift, R.string.help_a_access_shift),
        Faq(R.string.help_q_access_open_shift, R.string.help_a_access_open_shift),
        Faq(R.string.help_q_access_stop_ai, R.string.help_a_access_stop_ai),
        Faq(R.string.help_q_access_now, R.string.help_a_access_now),
        Faq(R.string.help_q_access_journal, R.string.help_a_access_journal),
        Faq(R.string.help_q_access_confirm, R.string.help_a_access_confirm),
        Faq(R.string.help_q_access_confirm_block, R.string.help_a_access_confirm_block),
        Faq(R.string.help_q_access_extend, R.string.help_a_access_extend),
        Faq(R.string.help_q_access_requests, R.string.help_a_access_requests),
        Faq(R.string.help_q_access_server_where, R.string.help_a_access_server_where),
        Faq(R.string.help_q_access_connect_app, R.string.help_a_access_connect_app),
        Faq(R.string.c418_q_ai, R.string.c418_a_ai),
        Faq(R.string.help_q_access_adb, R.string.help_a_access_adb),
        Faq(R.string.help_q_access_revoke_phone, R.string.help_a_access_revoke_phone),
        Faq(R.string.help_q_access_readonly, R.string.help_a_access_readonly),
        Faq(R.string.help_q_access_rules, R.string.help_a_access_rules),
        Faq(R.string.help_q_access_schedule, R.string.help_a_access_schedule),
        Faq(R.string.help_q_access_summary, R.string.help_a_access_summary),
        Faq(R.string.c435_q_left, R.string.c435_a_left),
        Faq(R.string.help_q_access_restore, R.string.help_a_access_restore),
        Faq(R.string.help_q_access_frames, R.string.help_a_access_frames),
        Faq(R.string.help_q_access_tiles, R.string.help_a_access_tiles),
        Faq(R.string.help_q_access_fingerprint, R.string.help_a_access_fingerprint),
        Faq(R.string.help_q_access_all, R.string.help_a_access_all),
        Faq(R.string.help_q_access_alerts, R.string.help_a_access_alerts),
    )),
    Topic(R.string.help_topic_newpc, HelpSystem.App, listOf(
        Faq(R.string.help_q_newpc_need, R.string.help_a_newpc_need),
        Faq(R.string.help_q_newpc_install_windows, R.string.help_a_newpc_install_windows),
        Faq(R.string.help_q_newpc_install_linux, R.string.help_a_newpc_install_linux),
        Faq(R.string.help_q_newpc_confirm_pc, R.string.help_a_newpc_confirm_pc),
        Faq(R.string.help_q_newpc_unexpected, R.string.help_a_newpc_unexpected),
        Faq(R.string.help_q_newpc_timeout, R.string.help_a_newpc_timeout),
        Faq(R.string.help_q_newpc_no_phone, R.string.help_a_newpc_no_phone),
        Faq(R.string.help_q_newpc_update, R.string.help_a_newpc_update),
        Faq(R.string.help_q_newpc_remove_pc, R.string.help_a_newpc_remove_pc),
        Faq(R.string.help_q_newpc_new_phone, R.string.help_a_newpc_new_phone),
    )),
    Topic(R.string.help_topic_where, HelpSystem.App, listOf(
        Faq(R.string.help_q_where_now, R.string.help_a_where_now),
        Faq(R.string.help_q_where_commands, R.string.help_a_where_commands),
        Faq(R.string.help_q_where_tabs, R.string.help_a_where_tabs),
        Faq(R.string.help_q_where_keys, R.string.help_a_where_keys),
        Faq(R.string.help_q_where_more, R.string.help_a_where_more),
        Faq(R.string.help_q_where_exit, R.string.help_a_where_exit),
    )),
    Topic(R.string.help_topic_linux, HelpSystem.Linux, listOf(
        Faq(R.string.help_q_linux_start, R.string.help_a_linux_start),
        Faq(R.string.help_q_linux_terminal, R.string.help_a_linux_terminal),
        Faq(R.string.help_q_linux_user_ip, R.string.help_a_linux_user_ip),
        Faq(R.string.help_q_linux_ssh, R.string.help_a_linux_ssh),
        Faq(R.string.help_q_linux_ssh_check, R.string.help_a_linux_ssh_check),
        Faq(R.string.help_q_linux_pubkey, R.string.help_a_linux_pubkey),
        Faq(R.string.help_q_linux_key_auth, R.string.help_a_linux_key_auth),
        Faq(R.string.help_q_linux_add_machine, R.string.help_a_linux_add_machine),
        Faq(R.string.help_q_linux_verify, R.string.help_a_linux_verify),
        Faq(R.string.help_q_linux_connection, R.string.help_a_linux_connection),
        Faq(R.string.help_q_linux_connection_lost, R.string.help_a_linux_connection_lost),
        Faq(R.string.help_q_linux_service_log, R.string.help_a_linux_service_log),
        Faq(R.string.help_q_linux_ai_can, R.string.help_a_linux_ai_can),
    )),
    Topic(R.string.help_topic_steamos, HelpSystem.SteamOs, listOf(
        Faq(R.string.help_q_steamos_start, R.string.help_a_steamos_start),
        Faq(R.string.help_q_steamos_terminal, R.string.help_a_steamos_terminal),
        Faq(R.string.help_q_steamos_user_ip, R.string.help_a_steamos_user_ip),
        Faq(R.string.help_q_steamos_ssh, R.string.help_a_steamos_ssh),
        Faq(R.string.help_q_steamos_ssh_check, R.string.help_a_steamos_ssh_check),
        Faq(R.string.help_q_steamos_pubkey, R.string.help_a_steamos_pubkey),
        Faq(R.string.help_q_steamos_key_auth, R.string.help_a_steamos_key_auth),
        Faq(R.string.help_q_steamos_add_machine, R.string.help_a_steamos_add_machine),
        Faq(R.string.help_q_steamos_verify, R.string.help_a_steamos_verify),
        Faq(R.string.help_q_steamos_connection, R.string.help_a_steamos_connection),
        Faq(R.string.help_q_steamos_connection_lost, R.string.help_a_steamos_connection_lost),
        Faq(R.string.help_q_steamos_service_log, R.string.help_a_steamos_service_log),
        Faq(R.string.help_q_steamos_ai_can, R.string.help_a_steamos_ai_can),
    )),
    Topic(R.string.help_topic_windows, HelpSystem.Windows, listOf(
        Faq(R.string.help_q_windows_start, R.string.help_a_windows_start),
        Faq(R.string.help_q_windows_terminal, R.string.help_a_windows_terminal),
        Faq(R.string.help_q_windows_user_ip, R.string.help_a_windows_user_ip),
        Faq(R.string.help_q_windows_openssh, R.string.help_a_windows_openssh),
        Faq(R.string.help_q_windows_openssh_check, R.string.help_a_windows_openssh_check),
        Faq(R.string.help_q_windows_no_commands, R.string.help_a_windows_no_commands),
        Faq(R.string.help_q_windows_pubkey, R.string.help_a_windows_pubkey),
        Faq(R.string.help_q_windows_user_key, R.string.help_a_windows_user_key),
        Faq(R.string.help_q_windows_admin_key, R.string.help_a_windows_admin_key),
        Faq(R.string.help_q_windows_add_machine, R.string.help_a_windows_add_machine),
        Faq(R.string.help_q_windows_verify, R.string.help_a_windows_verify),
        Faq(R.string.help_q_windows_connection, R.string.help_a_windows_connection),
        Faq(R.string.help_q_windows_connection_lost, R.string.help_a_windows_connection_lost),
        Faq(R.string.help_q_windows_service_log, R.string.help_a_windows_service_log),
        Faq(R.string.help_q_windows_ai_can, R.string.help_a_windows_ai_can),
    )),
    Topic(R.string.help_topic_machines, HelpSystem.App, listOf(
        Faq(R.string.help_q_machines_section, R.string.help_a_machines_section),
        Faq(R.string.help_q_machines_gpu_load, R.string.help_a_machines_gpu_load),
        Faq(R.string.help_q_machines_offline, R.string.help_a_machines_offline),
    )),
    Topic(R.string.help_topic_screen, HelpSystem.App, listOf(
        Faq(R.string.help_q_screen_watch, R.string.help_a_screen_watch),
        Faq(R.string.help_q_screen_windows, R.string.help_a_screen_windows),
    )),
    Topic(R.string.help_topic_master, HelpSystem.App, listOf(
        Faq(R.string.help_q_master_what, R.string.help_a_master_what),
        Faq(R.string.help_q_master_quick, R.string.help_a_master_quick),
        Faq(R.string.help_q_master_case, R.string.help_a_master_case),
        Faq(R.string.help_q_master_catalog, R.string.help_a_master_catalog),
        Faq(R.string.help_q_master_manual, R.string.help_a_master_manual),
        Faq(R.string.help_q_master_consent, R.string.help_a_master_consent),
        Faq(R.string.help_q_master_photos, R.string.help_a_master_photos),
        Faq(R.string.help_q_master_install, R.string.help_a_master_install),
        Faq(R.string.help_q_master_experience, R.string.help_a_master_experience),
        Faq(R.string.help_q_master_trouble, R.string.help_a_master_trouble),
    )),
    Topic(R.string.help_topic_terminal, HelpSystem.App, listOf(
        Faq(R.string.help_q_terminal_how, R.string.help_a_terminal_how),
        Faq(R.string.c435_q_win, R.string.c435_a_win),
        Faq(R.string.help_q_terminal_agents, R.string.help_a_terminal_agents),
        Faq(R.string.help_q_terminal_select, R.string.help_a_terminal_select),
        Faq(R.string.help_q_terminal_history, R.string.help_a_terminal_history),
    )),
    Topic(R.string.help_topic_ai_can, HelpSystem.App, listOf(
        Faq(R.string.help_q_ai_tools_new, R.string.help_a_ai_tools_new),
        Faq(R.string.help_q_ai_search_docs, R.string.help_a_ai_search_docs),
    )),
    Topic(R.string.help_topic_files, HelpSystem.App, listOf(
        Faq(R.string.help_q_files_search, R.string.help_a_files_search),
        Faq(R.string.help_q_files_work, R.string.help_a_files_work),
        Faq(R.string.help_q_files_upload, R.string.help_a_files_upload),
        Faq(R.string.help_q_files_download, R.string.help_a_files_download),
        Faq(R.string.help_q_files_delete, R.string.help_a_files_delete),
        Faq(R.string.help_q_files_editor, R.string.help_a_files_editor),
        Faq(R.string.help_q_files_notify, R.string.help_a_files_notify),
        Faq(R.string.help_q_files_folders, R.string.help_a_files_folders),
        Faq(R.string.help_q_files_props, R.string.help_a_files_props),
    )),
    Topic(R.string.help_topic_aitasks, HelpSystem.App, listOf(
        Faq(R.string.help_q_aitasks_what, R.string.help_a_aitasks_what),
        Faq(R.string.help_q_aitasks_copy, R.string.help_a_aitasks_copy),
        Faq(R.string.help_q_aitasks_no_folder, R.string.help_a_aitasks_no_folder),
        Faq(R.string.help_q_aitasks_ready, R.string.help_a_aitasks_ready),
        Faq(R.string.help_q_aitasks_free, R.string.help_a_aitasks_free),
        Faq(R.string.help_q_aitasks_allowed, R.string.help_a_aitasks_allowed),
    )),
    Topic(R.string.help_topic_passwords, HelpSystem.App, listOf(
        Faq(R.string.help_q_passwords_why, R.string.help_a_passwords_why),
        Faq(R.string.help_q_passwords_where, R.string.help_a_passwords_where),
        Faq(R.string.help_q_passwords_check, R.string.help_a_passwords_check),
        Faq(R.string.help_q_passwords_copy, R.string.help_a_passwords_copy),
    )),
    Topic(R.string.help_topic_security, HelpSystem.App, listOf(
        Faq(R.string.help_q_security_keys, R.string.help_a_security_keys),
        Faq(R.string.c435_q_sign, R.string.c435_a_sign),
        Faq(R.string.c435_q_phone, R.string.c435_a_phone),
        Faq(R.string.c435_q_lock, R.string.c435_a_lock),
        Faq(R.string.help_q_security_host_key, R.string.help_a_security_host_key),
    )),
    Topic(R.string.help_topic_network, HelpSystem.App, listOf(
        Faq(R.string.help_q_net_what, R.string.help_a_net_what),
        Faq(R.string.help_q_net_find, R.string.help_a_net_find),
        Faq(R.string.help_q_net_device, R.string.help_a_net_device),
        Faq(R.string.help_q_net_internet, R.string.help_a_net_internet),
        Faq(R.string.help_q_net_wake, R.string.help_a_net_wake),
    )),
    Topic(R.string.help_topic_settings, HelpSystem.App, listOf(
        Faq(R.string.help_q_settings_what, R.string.help_a_settings_what),
        Faq(R.string.help_q_settings_lock, R.string.help_a_settings_lock),
        Faq(R.string.help_q_settings_transfer, R.string.help_a_settings_transfer),
        Faq(R.string.help_q_settings_wipe, R.string.help_a_settings_wipe),
    )),
    Topic(R.string.help_topic_support, HelpSystem.App, listOf(
        Faq(R.string.help_q_support_license, R.string.help_a_support_license),
        Faq(R.string.help_q_support_donate, R.string.help_a_support_donate),
        Faq(R.string.help_q_support_contact, R.string.help_a_support_contact),
    )),
    Topic(R.string.help_topic_backup, HelpSystem.App, listOf(
        Faq(R.string.help_q_backup_what, R.string.help_a_backup_what),
        Faq(R.string.help_q_backup_restore, R.string.help_a_backup_restore),
    )),
    Topic(R.string.help_topic_trouble, HelpSystem.App, listOf(
        Faq(R.string.help_q_trouble_no_server, R.string.help_a_trouble_no_server),
        Faq(R.string.help_q_trouble_ssh, R.string.help_a_trouble_ssh),
        Faq(R.string.help_q_trouble_offline, R.string.help_a_trouble_offline),
        Faq(R.string.help_q_trouble_host_key, R.string.help_a_trouble_host_key),
        Faq(R.string.help_q_trouble_no_card, R.string.help_a_trouble_no_card),
        Faq(R.string.help_q_trouble_owner_busy, R.string.help_a_trouble_owner_busy),
        Faq(R.string.help_q_trouble_shift_closed, R.string.help_a_trouble_shift_closed),
        Faq(R.string.help_q_trouble_notifications, R.string.help_a_trouble_notifications),
        Faq(R.string.help_q_trouble_report, R.string.help_a_trouble_report),
        Faq(R.string.help_q_trouble_data, R.string.help_a_trouble_data),
    )),
)

/** The filter buttons at the top of the screen: the first one shows everything. */
private val filters = listOf(
    "all" to R.string.help_filter_all,
    "linux" to R.string.help_filter_linux,
    "steamos" to R.string.help_filter_steamos,
    "windows" to R.string.help_filter_windows,
    "app" to R.string.help_filter_app,
)

@Composable
fun Help(onTrouble: () -> Unit = {}) {
    val p = LocalPalette.current
    Caption(tr(R.string.help_caption))
    Action(tr(R.string.report_trouble_title), Modifier.fillMaxWidth(), kind = Kind.Primary) { onTrouble() }
    var filter by rememberSaveable { mutableStateOf("all") }
    Tabs {
        filters.forEach { f ->
            Action(tr(f.second), selected = filter == f.first, modifier = Modifier.padding(end = 8.dp)) { filter = f.first }
        }
    }
    Legend()
    var find by rememberSaveable { mutableStateOf("") }
    Field(find, { find = it.take(60) }, tr(R.string.help_search), singleLine = true)
    val words = find.lowercase().split(' ').filter { it.isNotBlank() }
    // The filter and the search work together: the filter chooses the system, the search the words.
    val shown = mutableListOf<Pair<String, List<Pair<Faq, String>>>>()
    for (t in topics) {
        if (filter != "all" && t.system.name.lowercase() != filter) continue
        val title = tr(t.title)
        val items = mutableListOf<Pair<Faq, String>>()
        for (f in t.items) {
            val text = tr(f.q) + " " + tr(f.a)
            if (words.all { it in text.lowercase() }) items.add(f to text)
        }
        if (items.isNotEmpty()) shown.add(title to items)
    }
    if (shown.isEmpty()) Caption(tr(R.string.help_not_found))
    shown.forEach { (t, items) ->
        Section(t)
        Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(p.round.dp)).background(p.surface).border(1.dp, p.line, RoundedCornerShape(p.round.dp))) {
            items.forEachIndexed { i, f ->
                var open by rememberSaveable(f.first) { mutableStateOf(false) }
                if (i > 0) Box(Modifier.fillMaxWidth().height(1.dp).background(p.line))
                Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    // Only the title folds the answer: a tap on a command or on the copy button leaves it open.
                    Row(Modifier.fillMaxWidth().clickable(role = Role.Button) { open = !open },
                        verticalAlignment = Alignment.CenterVertically) {
                        Txt(tr(f.first.q), 15, bold = true, modifier = Modifier.weight(1f))
                        Spacer(Modifier.width(8.dp))
                        Icon(Glyph.Down, if (open) p.accent else p.muted, 18.dp, Modifier.rotate(if (open) 180f else 0f))
                    }
                    if (open) Answer(tr(f.first.a))
                }
            }
        }
    }
}

/** What the colours of the answers mean. */
@Composable
private fun Legend() {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(p.round.dp)
    Column(Modifier.fillMaxWidth().clip(shape).background(p.surface).border(1.dp, p.line, shape).padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Txt(tr(R.string.help_legend_title), 13, p.muted, bold = true)
        LegendRow("1)", p.accent, tr(R.string.help_legend_step))
        LegendRow("\$", p.ink, tr(R.string.help_legend_command))
        LegendRow("=", p.ok, tr(R.string.help_legend_expected))
        LegendRow("!", p.warn, tr(R.string.help_legend_warning))
        LegendRow("?", p.bad, tr(R.string.help_legend_problem))
    }
}

@Composable
private fun LegendRow(mark: String, color: Color, text: String) {
    val p = LocalPalette.current
    Row(verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.width(24.dp).clip(RoundedCornerShape(6.dp)).background(p.console).padding(vertical = 2.dp),
            contentAlignment = Alignment.Center) {
            Txt(mark, 12, color, mono = true)
        }
        Spacer(Modifier.width(10.dp))
        Txt(text, 13, p.muted, modifier = Modifier.weight(1f))
    }
}

/** The answer of a question: the lines are read one by one, each in its own colour. */
@Composable
private fun Answer(text: String) {
    val p = LocalPalette.current
    val answer = remember(text) { parseHelpAnswer(text) }
    SelectionContainer {
        Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            answer.lines.forEach { line ->
                when (line.kind) {
                    HelpLineKind.Step -> Row(Modifier.fillMaxWidth()) {
                        Txt(line.marker, 14, p.accent, bold = true)
                        Spacer(Modifier.width(6.dp))
                        Txt(line.text, 14, p.ink, modifier = Modifier.weight(1f))
                    }
                    HelpLineKind.Command -> CommandBlock(line.text)
                    HelpLineKind.Expected -> Note(tr(R.string.help_label_expected), line.text, p.ok)
                    HelpLineKind.Warning -> Note(tr(R.string.help_label_warning), line.text, p.warn)
                    HelpLineKind.Problem -> Note(tr(R.string.help_label_problem), line.text, p.bad)
                    HelpLineKind.Text -> Txt(line.text, 14, p.ink)
                }
            }
        }
    }
}

/** A line with a word in front of it, so the colour is not the only sign. */
@Composable
private fun Note(label: String, text: String, color: Color) {
    Row(Modifier.fillMaxWidth()) {
        Txt(label, 13, color, bold = true)
        Spacer(Modifier.width(6.dp))
        Txt(text, 14, color, modifier = Modifier.weight(1f))
    }
}

/** A command in its own block: it is shown as it is, from left to right, and it can be copied. */
@Composable
internal fun CommandBlock(command: String) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(10.dp)
    Column(Modifier.fillMaxWidth().clip(shape).background(p.console).border(1.dp, p.line, shape).padding(10.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Txt(tr(R.string.help_label_command), 12, p.muted, modifier = Modifier.weight(1f))
            CopyCommand(command)
        }
        // The command keeps its own direction in every language, so it can be read and copied as it is.
        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
            Txt(command, 13, p.ink, mono = true, modifier = Modifier.horizontalScroll(rememberScrollState()))
        }
    }
}

/** Copies the command as it is, without the marker, and says that it is done. */
@Composable
private fun CopyCommand(command: String) {
    val context = LocalContext.current
    var copied by remember { mutableStateOf(false) }
    LaunchedEffect(copied) {
        if (copied) { delay(2500); copied = false }
    }
    Action(
        label = if (copied) tr(R.string.common_action_copied) else tr(R.string.common_action_copy),
        kind = Kind.Normal,
    ) {
        val manager = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        manager.setPrimaryClip(ClipData.newPlainText("Kassentra IDC", command))
        copied = true
    }
}
