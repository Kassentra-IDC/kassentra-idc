package com.kassentra.idc

import android.Manifest
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import com.kassentra.idc.core.design.R

/** C354: settings in five groups: look, security, notifications, data. Servers stay in "AI access". */
@Composable
fun Settings(theme: Theme, uiScale: Float, setScale: (Float) -> Unit, lang: String, monoSize: Int, tasksFirst: Boolean,
    setTheme: (Theme) -> Unit, toggleLight: () -> Unit, setLang: (String) -> Unit,
    setSize: (Int) -> Unit, toggleOrder: () -> Unit) {
    val context = LocalContext.current
    val p = LocalPalette.current
    val scope = rememberCoroutineScope()

    // ---- Look
    Section(tr(R.string.set_group_look))
    Panel {
        Caption(tr(R.string.set_section_theme))
        Segments(Theme.entries.map { tr(it.labelRes) }, Theme.entries.indexOf(theme)) { setTheme(Theme.entries[it]) }
        Caption(tr(R.string.set_section_text_size))
        Segments(listOf(tr(R.string.set_size_small), tr(R.string.set_size_normal), tr(R.string.set_size_large), tr(R.string.set_size_huge)),
            UiScales.indexOfFirst { kotlin.math.abs(it - uiScale) < .01f }.let { if (it < 0) 1 else it }) { i -> setScale(UiScales[i]) }
        Caption(tr(R.string.set_section_terminal_text))
        Segments(listOf(12, 14, 16, 18).map { "$it" }, listOf(12, 14, 16, 18).indexOf(monoSize).coerceAtLeast(0)) { i -> setSize(listOf(12, 14, 16, 18)[i]) }
        Caption(tr(R.string.set_cursor))
        val cursor = CursorPref.load(context)
        Segments(listOf(tr(R.string.set_cursor_line), tr(R.string.set_cursor_block), tr(R.string.set_cursor_bar)), cursor) { CursorPref.set(context, it) }
        Caption(tr(R.string.set_home_caption))
        Segments(listOf(tr(R.string.set_segment_machine), tr(R.string.set_segment_tasks)), if (tasksFirst) 1 else 0) { i -> if ((i == 1) != tasksFirst) toggleOrder() }
        Caption(tr(R.string.set_motion))
        var motion by remember { mutableIntStateOf(AppPrefs.motion(context)) }
        Segments(listOf(tr(R.string.set_motion_system), tr(R.string.set_motion_less), tr(R.string.set_motion_full)), motion) { motion = it; AppPrefs.setMotion(context, it) }
        val choices = listOf(L10n.SYSTEM to R.string.set_language_system) + AppLanguage.selectable.map { it.code to it.labelRes }
        val current = choices.indexOfFirst { it.first == lang }.coerceAtLeast(0)
        Caption(tr(R.string.set_section_language))
        Dropdown(
            value = tr(choices[current].second),
            items = choices.map { (code, labelRes) -> DropdownItem(tr(labelRes), code == lang) },
            onSelect = { setLang(choices[it].first) },
            label = tr(R.string.set_section_language),
        )

    }
    // ---- Security
    Section(tr(R.string.set_group_security))
    Panel {
        var lock by remember { mutableStateOf(AppPrefs.lockOn(context)) }
        val secure = AppLock.deviceSecure(context)
        SwitchRow(tr(R.string.lock_setting), tr(if (secure) R.string.lock_setting_note else R.string.lock_needs_screen_lock), lock, enabled = secure || lock) {
            lock = !lock; AppPrefs.setLock(context, lock)
        }
        if (lock) {
            // C361: 5 or 10 minutes, the owner's own time, or never (only when the app is started anew).
            var mins by remember { mutableIntStateOf(AppPrefs.lockMinutes(context)) }
            var custom by remember { mutableStateOf(mins >= 0 && mins != 5 && mins != 10) }
            var text by remember { mutableStateOf(if (custom) mins.toString() else "") }
            val index = when { mins < 0 -> 3; custom -> 2; mins == 10 -> 1; else -> 0 }
            Caption(tr(R.string.lock_after))
            Segments(listOf(tr(R.string.lock_after_min, 5), tr(R.string.lock_after_min, 10), tr(R.string.lock_after_custom), tr(R.string.lock_after_never)), index) {
                when (it) {
                    0 -> { custom = false; mins = 5 }
                    1 -> { custom = false; mins = 10 }
                    2 -> { custom = true; mins = text.toIntOrNull()?.coerceIn(1, 240) ?: 30; text = mins.toString() }
                    else -> { custom = false; mins = -1 }
                }
                AppPrefs.setLockMinutes(context, mins)
            }
            if (custom) Field(text, { v ->
                text = v.filter(Char::isDigit).take(3)
                text.toIntOrNull()?.takeIf { it in 1..240 }?.let { mins = it; AppPrefs.setLockMinutes(context, it) }
            }, tr(R.string.lock_custom_minutes), singleLine = true)
            if (mins < 0) Caption(tr(R.string.lock_never_note))
        }
        var keysLocked by remember { mutableStateOf(KeyVault.protectedKeys(context)) }
        var moving by remember { mutableStateOf(false) }
        var failed by remember { mutableStateOf(false) }
        SwitchRow(tr(R.string.c430_vault), tr(R.string.c430_note), keysLocked, enabled = secure && !moving) {
            BiometricGate.authenticate(context, str(R.string.c430_vault)) {
                scope.launch {
                    moving = true
                    try {
                        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { KeyVault.protect(context, !keysLocked) }
                        failed = false
                    } catch (e: kotlinx.coroutines.CancellationException) { throw e }
                    catch (_: Exception) { failed = true }
                    finally { keysLocked = KeyVault.protectedKeys(context); moving = false }
                }
            }
        }
        if (failed) Caption(tr(R.string.c430_failed), p.warn)
        var bio by remember { mutableStateOf(BiometricGate.enabled(context)) }
        SwitchRow(tr(R.string.idc_bio_setting), tr(R.string.idc_bio_setting_note), bio) { bio = !bio; BiometricGate.set(context, bio) }

    }
    // ---- Notifications
    Section(tr(R.string.set_group_notifications))
    Panel {
        NotifyLevelsBlock()
        var alerts by remember { mutableStateOf(MachineAlertCheck.enabled(context)) }
        SwitchRow(tr(R.string.idc_alert_setting), tr(R.string.idc_alert_setting_note), alerts) { alerts = !alerts; MachineAlertCheck.set(context, alerts) }
        var quiet by remember { mutableStateOf(AppPrefs.quietOn(context)) }
        SwitchRow(tr(R.string.quiet_setting), tr(R.string.quiet_setting_note), quiet) { quiet = !quiet; AppPrefs.setQuiet(context, quiet) }
        if (quiet) {
            var from by remember { mutableIntStateOf(AppPrefs.quietFrom(context) / 60) }
            var to by remember { mutableIntStateOf(AppPrefs.quietTo(context) / 60) }
            val hours = (0..23).map { "%02d:00".format(it) }
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Box(Modifier.weight(1f)) {
                    Dropdown(hours[from], hours.mapIndexed { i, h -> DropdownItem(h, i == from) }, { from = it; AppPrefs.setQuietHours(context, from * 60, to * 60) }, label = tr(R.string.quiet_from))
                }
                Box(Modifier.weight(1f)) {
                    Dropdown(hours[to], hours.mapIndexed { i, h -> DropdownItem(h, i == to) }, { to = it; AppPrefs.setQuietHours(context, from * 60, to * 60) }, label = tr(R.string.quiet_to))
                }
            }
        }
    }
    // ---- Data
    Section(tr(R.string.set_group_data))
    UpdateSetting()
    Panel {
        var passFor by remember { mutableStateOf<String?>(null) }  // "export" or "import"
        var target by remember { mutableStateOf<android.net.Uri?>(null) }
        var message by remember { mutableStateOf<Pair<String, Boolean>?>(null) }
        val create = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
            if (uri != null) { target = uri; passFor = "export" }
        }
        val open = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri != null) { target = uri; passFor = "import" }
        }
        Caption(tr(R.string.transfer_note))
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Action(tr(R.string.transfer_export), Modifier.weight(1f)) { create.launch("kassentra-idc.kidc") }
            Action(tr(R.string.transfer_import), Modifier.weight(1f)) { open.launch(arrayOf("*/*")) }
        }
        message?.let { (m, ok) -> Caption(m, if (ok) p.ok else p.bad) }
        passFor?.let { mode ->
            var pass by remember(mode) { mutableStateOf("") }
            var again by remember(mode) { mutableStateOf("") }
            var busy by remember(mode) { mutableStateOf(false) }
            AppDialog({ if (!busy) passFor = null }) {
                Panel {
                    Txt(tr(if (mode == "export") R.string.transfer_export else R.string.transfer_import), 18, display = true, bold = true)
                    Caption(tr(if (mode == "export") R.string.transfer_pass_note_export else R.string.transfer_pass_note_import))
                    Field(pass, { pass = it }, tr(R.string.transfer_password), singleLine = true, secret = true)
                    if (mode == "export") Field(again, { again = it }, tr(R.string.transfer_password_again), singleLine = true, secret = true)
                    val okPass = pass.length >= 8 && (mode == "import" || pass == again)
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Action(tr(R.string.common_action_cancel), Modifier.weight(1f), enabled = !busy) { passFor = null }
                        Action(tr(if (mode == "export") R.string.transfer_save else R.string.transfer_load), Modifier.weight(1f), kind = Kind.Primary, enabled = okPass && !busy) {
                            val uri = target ?: return@Action
                            busy = true
                            scope.launch {
                                message = try {
                                    if (mode == "export") {
                                        val n = Transfer.export(context, uri, pass.toCharArray())
                                        str(R.string.transfer_saved, n) to true
                                    } else {
                                        val (m, s) = Transfer.import(context, uri, pass.toCharArray())
                                        str(R.string.transfer_loaded, m, s) to true
                                    }
                                } catch (e: Exception) {
                                    str(if (mode == "import") R.string.transfer_failed_import else R.string.transfer_failed_export) to false
                                }
                                busy = false; passFor = null
                            }
                        }
                    }
                }
            }
        }

        val configured = ReportsConfig.configured
        var consent by remember { mutableStateOf(ErrorReports.consent(context)) }
        var showJournal by remember { mutableStateOf(false) }
        var clearAsk by remember { mutableStateOf(false) }
        if (configured) {
            SwitchRow(tr(R.string.report_settings_switch), tr(R.string.report_settings_switch_note), consent == ConsentState.Allowed) {
                val allow = consent != ConsentState.Allowed
                ErrorReports.setConsent(context, allow)
                consent = if (allow) ConsentState.Allowed else ConsentState.Denied
            }
        }
        val entries = ErrorReports.journalEntries()
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Action(tr(R.string.report_settings_view_journal), Modifier.weight(1f)) { showJournal = true }
            Action(tr(R.string.report_settings_clear_journal), Modifier.weight(1f), enabled = entries.isNotEmpty()) { clearAsk = true }
        }
        if (showJournal) JournalDialog(entries) { showJournal = false }
        if (clearAsk) ConfirmDialog(
            title = tr(R.string.report_settings_clear_title),
            body = listOf(tr(R.string.report_settings_clear_body)),
            actions = listOf(
                DialogAction(tr(R.string.common_action_delete), Kind.Danger) { ErrorReports.clearJournal(); clearAsk = false },
                DialogAction(tr(R.string.common_action_cancel)) { clearAsk = false },
            ),
            onDismiss = { clearAsk = false },
        )
        var wipeAsk by remember { mutableStateOf(false) }
        Spacer(Modifier.height(8.dp))
        Action(tr(R.string.wipe_button), Modifier.fillMaxWidth(), kind = Kind.Danger) { wipeAsk = true }
        if (wipeAsk) ConfirmDialog(
            title = tr(R.string.wipe_title),
            body = listOf(tr(R.string.wipe_body)),
            actions = listOf(
                DialogAction(tr(R.string.wipe_confirm), Kind.Danger) { wipeAsk = false; wipeAppData(context) },
                DialogAction(tr(R.string.common_action_cancel)) { wipeAsk = false },
            ),
            onDismiss = { wipeAsk = false },
        )
    }
}
