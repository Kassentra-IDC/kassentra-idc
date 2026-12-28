package com.kassentra.idc

import android.content.Context
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.kassentra.idc.core.design.R
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

private val deviceColors = listOf(0xff14c8b8, 0xff8b5cf6, 0xfff2857a, 0xfff5c518, 0xff4ade80, 0xff60a5fa)
private val hostPattern = Regex("^[A-Za-z0-9.:\\-_\\[\\]%]+$")

/** Problems that block saving; empty list = valid. */
@Composable
fun validateDevice(d: Device, portText: String): List<String> {
    val problems = mutableListOf<String>()
    if (d.name.isBlank()) problems += tr(R.string.mach_error_name_required)
    if (d.user.isBlank()) problems += tr(R.string.mach_error_user_required)
    if (portText.toIntOrNull()?.let { it in 1..65535 } != true) problems += tr(R.string.mach_error_port_range)
    if (d.lanHost.isBlank() && d.tailscaleHost.isBlank()) problems += tr(R.string.mach_error_address_required)
    listOf(d.lanHost, d.tailscaleHost).filter { it.isNotBlank() && !hostPattern.matches(it.trim()) }
        .forEach { problems += tr(R.string.mach_error_bad_address, it) }
    return problems
}

/**
 * Deletes an SSH profile of this phone. The same code is used when a computer is removed from the servers: the
 * profile of the same machine goes with it. If the profile was the active machine, another one is chosen.
 */
suspend fun deleteSshProfile(c: Context, d: Device) {
    KassentraData.deleteDevice(c, d.id)
    if (KassentraData.settings(c).first().activeDevice == d.id) KassentraData.update(c) { it.copy(activeDevice = null) }
}

/** Devices: add, edit every field, check every route, choose login key, reset host trust, delete (two taps). */
@Composable
fun DeviceManager(active: String, remote: List<RemoteMachine>, directory: MachineDirectory,
                  prefill: String?, consumed: () -> Unit, showEditor: () -> Unit, select: (String) -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val devices by KassentraData.devices(context).collectAsState(initial = emptyList())
    var editing by remember { mutableStateOf<Device?>(null) }
    fun add(name: String) {
        showEditor()
        editing = Device("", name, "", 22, "", "", "", deviceColors[devices.size % deviceColors.size], null)
    }
    LaunchedEffect(prefill) { prefill?.let { add(it); consumed() } }
    Caption(tr(R.string.mach_devices_caption))
    val current = editing
    if (current == null) {
        Action(tr(R.string.mach_add_machine), Modifier.fillMaxWidth(), kind = Kind.Primary, icon = Glyph.Plus) {
            add("")
        }
    } else {
        key(current) { DeviceEditor(current, onCancel = { editing = null }) { d ->
            scope.launch {
                val id = KassentraData.saveDeviceFull(context, d)
                if (current.id.isEmpty()) select(id)
                SshHub.restartIfTarget(context, id)
                editing = null
            }
        } }
    }
    devices.forEach { d -> key(d.id) { DeviceCard(d, d.id == active, select, edit = { editing = d }) } }
    remote.forEach { machine ->
        RemoteCard(machine, directory, ::add, if (machine.id == active) null else ({ select(machine.id) }))
    }
    if (devices.isEmpty() && remote.isEmpty()) Caption(tr(R.string.mach_no_devices))
}

@Composable
private fun DeviceCard(d: Device, isActive: Boolean, select: (String) -> Unit, edit: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var results by remember { mutableStateOf<List<String>>(emptyList()) }
    var checking by remember { mutableStateOf(false) }
    var confirmDelete by remember { mutableStateOf(false) }
    val p = LocalPalette.current
    var menu by remember { mutableStateOf(false) }
    fun probe() {
        SshHub.restartIfTarget(context, d.id)
        checking = true; results = emptyList()
        scope.launch { results = SshHub.probe(context, d); checking = false }
    }
    Panel(highlight = isActive) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(12.dp).clip(RoundedCornerShape(6.dp)).background(Color(d.color)))
            Spacer(Modifier.width(10.dp))
            Column(Modifier.weight(1f)) {
                Heading(d.name, 17)
                if (isActive) Txt(tr(R.string.mach_state_active), 13, p.accent, bold = true)
            }
            val label = tr(R.string.idc_machine_menu, d.name)
            Box {
                Box(Modifier.size(44.dp).clip(RoundedCornerShape(12.dp))
                    .clickable(role = androidx.compose.ui.semantics.Role.Button, onClickLabel = label) { menu = true },
                    contentAlignment = Alignment.Center) { Icon(Glyph.Dots, p.ink, 20.dp) }
                if (menu) AppPopup(alignment = Alignment.TopEnd, offset = androidx.compose.ui.unit.IntOffset(0, 130),
                    onDismissRequest = { menu = false }, properties = androidx.compose.ui.window.PopupProperties(focusable = true)) {
                    Column(Modifier.width(250.dp).clip(RoundedCornerShape(16.dp)).background(p.raised)
                        .border(1.dp, p.line, RoundedCornerShape(16.dp)).padding(6.dp)) {
                        listOf("edit" to R.string.common_action_edit, "test" to R.string.mach_action_test_connection,
                            "delete" to R.string.common_action_delete).forEach { (id, res) ->
                            if (id == "delete") Box(Modifier.fillMaxWidth().padding(vertical = 4.dp).height(1.dp).background(p.line))
                            Box(Modifier.fillMaxWidth().heightIn(min = 48.dp).clip(RoundedCornerShape(10.dp))
                                .clickable { menu = false; when (id) { "edit" -> edit(); "test" -> probe(); else -> confirmDelete = true } }
                                .padding(horizontal = 14.dp), contentAlignment = Alignment.CenterStart) {
                                Txt(tr(res), 15, if (id == "delete") p.bad else p.ink)
                            }
                        }
                    }
                }
            }
        }
        Ltr { Caption(listOfNotNull("${d.user}@:${d.port}", d.os.ifBlank { null }).joinToString(" · ")) }
        Ltr { Caption(listOfNotNull(d.lanHost.ifBlank { null }?.let { tr(R.string.mach_lan_address, it) },
                d.tailscaleHost.ifBlank { null }?.let { tr(R.string.mach_tailscale_address, it) })
            .joinToString(" → ").ifEmpty { tr(R.string.mach_no_address) }) }
        if (!isActive) Action(tr(R.string.common_action_select), Modifier.fillMaxWidth()) { select(d.id) }
        if (checking) Caption(tr(R.string.mach_state_checking))
        if (confirmDelete) ConfirmDialog(
            title = tr(R.string.common_action_really_delete),
            body = listOf(d.name),
            actions = listOf(
                DialogAction(tr(R.string.common_action_delete), Kind.Danger) { confirmDelete = false; scope.launch { deleteSshProfile(context, d) } },
                DialogAction(tr(R.string.common_action_cancel)) { confirmDelete = false },
            ),
            onDismiss = { confirmDelete = false },
        )
        Ltr { results.forEach { r -> Txt(r, 13, when (r.firstOrNull()) { '✓' -> p.ok; '⚠' -> p.warn; '✗' -> p.bad; else -> p.ink }, mono = true) } }
        DeviceSecurity(d.id)
    }
}

@Composable
private fun DeviceEditor(start: Device, onCancel: () -> Unit, onSave: (Device) -> Unit) {
    val p = LocalPalette.current
    var name by remember { mutableStateOf(start.name) }
    var user by remember { mutableStateOf(start.user) }
    var port by remember { mutableStateOf(start.port.toString()) }
    var lan by remember { mutableStateOf(start.lanHost) }
    var ts by remember { mutableStateOf(start.tailscaleHost) }
    var os by remember { mutableStateOf(start.os) }
    var color by remember { mutableStateOf(start.color) }
    val draft = start.copy(name = name, user = user, port = port.toIntOrNull() ?: 0, lanHost = lan, tailscaleHost = ts, os = os, color = color)
    val problems = validateDevice(draft, port)
    Panel {
        Heading(if (start.id.isEmpty()) tr(R.string.mach_editor_title_new) else tr(R.string.mach_editor_title_edit), 19)
        Field(name, { name = it }, tr(R.string.mach_field_name), singleLine = true, hint = tr(R.string.mach_hint_name))
        Field(user, { user = it }, tr(R.string.mach_field_ssh_user), singleLine = true, hint = tr(R.string.mach_hint_ssh_user), ltr = true)
        Field(port, { port = it.filter(Char::isDigit).take(5) }, tr(R.string.mach_field_port), singleLine = true, hint = tr(R.string.mach_hint_port), ltr = true)
        Field(lan, { lan = it.trim() }, tr(R.string.mach_field_lan), singleLine = true, hint = tr(R.string.mach_hint_lan), ltr = true)
        Field(ts, { ts = it.trim() }, tr(R.string.mach_field_tailscale), singleLine = true, hint = tr(R.string.mach_hint_tailscale), ltr = true)
        Field(os, { os = it }, tr(R.string.mach_field_os), singleLine = true, hint = tr(R.string.mach_hint_os), ltr = true)
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            deviceColors.forEach { c ->
                Box(Modifier.size(36.dp).clip(RoundedCornerShape(18.dp)).background(Color(c))
                    .border(3.dp, if (c == color) p.ink else Color.Transparent, RoundedCornerShape(18.dp)).clickable { color = c })
            }
        }
        problems.forEach { Caption("• $it") }
        Tabs {
            Action(tr(R.string.common_action_save), kind = Kind.Primary, enabled = problems.isEmpty()) { onSave(draft) }
            Action(tr(R.string.common_action_cancel)) { onCancel() }
        }
    }
}
