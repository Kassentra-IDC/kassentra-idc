package com.kassentra.idc

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import com.kassentra.idc.core.design.R
import kotlinx.coroutines.launch

private fun kindRes(k: NetKind) = when (k) {
    NetKind.Computer -> R.string.net_kind_computer; NetKind.Phone -> R.string.net_kind_phone; NetKind.Tv -> R.string.net_kind_tv
    NetKind.Console -> R.string.net_kind_console; NetKind.Router -> R.string.net_kind_router; NetKind.Printer -> R.string.net_kind_printer
    NetKind.Smart -> R.string.net_kind_smart; NetKind.Unknown -> R.string.net_kind_unknown
}

@Composable
private fun errText(e: Throwable): String = when (val c = (e as? NetError)?.code ?: e.message.orEmpty()) {
    "no_python" -> tr(R.string.net_err_no_python)
    "no_route" -> tr(R.string.net_err_route)
    else -> tr(R.string.net_err_other, c.removePrefix("connect:"))
}

/** C366: the "Network" tab: devices in the home network, found from the chosen computer, and checks of each one. */
@Composable
fun NetScreen(deviceId: String) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val p = LocalPalette.current
    val devices by KassentraData.devices(context).collectAsState(initial = emptyList())
    val machine = devices.firstOrNull { it.id == deviceId }
    val result = NetScan.last[deviceId]
    var busy by remember(deviceId) { mutableStateOf(false) }
    var error by remember(deviceId) { mutableStateOf<Throwable?>(null) }
    var filter by rememberSaveable(deviceId) { mutableIntStateOf(0) }
    var open by remember(deviceId) { mutableStateOf<String?>(null) }  // ip of the device sheet
    val health = NetScan.lastHealth[deviceId]
    var healthBusy by remember(deviceId) { mutableStateOf(false) }
    var healthError by remember(deviceId) { mutableStateOf<Throwable?>(null) }
    val windows = machine?.os?.contains("windows", ignoreCase = true) == true

    fun scan() {
        if (busy || machine == null) return
        busy = true; error = null
        scope.launch { try { NetScan.scan(context, deviceId) } catch (e: kotlinx.coroutines.CancellationException) { throw e } catch (e: Throwable) { error = e } finally { busy = false } }
    }

    Heading(tr(R.string.net_title), 20)
    if (windows) { Panel { Txt(tr(R.string.net_err_windows), 14, p.warn) }; return }
    if (result == null) {
        Caption(tr(R.string.net_caption, machine?.name ?: "—"))
        Action(if (busy) tr(R.string.net_scanning) else tr(R.string.net_scan), Modifier.fillMaxWidth(), kind = Kind.Primary,
            enabled = !busy && machine != null, icon = Glyph.Pulse) { scan() }
        error?.let { Txt(errText(it), 14, p.bad) }
        Caption(tr(R.string.net_note))
        return
    }
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Txt(tr(R.string.net_summary, result.devices.size, machine?.name ?: result.selfHost, L10n.time(result.time)), 14, p.muted, modifier = Modifier.weight(1f))
        Action(if (busy) tr(R.string.net_scanning_short) else tr(R.string.net_refresh), enabled = !busy) { scan() }
    }
    error?.let { Txt(errText(it), 14, p.bad) }

    result.devices.firstOrNull { it.isNew }?.let { d ->
        Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(p.warn.copy(alpha = .12f))
            .border(1.dp, p.warn.copy(alpha = .45f), RoundedCornerShape(16.dp)).padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Txt(tr(R.string.net_new_alert, d.vendor.ifBlank { tr(kindRes(d.shownKind)) }, d.ip), 15, bold = true)
            Caption(d.title)
            Action(tr(R.string.net_who), Modifier.fillMaxWidth()) { open = d.ip }
        }
    }

    // Internet check: router, two outside addresses, DNS.
    Panel {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Txt(tr(R.string.net_health), 16, bold = true, modifier = Modifier.weight(1f))
            Action(if (healthBusy) tr(R.string.net_scanning_short) else tr(R.string.net_check), enabled = !healthBusy) {
                healthBusy = true; healthError = null
                scope.launch { try { NetScan.health(context, deviceId) } catch (e: kotlinx.coroutines.CancellationException) { throw e } catch (e: Throwable) { healthError = e } finally { healthBusy = false } }
            }
        }
        healthError?.let { Txt(errText(it), 13, p.bad) }
        health?.let { h -> HealthView(h) }
    }

    val pcs = result.devices.count { it.shownKind == NetKind.Computer || it.shownKind == NetKind.Console }
    val phones = result.devices.count { it.shownKind == NetKind.Phone }
    val other = result.devices.size - pcs - phones
    Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        listOf(tr(R.string.net_filter_all, result.devices.size), tr(R.string.net_filter_pc, pcs),
            tr(R.string.net_filter_phone, phones), tr(R.string.net_filter_other, other)).forEachIndexed { i, label ->
            val on = i == filter
            Box(Modifier.clip(RoundedCornerShape(20.dp)).background(if (on) p.accentSoft else p.raised)
                .border(1.dp, if (on) p.accent else p.line, RoundedCornerShape(20.dp))
                .clickable(role = Role.Tab) { filter = i }.heightIn(min = 40.dp).padding(horizontal = 14.dp), contentAlignment = Alignment.Center) {
                Txt(label, 14, if (on) p.accent else p.ink, bold = on, maxLines = 1)
            }
        }
    }
    val shown = result.devices.filter {
        when (filter) {
            1 -> it.shownKind == NetKind.Computer || it.shownKind == NetKind.Console
            2 -> it.shownKind == NetKind.Phone
            3 -> it.shownKind != NetKind.Computer && it.shownKind != NetKind.Console && it.shownKind != NetKind.Phone
            else -> true
        }
    }.sortedWith(compareByDescending<NetDevice> { it.isNew }.thenBy { it.ip.split('.').map { n -> n.toIntOrNull() ?: 0 }.fold(0L) { a, n -> a * 256 + n } })
    Panel {
        shown.forEachIndexed { i, d ->
            if (i > 0) Box(Modifier.fillMaxWidth().height(1.dp).background(p.line))
            DeviceRow(d) { open = d.ip }
        }
        if (shown.isEmpty()) Caption(tr(R.string.net_empty))
    }
    Caption(tr(R.string.net_note))

    open?.let { ip -> result.devices.firstOrNull { it.ip == ip }?.let { d -> DeviceSheet(deviceId, d) { open = null } } }
}

@Composable
private fun kindColor(k: NetKind): Color {
    val p = LocalPalette.current
    return when (k) { NetKind.Computer, NetKind.Console -> p.accent; NetKind.Phone -> p.ok; NetKind.Router -> p.warn; else -> p.muted }
}

@Composable
private fun DeviceRow(d: NetDevice, onOpen: () -> Unit) {
    val p = LocalPalette.current
    Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).clickable(role = Role.Button) { onOpen() }.heightIn(min = 56.dp).padding(vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Box(Modifier.size(36.dp).clip(RoundedCornerShape(10.dp)).background(kindColor(d.shownKind).copy(alpha = .14f)), contentAlignment = Alignment.Center) {
            Txt(tr(kindRes(d.shownKind)).take(1), 15, kindColor(d.shownKind), bold = true)
        }
        Column(Modifier.weight(1f)) {
            Txt(d.title, 15, bold = true, maxLines = 1)
            Txt(listOf(d.ip, d.vendor.ifBlank { tr(kindRes(d.shownKind)) }).joinToString(" · "), 13, p.muted, maxLines = 1)
        }
        when {
            d.isNew -> Badge(tr(R.string.net_badge_new), p.warn)
            !d.up -> Txt(tr(R.string.net_offline), 12, p.muted)
            else -> Box(Modifier.size(8.dp).clip(RoundedCornerShape(4.dp)).background(p.ok))
        }
        Icon(Glyph.Chevron, p.muted, 16.dp)
    }
}

@Composable
private fun pingLine(r: PingResult?): String =
    if (r == null || r.recv == 0 || r.avg == null) tr(R.string.net_health_fail) else tr(R.string.net_health_ms, "%.1f".format(r.avg), r.lossPct)

@Composable
private fun HealthView(h: NetHealth) {
    val p = LocalPalette.current
    val routerOk = (h.router?.recv ?: 0) > 0
    val netOk = (h.net1?.recv ?: 0) > 0 || (h.net2?.recv ?: 0) > 0
    val slow = listOfNotNull(h.net1, h.net2).any { it.lossPct >= 20 || (it.avg ?: 0.0) > 150.0 }
    val verdict = when {
        !routerOk -> R.string.net_verdict_router
        !netOk -> R.string.net_verdict_isp
        h.dnsMs == null -> R.string.net_verdict_dns
        slow -> R.string.net_verdict_slow
        else -> R.string.net_verdict_ok
    }
    Txt(tr(verdict), 14, if (verdict == R.string.net_verdict_ok) p.ok else p.warn, bold = true)
    @Composable fun row(label: String, value: String) = Row { Txt(label, 13, p.muted, modifier = Modifier.weight(1f)); Txt(value, 13, mono = true) }
    row(tr(R.string.net_health_router) + (h.gateway?.let { " $it" } ?: ""), pingLine(h.router))
    row(tr(R.string.net_health_internet) + " 1.1.1.1", pingLine(h.net1))
    row(tr(R.string.net_health_internet) + " 8.8.8.8", pingLine(h.net2))
    row(tr(R.string.net_health_dns), h.dnsMs?.let { tr(R.string.net_ms, it.toString()) } ?: tr(R.string.net_health_fail))
}

@Composable
private fun DeviceSheet(deviceId: String, d: NetDevice, onClose: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val p = LocalPalette.current
    var busy by remember { mutableStateOf<String?>(null) }
    var lines by remember { mutableStateOf<List<String>>(emptyList()) }
    var err by remember { mutableStateOf<Throwable?>(null) }
    var editing by remember { mutableStateOf(false) }
    var name by remember { mutableStateOf(d.custom) }
    var kind by remember { mutableStateOf(d.customKind ?: d.kind) }
    val pingFmt = tr(R.string.net_ping_result); val pingNone = tr(R.string.net_ping_none)
    val portsNone = tr(R.string.net_ports_none); val portsOpen = tr(R.string.net_ports_open)
    val traceEmpty = tr(R.string.net_trace_empty); val wakeSent = tr(R.string.net_wake_sent); val msFmt = tr(R.string.net_ms)

    fun run(id: String, block: suspend () -> List<String>) {
        if (busy != null) return
        busy = id; err = null; lines = emptyList()
        scope.launch { try { lines = block() } catch (e: kotlinx.coroutines.CancellationException) { throw e } catch (e: Throwable) { err = e } finally { busy = null } }
    }

    AppDialog(onDismissRequest = { if (d.isNew) NetScan.acknowledge(context, deviceId, d.mac); onClose() }) {
        val shape = RoundedCornerShape(22.dp)
        Column(Modifier.fillMaxWidth().heightIn(max = 640.dp).clip(shape).background(p.surface).border(1.dp, p.line, shape)
            .verticalScroll(rememberScrollState()).padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Txt(d.title, 20, display = true, bold = true)
            Txt(tr(kindRes(d.shownKind)) + if (d.up) "" else " · " + tr(R.string.net_offline), 14, p.muted)
            @Composable fun info(label: String, value: String) = Row {
                Txt(label, 13, p.muted, modifier = Modifier.width(130.dp)); Txt(value, 13, mono = true, modifier = Modifier.weight(1f))
            }
            info(tr(R.string.net_row_ip), d.ip)
            info(tr(R.string.net_row_mac), d.mac.ifBlank { "—" })
            info(tr(R.string.net_row_vendor), when { d.randomMac -> tr(R.string.net_random_mac); d.vendor.isBlank() -> tr(R.string.net_vendor_unknown); else -> d.vendor })
            if (d.names.isNotEmpty()) info(tr(R.string.net_row_names), d.names.joinToString(", "))
            info(tr(R.string.net_row_first), L10n.dateTime(d.firstSeen))

            if (d.mac.isNotBlank() && (d.shownKind == NetKind.Computer || d.shownKind == NetKind.Console || !d.up))
                Action(if (busy == "wol") tr(R.string.net_scanning_short) else tr(R.string.net_wake), Modifier.fillMaxWidth(), kind = Kind.Primary, enabled = busy == null) {
                    run("wol") { NetScan.wake(context, deviceId, d.mac); listOf(wakeSent) }
                }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action(tr(R.string.net_ping), Modifier.weight(1f), enabled = busy == null, selected = busy == "ping") {
                    run("ping") { val r = NetScan.ping(context, deviceId, d.ip)
                        listOf(if (r.recv == 0 || r.avg == null) pingNone else pingFmt.format(r.recv, r.sent, r.lossPct, "%.1f".format(r.avg))) }
                }
                Action(tr(R.string.net_ports), Modifier.weight(1f), enabled = busy == null, selected = busy == "ports") {
                    run("ports") { val o = NetScan.ports(context, deviceId, d.ip)
                        listOf(if (o.isEmpty()) portsNone else portsOpen.format(o.joinToString(", ") { "$it ${NetScan.PORT_NAMES[it].orEmpty()}".trim() })) }
                }
                Action(tr(R.string.net_trace), Modifier.weight(1f), enabled = busy == null, selected = busy == "trace") {
                    run("trace") { val h = NetScan.trace(context, deviceId, d.ip)
                        if (h.isEmpty()) listOf(traceEmpty) else h.map { "${it.n}. ${it.ip.ifBlank { "*" }}" + (it.ms?.let { m -> " · " + msFmt.format("%.1f".format(m)) } ?: "") } }
                }
            }
            if (busy != null && busy != "wol") Caption(tr(R.string.net_working))
            err?.let { Txt(errText(it), 13, p.bad) }
            if (lines.isNotEmpty()) Panel(console = true) { Ltr { Column { lines.forEach { Txt(it, 13, mono = true) } } } }

            if (!editing) Action(tr(R.string.net_edit), Modifier.fillMaxWidth()) { editing = true }
            else {
                Field(name, { name = it.take(40) }, tr(R.string.net_name), singleLine = true)
                val kinds = NetKind.entries
                Dropdown(tr(kindRes(kind)), kinds.map { DropdownItem(tr(kindRes(it)), it == kind) }, { kind = kinds[it] }, label = tr(R.string.net_kind))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Action(tr(R.string.common_action_cancel), Modifier.weight(1f)) { editing = false }
                    Action(tr(R.string.common_action_save), Modifier.weight(1f), kind = Kind.Primary) {
                        NetScan.rename(context, deviceId, d.mac, name, if (kind == d.kind) null else kind); editing = false
                    }
                }
            }
            Action(tr(R.string.net_close), Modifier.fillMaxWidth()) { if (d.isNew) NetScan.acknowledge(context, deviceId, d.mac); onClose() }
        }
    }
}
