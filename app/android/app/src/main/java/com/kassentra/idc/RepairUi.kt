package com.kassentra.idc

import android.content.Context
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.unit.dp
import com.kassentra.idc.core.design.R
import java.io.File
import java.text.DecimalFormat
import java.text.DecimalFormatSymbols
import java.util.Locale
import kotlin.math.roundToInt
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/** Shared state of the master between Home, the Machines tab and the experience screen. */
object RepairStore {
    var serverId by mutableStateOf<String?>(null)
    var serverName by mutableStateOf<String?>(null)
    var version by mutableStateOf<MasterVersion?>(null)
    var error by mutableStateOf<String?>(null)
    var resolving by mutableStateOf(false)
    val quick = mutableStateMapOf<String, List<QuickItem>>()
    val quickBusy = mutableStateMapOf<String, Boolean>()
    val quickError = mutableStateMapOf<String, String>()
    val cases = mutableStateMapOf<String, List<CaseSummary>>()
    val casesLoaded = mutableStateMapOf<String, Boolean>()

    suspend fun resolve(context: Context, devices: List<Device>, preferred: String?, current: String?) {
        if (resolving) return
        resolving = true
        try {
            val lookup = RepairEngine.findServer(context, devices, preferred, current)
            if (lookup.id != null) {
                serverId = lookup.id
                serverName = lookup.name
                version = lookup.version
                error = null
                if (preferred != lookup.id) runCatching { KassentraData.update(context) { it.copy(repairServer = lookup.id) } }
            } else {
                serverId = null
                serverName = null
                version = null
                error = lookup.error ?: "not_installed"
            }
        } finally {
            resolving = false
        }
    }

    suspend fun useInstalled(context: Context, devices: List<Device>, deviceId: String, v: MasterVersion, current: String?) {
        runCatching { KassentraData.update(context) { it.copy(repairServer = deviceId) } }
        serverId = deviceId
        serverName = devices.firstOrNull { it.id == deviceId }?.name
        version = v
        error = null
    }

    suspend fun checkQuick(context: Context, device: Device) {
        val srv = serverId ?: return
        quickBusy[device.id] = true
        quickError.remove(device.id)
        try {
            val target = RepairEngine.targetFor(context, srv, device)
            quick[device.id] = RepairEngine.quick(context, srv, target)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            quickError[device.id] = RepairEngine.errorCode(e)
        } finally {
            quickBusy[device.id] = false
        }
    }

    suspend fun refreshCases(context: Context, deviceId: String) {
        val srv = serverId ?: return
        val list = RepairEngine.caseList(context, srv)
        cases[deviceId] = list
        casesLoaded[deviceId] = true
    }
}

/** A case to open when the master tab appears (from the Home card). */
object RepairNav {
    var openCase by mutableStateOf<String?>(null)
}

// ---------------------------------------------------------------- Home card

@Composable
fun RepairHomeCard(deviceId: String, preferredServer: String?, onOpen: (String?) -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val devices by KassentraData.devices(context).collectAsState(initial = emptyList())
    val p = LocalPalette.current
    val device = devices.firstOrNull { it.id == deviceId }
    var installedNote by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(deviceId, devices.size, preferredServer) {
        if (device != null && RepairStore.serverId == null && !RepairStore.resolving) {
            RepairStore.resolve(context, devices, preferredServer, deviceId)
        }
    }
    LaunchedEffect(RepairStore.serverId, deviceId) {
        if (RepairStore.serverId != null && RepairStore.casesLoaded[deviceId] != true) {
            runCatching { RepairStore.refreshCases(context, deviceId) }
        }
    }
    Panel(highlight = true) {
        Txt(tr(R.string.mach_master_home_title), 18, display = true, bold = true)
        Caption(tr(R.string.mach_master_subtitle))
        if (RepairStore.serverId == null) {
            if (RepairStore.resolving || device == null) {
                Action(tr(R.string.mach_state_checking), Modifier.fillMaxWidth(), enabled = false) {}
            } else {
                Txt(RepairEngine.errorTextCode(RepairStore.error ?: "not_installed"), 13, p.bad)
                Action(tr(R.string.common_action_retry), Modifier.fillMaxWidth()) {
                    scope.launch { RepairStore.resolve(context, devices, preferredServer, deviceId) }
                }
                RepairInstallBox(devices, onInstalled = { id, version ->
                    RepairStore.useInstalled(context, devices, id, version, deviceId)
                    installedNote = L10n.str(R.string.mach_master_install_done, version.version)
                })
            }
            installedNote?.let { Caption(it) }
        } else {
            val busy = RepairStore.quickBusy[deviceId] == true
            Action(if (busy) tr(R.string.mach_master_quick_running) else tr(R.string.mach_master_action_check),
                Modifier.fillMaxWidth(), kind = Kind.Primary, enabled = !busy && device != null, icon = Glyph.Pulse) {
                scope.launch { device?.let { RepairStore.checkQuick(context, it) } }
            }
            RepairStore.quickError[deviceId]?.let { CodeError(it) }
            RepairStore.quick[deviceId]?.takeIf { it.isNotEmpty() }?.let { QuickSummary(it) }
            val last = RepairStore.cases[deviceId].orEmpty().firstOrNull()
            if (last != null) {
                Txt(tr(R.string.mach_master_last_case), 13, p.muted)
                Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(p.raised)
                    .border(1.dp, p.line, RoundedCornerShape(12.dp))
                    .clickable(role = Role.Button) { onOpen(last.id) }.padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Txt(last.title.ifBlank { last.id }, 14, bold = true, maxLines = 2)
                        StateBadge(last.state)
                    }
                    Icon(Glyph.Chevron, p.muted, 18.dp)
                }
            }
            Action(tr(R.string.mach_master_action_open), Modifier.fillMaxWidth()) { onOpen(null) }
        }
    }
}

// ---------------------------------------------------------------- Machines: master tab

@Composable
fun RepairMaster(deviceId: String, preferredServer: String?) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val devices by KassentraData.devices(context).collectAsState(initial = emptyList())
    val device = devices.firstOrNull { it.id == deviceId }
    LaunchedEffect(deviceId, devices.size, preferredServer) {
        if (device != null && !RepairStore.resolving) {
            if (RepairStore.serverId == null) RepairStore.resolve(context, devices, preferredServer, deviceId)
        }
    }
    var view by rememberSaveable(deviceId) { mutableStateOf("main") }
    var activeCaseId by rememberSaveable(deviceId) { mutableStateOf<String?>(null) }
    // C354: the phone's Back returns to the main page of the assistant first.
    androidx.activity.compose.BackHandler(enabled = view != "main") { view = "main" }
    var status by remember { mutableStateOf<CaseStatus?>(null) }
    var caseError by remember { mutableStateOf<String?>(null) }
    var historyCases by remember { mutableStateOf<List<CaseSummary>>(emptyList()) }
    var historyBusy by remember { mutableStateOf(false) }
    var historyError by remember { mutableStateOf<String?>(null) }
    var refreshKey by remember { mutableIntStateOf(0) }
    var historyKey by remember { mutableIntStateOf(0) }

    LaunchedEffect(RepairNav.openCase) {
        RepairNav.openCase?.let { id ->
            activeCaseId = id
            status = null
            caseError = null
            view = "case"
            refreshKey++
            RepairNav.openCase = null
        }
    }

    LaunchedEffect(view, activeCaseId, RepairStore.serverId, refreshKey) {
        if (view != "case") return@LaunchedEffect
        val cid = activeCaseId ?: return@LaunchedEffect
        val srv = RepairStore.serverId ?: return@LaunchedEffect
        caseError = null
        while (isActive) {
            try {
                val next = RepairEngine.caseStatus(context, srv, cid)
                status = next
                caseError = null
                if (!RepairRules.shouldPoll(next.state)) break
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                caseError = RepairEngine.errorCode(e)
                break
            }
            delay(1800)
        }
    }

    LaunchedEffect(view, RepairStore.serverId, historyKey) {
        if (view != "history") return@LaunchedEffect
        val srv = RepairStore.serverId ?: return@LaunchedEffect
        historyBusy = true
        historyError = null
        try {
            historyCases = RepairEngine.caseList(context, srv)
            RepairStore.cases[deviceId] = historyCases
            RepairStore.casesLoaded[deviceId] = true
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            historyError = RepairEngine.errorCode(e)
        } finally {
            historyBusy = false
        }
    }

    val started: (String) -> Unit = { id ->
        activeCaseId = id
        status = CaseStatus(caseId = id, state = RepairState.Diagnosing, progress = 0)
        caseError = null
        view = "case"
        refreshKey++
    }

    when (view) {
        "new" -> NewCaseView(device = device, onBack = { view = "main" }, onStarted = started)
        "catalog" -> CatalogView(device = device, onBack = { view = "main" }, onStarted = started)
        "manual" -> ManualChecksView(device = device, onBack = { view = "main" }, onStarted = started)
        "case" -> {
            val id = activeCaseId
            if (id != null) {
                key(id) {
                    CaseView(caseId = id, status = status, loadCode = caseError,
                        onChanged = {
                            refreshKey++
                            RepairStore.casesLoaded.remove(deviceId)
                        },
                        onBack = { view = "main"; status = null; activeCaseId = null })
                }
            } else {
                Panel {
                    Action(tr(R.string.common_action_back), Modifier.fillMaxWidth()) { view = "main" }
                }
            }
        }
        "history" -> HistoryView(cases = historyCases, busy = historyBusy, errorCode = historyError,
            onBack = { view = "main" },
            onOpen = { id -> activeCaseId = id; status = null; caseError = null; view = "case"; refreshKey++ },
            onDeleted = { historyKey++; RepairStore.casesLoaded.remove(deviceId) })
        else -> MainMasterView(device = device, onPath = { path -> view = path }, onHistory = { view = "history" },
            onOpenCase = { id -> activeCaseId = id; status = null; caseError = null; view = "case"; refreshKey++ })
    }
}

@Composable
private fun MainMasterView(device: Device?, onPath: (String) -> Unit, onHistory: () -> Unit, onOpenCase: (String) -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val devices by KassentraData.devices(context).collectAsState(initial = emptyList())
    val p = LocalPalette.current
    Caption(tr(R.string.mach_master_subtitle))
    ServerPanel(devices)
    if (RepairStore.serverId == null) return
    val busy = device != null && RepairStore.quickBusy[device.id] == true
    Panel {
        Heading(tr(R.string.mach_master_quick_title), 18)
        Caption(tr(R.string.mach_master_quick_caption))
        Action(if (busy) tr(R.string.mach_master_quick_running) else tr(R.string.mach_master_quick_button),
            Modifier.fillMaxWidth(), kind = Kind.Primary, enabled = !busy && device != null, icon = Glyph.Pulse) {
            scope.launch { device?.let { RepairStore.checkQuick(context, it) } }
        }
        if (device != null) {
            RepairStore.quickError[device.id]?.let { CodeError(it) }
            RepairStore.quick[device.id]?.let { if (it.isEmpty()) Caption(tr(R.string.mach_master_quick_empty)) else QuickList(it) }
        }
    }
    Panel {
        Heading(tr(R.string.mach_master_action_new), 18)
        Caption(tr(R.string.mach_master_path_title))
        Action(tr(R.string.mach_master_path_describe), Modifier.fillMaxWidth(), icon = Glyph.Plus) { onPath("new") }
        Action(tr(R.string.mach_master_path_catalog), Modifier.fillMaxWidth()) { onPath("catalog") }
        Action(tr(R.string.mach_master_path_manual), Modifier.fillMaxWidth()) { onPath("manual") }
    }
    val cases = device?.let { RepairStore.cases[it.id] }.orEmpty()
    Panel {
        Heading(tr(R.string.mach_master_action_history), 18)
        if (cases.isEmpty()) Caption(tr(R.string.mach_master_history_empty))
        else {
            val last = cases.firstOrNull()
            if (last != null) {
                Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).clickable(role = Role.Button) { onOpenCase(last.id) }.padding(vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Txt(last.title.ifBlank { last.id }, 14, bold = true, maxLines = 2)
                        StateBadge(last.state)
                    }
                    Icon(Glyph.Chevron, p.muted, 18.dp)
                }
            }
            Action(tr(R.string.mach_master_action_all_cases, cases.size), Modifier.fillMaxWidth()) { onHistory() }
        }
    }
}

@Composable
private fun ServerPanel(devices: List<Device>) {
    val p = LocalPalette.current
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    val stored by KassentraData.settings(context).collectAsState(initial = null)
    var installedNote by remember { mutableStateOf<String?>(null) }
    Panel {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Txt(tr(R.string.mach_master_server), 14, p.muted, modifier = Modifier.weight(1f))
            if (RepairStore.resolving) Badge(tr(R.string.mach_state_checking), p.info)
        }
        when {
            RepairStore.resolving -> Caption(tr(R.string.mach_master_loading))
            RepairStore.serverId == null -> {
                Txt(RepairEngine.errorTextCode(RepairStore.error ?: "not_installed"), 14, p.bad)
                if (devices.isNotEmpty()) {
                    Action(tr(R.string.common_action_retry), Modifier.fillMaxWidth()) {
                        scope.launch {
                            runCatching { RepairStore.resolve(context, devices, stored?.repairServer, stored?.activeDevice) }
                        }
                    }
                }
                RepairInstallBox(devices, onInstalled = { id, version ->
                    RepairStore.useInstalled(context, devices, id, version, stored?.activeDevice)
                    installedNote = L10n.str(R.string.mach_master_install_done, version.version)
                })
            }
            else -> {
                Txt(RepairStore.serverName ?: "—", 16, bold = true)
                RepairStore.version?.let { v ->
                    if (v.version.isNotBlank()) Caption(tr(R.string.mach_master_exp_version, v.version))
                }
            }
        }
        installedNote?.let { Caption(it) }
    }
}

private fun installErrorText(e: Throwable): String {
    val code = RepairEngine.errorCode(e)
    return when (code) {
        "python_old" -> L10n.str(R.string.mach_master_install_error_python_old)
        "no_space" -> L10n.str(R.string.mach_master_install_error_no_space)
        "offline" -> L10n.str(R.string.mach_master_error_offline)
        else -> L10n.str(R.string.mach_master_install_error_other, code)
    }
}

/**
 * One-button installation of the bundled assistant engine into the home folder of a server machine.
 * In update mode it upgrades the fixed server of the experience screen; otherwise it lets the owner pick
 * a Linux, SteamOS or server machine (the first online one is chosen by default).
 */
@Composable
private fun RepairInstallBox(
    devices: List<Device>,
    update: Boolean = false,
    fixedId: String? = null,
    fixedName: String? = null,
    onInstalled: suspend (String, MasterVersion) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val p = LocalPalette.current
    val stored by KassentraData.settings(context).collectAsState(initial = null)
    val conn by SshHub.conn.collectAsState()
    val machines = remember(devices) { RepairInstallRules.serverMachines(devices) }
    val onlineIds = remember(conn, stored?.activeDevice) {
        val active = stored?.activeDevice
        if (conn is Conn.Online && !active.isNullOrBlank()) setOf(active) else emptySet()
    }
    var chosenId by rememberSaveable { mutableStateOf<String?>(null) }
    val chosen = if (update) devices.firstOrNull { it.id == fixedId } ?: machines.firstOrNull { it.id == fixedId }
        else machines.firstOrNull { it.id == chosenId } ?: RepairInstallRules.defaultMachine(machines, onlineIds)
    LaunchedEffect(machines, onlineIds) {
        if (!update && chosenId != null && machines.none { it.id == chosenId }) chosenId = null
    }
    var confirming by remember { mutableStateOf(false) }
    var installing by remember { mutableStateOf(false) }
    var doneVersion by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    val targetId = chosen?.id ?: fixedId
    val targetName = chosen?.name ?: fixedName ?: "—"
    val actionLabel = if (update) R.string.mach_master_install_update else R.string.mach_master_install_enable

    if (!update) {
        if (machines.isEmpty()) {
            Caption(tr(R.string.mach_master_install_no_machines))
            return
        }
        val index = machines.indexOfFirst { it.id == chosen?.id }.coerceAtLeast(0)
        Dropdown(
            value = machines[index].name,
            items = machines.mapIndexed { i, d -> DropdownItem(d.name, i == index) },
            onSelect = { i ->
                chosenId = machines.getOrNull(i)?.id
                doneVersion = null
                error = null
            },
            label = tr(R.string.mach_master_install_machine),
            enabled = !installing,
        )
    }

    if (installing) Caption(tr(R.string.mach_master_install_progress))
    doneVersion?.let { Txt(tr(R.string.mach_master_install_done, it), 13, p.ok) }
    error?.let { Txt(it, 13, p.bad) }
    Action(tr(actionLabel), Modifier.fillMaxWidth(), kind = Kind.Primary,
        enabled = !installing && !targetId.isNullOrBlank()) { confirming = true }

    if (confirming && !targetId.isNullOrBlank()) {
        ConfirmDialog(
            title = tr(R.string.mach_master_install_confirm_title, targetName),
            body = listOf(tr(R.string.mach_master_install_confirm_body)),
            actions = listOf(
                DialogAction(tr(actionLabel), Kind.Primary) {
                    confirming = false
                    val id = targetId
                    scope.launch {
                        installing = true
                        doneVersion = null
                        error = null
                        try {
                            val version = RepairEngine.install(context, id, RepairEngine.bundledArchive(context))
                            doneVersion = version.version
                            onInstalled(id, version)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Throwable) {
                            error = installErrorText(e)
                        } finally {
                            installing = false
                        }
                    }
                },
                DialogAction(tr(R.string.common_action_cancel)) { confirming = false },
            ),
            onDismiss = { confirming = false },
        )
    }
}

@Composable
private fun QuickList(items: List<QuickItem>, limit: Int = Int.MAX_VALUE) {
    val merged = mergeQuick(items)
    QuickSummary(merged)
    if (merged.isNotEmpty()) Caption(tr(R.string.mach_master_detail_tap))
    merged.take(limit).forEach { QuickCard(it) }
    if (merged.size > limit) Caption("+" + (merged.size - limit))
}

private fun quickRank(status: String) = when (status) { "bad" -> 3; "warn" -> 2; "unknown" -> 1; else -> 0 }

/** One card per area: the engine can report an area several times (each source of the same check). */
internal fun mergeQuick(items: List<QuickItem>): List<QuickItem> =
    items.groupBy { it.titleText.ifBlank { RepairRules.quickArea(it.area, it.titleKey) ?: (it.area + "|" + it.titleKey) } }
        .values.map { group ->
            val worst = group.maxByOrNull { quickRank(it.status) } ?: group.first()
            worst.copy(
                facts = group.flatMap { it.facts }.distinctBy { it.first },
                rawFacts = group.flatMap { it.rawFacts }.distinctBy { it.first },
                details = group.flatMap { it.details },
                command = group.firstOrNull { it.command.isNotBlank() }?.command.orEmpty(),
            )
        }.sortedByDescending { quickRank(it.status) }

/** "Checked 6 · fine 5 · need attention 1" in one line. */
@Composable
private fun QuickSummary(items: List<QuickItem>) {
    val p = LocalPalette.current
    val merged = mergeQuick(items)
    val bad = merged.count { it.status == "bad" }
    val warn = merged.count { it.status == "warn" }
    val ok = merged.count { it.status == "ok" }
    val color = when { bad > 0 -> p.bad; warn > 0 -> p.warn; else -> p.ok }
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Box(Modifier.size(10.dp).clip(RoundedCornerShape(5.dp)).background(color))
        Txt(tr(R.string.mach_master_quick_summary, merged.size, ok, warn + bad), 14, bold = true)
    }
}

/** A section of the quick check. Closed: the name, the state and one number. A tap opens what was checked, what was found and what to do. */
@Composable
private fun QuickCard(item: QuickItem) {
    val p = LocalPalette.current
    val area = RepairRules.quickArea(item.area, item.titleKey).orEmpty()
    val color = when (item.status) {
        "ok" -> p.ok; "warn" -> p.warn; "bad" -> p.bad; else -> p.muted
    }
    val label = when (item.status) {
        "ok" -> tr(R.string.mach_master_status_ok)
        "warn" -> tr(R.string.mach_master_status_warn)
        "bad" -> tr(R.string.mach_master_status_bad)
        else -> tr(R.string.mach_master_status_unknown)
    }
    val raw: List<Pair<String, Any?>> = if (item.rawFacts.isNotEmpty()) item.rawFacts else item.facts.map { (k, v) -> k to (v as Any?) }
    var open by rememberSaveable(area, item.titleText) { mutableStateOf(false) }
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.raised)
        .border(1.dp, p.line, RoundedCornerShape(14.dp))) {
        Row(Modifier.fillMaxWidth().clickable(role = Role.Button, onClickLabel = tr(R.string.mach_master_details)) { open = !open }.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Txt(quickTitle(item), 15, bold = true)
                val headline = RepairRules.headlineFact(area, raw)
                // A stray error line in a healthy log is not news: it waits inside.
                if (!open && headline != null && !(area == "boot" && item.status == "ok")) {
                    val security = item.details.count { it.security }
                    Txt(quickFact(headline.first, headline.second) +
                        if (security > 0) " · " + tr(R.string.mach_master_detail_security) + ": " + security else "", 12, p.muted)
                }
            }
            Spacer(Modifier.width(8.dp))
            Badge(label, color)
            Spacer(Modifier.width(8.dp))
            Icon(Glyph.Down, p.muted, 18.dp, if (open) Modifier.rotate(180f) else Modifier)
        }
        if (open) Column(Modifier.fillMaxWidth().padding(start = 12.dp, end = 12.dp, bottom = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            quickAbout(area)?.let { QuickPart(tr(R.string.mach_master_detail_what)) { Txt(tr(it), 13, p.muted) } }
            val shown = RepairRules.visibleFacts(raw)
            if (shown.isNotEmpty()) Column(verticalArrangement = Arrangement.spacedBy(3.dp)) { shown.forEach { (k, v) -> Txt(quickFact(k, v), 13) } }
            QuickDetails(item, raw)
            val advice = quickAdvice(item, area)
            if (advice.isNotBlank() && item.status != "ok") QuickPart(tr(R.string.mach_master_detail_todo)) { Txt(advice, 13) }
            if (item.command.isNotBlank()) CommandBlock(item.command)
        }
    }
}

@Composable
private fun QuickPart(title: String, content: @Composable () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
        Txt(title, 13, bold = true)
        content()
    }
}

/** Updates by name and version, security ones first, and the last lines of the log. */
@Composable
private fun QuickDetails(item: QuickItem, facts: List<Pair<String, Any?>>) {
    val p = LocalPalette.current
    val updates = item.details.filter { it.kind == "update" }.sortedByDescending { it.security }
    if (updates.isNotEmpty()) Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        updates.forEach { d ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    // Names and versions of packages read left to right in every language.
                    Ltr {
                        Txt(d.name, 13, bold = true, modifier = Modifier.fillMaxWidth())
                        if (d.to.isNotBlank()) Txt(if (d.from.isBlank()) d.to else d.from + " → " + d.to, 12, p.muted, modifier = Modifier.fillMaxWidth())
                    }
                }
                if (d.security) { Spacer(Modifier.width(8.dp)); Badge(tr(R.string.mach_master_detail_security), p.warn) }
            }
        }
        val total = (facts.firstOrNull { it.first == "updates" }?.second as? Number)?.toInt() ?: 0
        if (total > updates.size) Caption(tr(R.string.mach_master_detail_more, total - updates.size))
    }
    val log = item.details.filter { it.kind == "log" }
    if (log.isNotEmpty()) QuickPart(tr(R.string.mach_master_detail_errors)) {
        Ltr { Column(verticalArrangement = Arrangement.spacedBy(4.dp)) { log.forEach { Txt(it.text, 12, p.muted, modifier = Modifier.fillMaxWidth()) } } }
    }
}

private fun quickAbout(area: String): Int? = when (area) {
    "disk" -> R.string.mach_master_about_disk
    "smart" -> R.string.mach_master_about_smart
    "space" -> R.string.mach_master_about_space
    "memory" -> R.string.mach_master_about_memory
    "temperature" -> R.string.mach_master_about_temperature
    "load" -> R.string.mach_master_about_load
    "boot" -> R.string.mach_master_about_boot
    "updates" -> R.string.mach_master_about_updates
    "network" -> R.string.mach_master_about_network
    "battery" -> R.string.mach_master_about_battery
    "wifi" -> R.string.mach_master_about_wifi
    else -> null
}

private fun quickTodo(area: String, status: String): Int? = when {
    status == "unknown" -> when (area) {
        "smart" -> R.string.mach_master_unknown_smart
        "battery" -> R.string.mach_master_unknown_battery
        else -> null
    }
    status != "warn" && status != "bad" -> null
    else -> when (area) {
        "disk", "smart" -> R.string.mach_master_todo_disk
        "space" -> R.string.mach_master_todo_space
        "memory" -> R.string.mach_master_todo_memory
        "temperature" -> R.string.mach_master_todo_temperature
        "load" -> R.string.mach_master_todo_load
        "boot" -> R.string.mach_master_todo_boot
        "updates" -> R.string.mach_master_todo_updates
        "network" -> R.string.mach_master_todo_network
        "battery" -> R.string.mach_master_todo_battery
        "wifi" -> R.string.mach_master_todo_wifi
        else -> null
    }
}

@Composable
private fun quickTitle(item: QuickItem): String {
    if (item.titleText.isNotBlank()) return item.titleText
    val key = RepairRules.quickArea(item.area, item.titleKey)
    return if (key != null) areaTitle(key) else tr(R.string.mach_master_area_other)
}

@Composable
private fun areaTitle(key: String): String {
    val res = when (key) {
        "version" -> R.string.mach_master_area_version
        "boot" -> R.string.mach_master_area_boot
        "drivers" -> R.string.mach_master_area_drivers
        "services" -> R.string.mach_master_area_services
        "disk" -> R.string.mach_master_area_disk
        "smart" -> R.string.mach_master_area_smart
        "space" -> R.string.mach_master_area_space
        "memory" -> R.string.mach_master_area_memory
        "temperature" -> R.string.mach_master_area_temperature
        "load" -> R.string.mach_master_area_load
        "usb" -> R.string.mach_master_area_usb
        "gpu" -> R.string.mach_gpu
        "wifi" -> R.string.mach_master_area_wifi
        "network" -> R.string.mach_master_area_network
        "bluetooth" -> R.string.mach_master_area_bluetooth
        "audio" -> R.string.mach_master_area_audio
        "updates" -> R.string.mach_master_area_updates
        "battery" -> R.string.mach_master_area_battery
        "power" -> R.string.mach_master_area_power
        "startup" -> R.string.mach_master_area_startup
        "display" -> R.string.mach_master_area_display
        "quarantine" -> R.string.mach_master_area_quarantine
        "screen" -> R.string.mach_master_area_screen
        "ports" -> R.string.mach_master_area_ports
        "label" -> R.string.mach_master_area_tag
        "led" -> R.string.mach_master_area_led
        else -> R.string.mach_master_area_other
    }
    return tr(res)
}

@Composable
private fun quickAdvice(item: QuickItem, area: String): String {
    quickTodo(area, item.status)?.let { return tr(it) }
    if (item.adviceText.isNotBlank() && !item.adviceText.startsWith("repair_")) return item.adviceText
    val key = item.adviceKey.ifBlank { if (item.adviceText.startsWith("repair_")) item.adviceText else "" }
    if (key.isBlank()) return ""
    val parts = RepairRules.adviceKeyParts(key) ?: return tr(R.string.mach_master_advice_other)
    val res = when (parts.status) {
        "ok" -> R.string.mach_master_advice_ok
        "warn" -> R.string.mach_master_advice_warn
        "bad" -> R.string.mach_master_advice_bad
        "unknown" -> R.string.mach_master_advice_unknown
        else -> R.string.mach_master_advice_other
    }
    if (res == R.string.mach_master_advice_other) return tr(res)
    return tr(res, areaTitle(parts.area))
}

private enum class FactFmt {
    Number, Seconds, Uptime, Temperature, TempTenths, Percent, Load, Mhz, Mbps, Dbm,
    Mb, Gb, KbList, MbList, GbList, KbToMb, Bool, CountList, MapSum, TextList,
}

private data class FactDef(val label: Int, val fmt: FactFmt = FactFmt.Number)

private fun factDef(key: String): FactDef? = when (key) {
    "major" -> FactDef(R.string.mach_master_fact_major)
    "minor" -> FactDef(R.string.mach_master_fact_minor)
    "sdk" -> FactDef(R.string.mach_master_fact_sdk)
    "build" -> FactDef(R.string.mach_master_fact_build)
    "firmware_s" -> FactDef(R.string.mach_master_fact_firmware_s, FactFmt.Seconds)
    "loader_s" -> FactDef(R.string.mach_master_fact_loader_s, FactFmt.Seconds)
    "kernel_s" -> FactDef(R.string.mach_master_fact_kernel_s, FactFmt.Seconds)
    "initrd_s" -> FactDef(R.string.mach_master_fact_initrd_s, FactFmt.Seconds)
    "userspace_s" -> FactDef(R.string.mach_master_fact_userspace_s, FactFmt.Seconds)
    "boots" -> FactDef(R.string.mach_master_fact_boots)
    "journal_access" -> FactDef(R.string.mach_master_fact_journal_access, FactFmt.Bool)
    "boots_checked" -> FactDef(R.string.mach_master_fact_boots_checked)
    "boots_unknown" -> FactDef(R.string.mach_master_fact_boots_unknown)
    "no_framebuffer" -> FactDef(R.string.mach_master_fact_no_framebuffer)
    "unclean_ends" -> FactDef(R.string.mach_master_fact_unclean_ends)
    "suspect_hangs" -> FactDef(R.string.mach_master_fact_suspect_hangs)
    "errors" -> FactDef(R.string.mach_master_fact_errors)
    "warnings" -> FactDef(R.string.mach_master_fact_warnings)
    "failed" -> FactDef(R.string.mach_master_fact_failed)
    "disk_gb" -> FactDef(R.string.mach_master_fact_disk_gb, FactFmt.GbList)
    "healthy" -> FactDef(R.string.mach_master_fact_healthy, FactFmt.Bool)
    "used_pct" -> FactDef(R.string.mach_master_fact_used_pct, FactFmt.Percent)
    "largest_kb" -> FactDef(R.string.mach_master_fact_largest_kb, FactFmt.KbList)
    "free_pct" -> FactDef(R.string.mach_master_fact_free_pct, FactFmt.Percent)
    "total_mb" -> FactDef(R.string.mach_master_fact_total_mb, FactFmt.Mb)
    "temp_c" -> FactDef(R.string.mach_master_fact_temp_c, FactFmt.Temperature)
    "load_1m" -> FactDef(R.string.mach_master_fact_load_1m, FactFmt.Load)
    "controllers" -> FactDef(R.string.mach_master_fact_controllers)
    "tree" -> FactDef(R.string.mach_master_fact_tree, FactFmt.CountList)
    "adapters" -> FactDef(R.string.mach_master_fact_adapters)
    "drivers" -> FactDef(R.string.mach_master_fact_drivers, FactFmt.TextList)
    "channel" -> FactDef(R.string.mach_master_fact_channel)
    "signal_pct" -> FactDef(R.string.mach_master_fact_signal_pct, FactFmt.Percent)
    "mhz" -> FactDef(R.string.mach_master_fact_mhz, FactFmt.Mhz)
    "mbps" -> FactDef(R.string.mach_master_fact_mbps, FactFmt.Mbps)
    "channels" -> FactDef(R.string.mach_master_fact_channels, FactFmt.MapSum)
    "links_up" -> FactDef(R.string.mach_master_fact_links_up)
    "enabled" -> FactDef(R.string.mach_master_fact_enabled, FactFmt.Bool)
    "devices" -> FactDef(R.string.mach_master_fact_devices)
    "sinks" -> FactDef(R.string.mach_master_fact_sinks)
    "muted" -> FactDef(R.string.mach_master_fact_muted)
    "updates" -> FactDef(R.string.mach_master_fact_updates)
    "charge_pct" -> FactDef(R.string.mach_master_fact_charge_pct, FactFmt.Percent)
    "health" -> FactDef(R.string.mach_master_fact_health)
    "temp_tenths" -> FactDef(R.string.mach_master_fact_temp_tenths, FactFmt.TempTenths)
    "brightness" -> FactDef(R.string.mach_master_fact_brightness)
    "entries" -> FactDef(R.string.mach_master_fact_entries)
    "balanced" -> FactDef(R.string.mach_master_fact_balanced, FactFmt.Bool)
    "wakelocks" -> FactDef(R.string.mach_master_fact_wakelocks)
    "monitors" -> FactDef(R.string.mach_master_fact_monitors)
    "width" -> FactDef(R.string.mach_master_fact_width)
    "height" -> FactDef(R.string.mach_master_fact_height)
    "connected" -> FactDef(R.string.mach_master_fact_connected, FactFmt.Bool)
    "timeout" -> FactDef(R.string.mach_master_fact_timeout, FactFmt.Bool)
    "invalid_output" -> FactDef(R.string.mach_master_fact_invalid_output, FactFmt.Bool)
    "uptime_s" -> FactDef(R.string.mach_master_fact_uptime_s, FactFmt.Uptime)
    "swap_kb" -> FactDef(R.string.mach_master_fact_swap_kb, FactFmt.KbToMb)
    "free_swap_kb" -> FactDef(R.string.mach_master_fact_free_swap_kb, FactFmt.KbToMb)
    "cores" -> FactDef(R.string.mach_master_fact_cores)
    "synchronized" -> FactDef(R.string.mach_master_fact_synchronized, FactFmt.Bool)
    "keyboards" -> FactDef(R.string.mach_master_fact_keyboards)
    "pointers" -> FactDef(R.string.mach_master_fact_pointers)
    "temp_mb" -> FactDef(R.string.mach_master_fact_temp_mb, FactFmt.Mb)
    "unhealthy" -> FactDef(R.string.mach_master_fact_unhealthy)
    "wear_pct" -> FactDef(R.string.mach_master_fact_wear_pct, FactFmt.Percent)
    "devices_per_controller" -> FactDef(R.string.mach_master_fact_devices_per_controller, FactFmt.TextList)
    "cpu_pct" -> FactDef(R.string.mach_master_fact_cpu_pct, FactFmt.Percent)
    "offline" -> FactDef(R.string.mach_master_fact_offline)
    "app_mb" -> FactDef(R.string.mach_master_fact_app_mb, FactFmt.MbList)
    "cache_mb" -> FactDef(R.string.mach_master_fact_cache_mb, FactFmt.MbList)
    "severity" -> FactDef(R.string.mach_master_fact_severity)
    "rssi" -> FactDef(R.string.mach_master_fact_rssi, FactFmt.Dbm)
    "year" -> FactDef(R.string.mach_master_fact_year)
    "month" -> FactDef(R.string.mach_master_fact_month)
    else -> null
}

private fun numberValue(v: Any?): Double? = when (v) {
    is Boolean -> if (v) 1.0 else 0.0
    is Number -> v.toDouble()
    is String -> v.trim().replace(',', '.').toDoubleOrNull()
    else -> null
}

private fun truthy(v: Any?): Boolean = when (v) {
    is Boolean -> v
    is Number -> v.toDouble() != 0.0
    is String -> v.trim().lowercase() in setOf("true", "1", "yes", "ok", "on")
    else -> false
}

private fun decimalNumber(value: Double, digits: Int, locale: Locale, grouping: Boolean = true): String {
    val base = if (grouping) "#,##0" else "0"
    val pattern = base + if (digits > 0) "." + "0".repeat(digits) else ""
    return DecimalFormat(pattern, DecimalFormatSymbols(locale)).format(value)
}

private fun flexibleNumber(value: Double, locale: Locale, digits: Int = 2, grouping: Boolean = true): String {
    val base = if (grouping) "#,##0" else "0"
    val pattern = base + if (digits > 0) "." + "#".repeat(digits) else ""
    return DecimalFormat(pattern, DecimalFormatSymbols(locale)).format(value)
}

private fun listValues(v: Any?): List<Any?> = when (v) {
    is List<*> -> v
    is Array<*> -> v.toList()
    else -> emptyList()
}

@Composable
private fun quickFact(rawKey: String, rawValue: Any?): String {
    val key = RepairRules.normalizeFactKey(rawKey)
    val def = factDef(key)
    val locale = LocalAppLanguage.current.locale
    if (def == null) {
        val shown = when (rawValue) {
            null -> "—"
            is Boolean -> boolText(rawValue)
            is Map<*, *> -> rawValue.size.toString()
            is Collection<*> -> rawValue.size.toString()
            else -> rawValue.toString()
        }
        return tr(R.string.mach_master_fact_other) + ": " + shown
    }
    val number = numberValue(rawValue)
    val shown = when (def.fmt) {
        FactFmt.Number -> number?.let { flexibleNumber(it, locale) } ?: rawValue?.toString().orEmpty()
        FactFmt.Seconds -> number?.let { decimalNumber(it, 1, locale, grouping = false) + " " + tr(R.string.mach_master_unit_seconds) } ?: rawValue?.toString().orEmpty()
        FactFmt.Uptime -> number?.let { val s = it.toLong(); when {
            s >= 86400 -> tr(R.string.mach_duration_days_hours, (s / 86400).toInt(), ((s % 86400) / 3600).toInt())
            s >= 3600 -> tr(R.string.mach_duration_hours_minutes, (s / 3600).toInt(), ((s % 3600) / 60).toInt())
            else -> tr(R.string.mach_duration_minutes, (s / 60).toInt()) } } ?: rawValue?.toString().orEmpty()
        FactFmt.Temperature -> number?.let { tr(R.string.mach_temp_celsius, decimalNumber(it, 1, locale, grouping = false)) } ?: rawValue?.toString().orEmpty()
        FactFmt.TempTenths -> number?.let { tr(R.string.mach_temp_celsius, decimalNumber(it / 10.0, 1, locale, grouping = false)) } ?: rawValue?.toString().orEmpty()
        FactFmt.Percent -> number?.let { tr(R.string.mach_percent_value, flexibleNumber(it, locale, 1, grouping = false)) } ?: rawValue?.toString().orEmpty()
        FactFmt.Load -> number?.let { decimalNumber(it, 2, locale, grouping = false) } ?: rawValue?.toString().orEmpty()
        FactFmt.Mhz -> number?.let { tr(R.string.mach_clock_mhz, it.roundToInt()) } ?: rawValue?.toString().orEmpty()
        FactFmt.Mbps -> number?.let { flexibleNumber(it, locale, 1) + " " + tr(R.string.mach_master_unit_mbps) } ?: rawValue?.toString().orEmpty()
        FactFmt.Dbm -> number?.let { decimalNumber(it, 0, locale, grouping = false) + " " + tr(R.string.mach_master_unit_dbm) } ?: rawValue?.toString().orEmpty()
        FactFmt.Mb -> number?.let { tr(R.string.file_size_mb, flexibleNumber(it, locale, 1)) } ?: rawValue?.toString().orEmpty()
        FactFmt.Gb -> number?.let { tr(R.string.file_size_gb, flexibleNumber(it, locale, 1)) } ?: rawValue?.toString().orEmpty()
        FactFmt.KbToMb -> number?.let { tr(R.string.file_size_mb, flexibleNumber(it / 1024.0, locale, 1)) } ?: rawValue?.toString().orEmpty()
        FactFmt.Bool -> boolText(truthy(rawValue))
        FactFmt.CountList -> listValues(rawValue).size.toString()
        FactFmt.MapSum -> {
            if (rawValue is Map<*, *>) {
                var sum = 0.0
                for (value in rawValue.values) numberValue(value)?.let { sum += it }
                flexibleNumber(sum, locale, 1)
            } else if (rawValue is Collection<*>) rawValue.size.toString()
            else number?.let { flexibleNumber(it, locale, 1) } ?: rawValue?.toString().orEmpty()
        }
        FactFmt.TextList -> {
            val parts = ArrayList<String>()
            for (item in listValues(rawValue)) if (item != null) parts += item.toString()
            if (parts.isNotEmpty()) parts.joinToString(", ") else rawValue?.toString().orEmpty()
        }
        FactFmt.KbList -> {
            val parts = ArrayList<String>()
            for (item in listValues(rawValue)) {
                val n = numberValue(item) ?: continue
                parts += tr(R.string.file_size_kb, flexibleNumber(n, locale, 0))
            }
            parts.joinToString(", ")
        }
        FactFmt.MbList -> {
            val parts = ArrayList<String>()
            for (item in listValues(rawValue)) {
                val n = numberValue(item) ?: continue
                parts += tr(R.string.file_size_mb, flexibleNumber(n, locale, 0))
            }
            parts.joinToString(", ")
        }
        FactFmt.GbList -> {
            val parts = ArrayList<String>()
            for (item in listValues(rawValue)) {
                val n = numberValue(item) ?: continue
                parts += tr(R.string.file_size_gb, flexibleNumber(n, locale, 1))
            }
            parts.joinToString(", ")
        }
    }
    return tr(def.label) + ": " + shown
}

@Composable
private fun boolText(value: Boolean): String = if (value) tr(R.string.mach_master_value_yes) else tr(R.string.common_action_no)

@Composable
private fun CodeError(code: String) {
    val p = LocalPalette.current
    Txt(RepairEngine.errorTextCode(code), 13, p.bad)
}

@Composable
private fun StateBadge(state: RepairState) {
    val p = LocalPalette.current
    val color = when (state) {
        RepairState.Done -> p.ok
        RepairState.Failed -> p.bad
        RepairState.RolledBack -> p.warn
        RepairState.PlanReady, RepairState.WaitingConsent, RepairState.NeedPhoto -> p.warn
        RepairState.Diagnosing, RepairState.Fixing, RepairState.Verifying -> p.info
        RepairState.Unknown -> p.muted
    }
    Badge(stateLabel(state), color)
}

@Composable
private fun stateLabel(state: RepairState): String = tr(when (state) {
    RepairState.Diagnosing -> R.string.mach_master_state_diagnosing
    RepairState.NeedPhoto -> R.string.mach_master_state_need_photo
    RepairState.PlanReady -> R.string.mach_master_state_plan_ready
    RepairState.WaitingConsent -> R.string.mach_master_state_waiting_consent
    RepairState.Fixing -> R.string.mach_master_state_fixing
    RepairState.Verifying -> R.string.mach_master_state_verifying
    RepairState.Done -> R.string.mach_master_state_done
    RepairState.Failed -> R.string.mach_master_state_failed
    RepairState.RolledBack -> R.string.mach_master_state_rolled_back
    RepairState.Unknown -> R.string.mach_master_state_unknown
})

// ---------------------------------------------------------------- New case and photos

@Composable
private fun NewCaseView(device: Device?, onBack: () -> Unit, onStarted: (String) -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val p = LocalPalette.current
    var text by rememberSaveable { mutableStateOf("") }
    var photo by remember { mutableStateOf<RepairPhoto.Draft?>(null) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val examples = listOf(
        R.string.mach_master_example_slow,
        R.string.mach_master_example_wifi,
        R.string.mach_master_example_sound,
        R.string.mach_master_example_battery,
    )
    val emptyError = tr(R.string.mach_master_error_empty)
    Panel {
        Heading(tr(R.string.mach_master_new_title), 18)
        if (RepairStore.serverId == null) {
            Txt(tr(R.string.mach_master_server_not_found), 13, p.bad)
        }
        Field(text, { text = it }, tr(R.string.mach_master_field_problem), singleLine = false,
            hint = tr(R.string.mach_master_hint_problem))
        Caption(tr(R.string.mach_master_examples))
        Tabs {
            examples.forEach { res ->
                val label = tr(res)
                Action(label, enabled = !busy) { text = label }
            }
        }
        Txt(tr(R.string.mach_master_photo_add), 14, bold = true)
        RepairPhotoPicker(photo, { photo = it }, enabled = !busy)
        val recipient = photoRecipient(photo)
        error?.let { Txt(it, 13, p.bad) }
        Tabs {
            Action(if (busy) tr(R.string.mach_state_checking) else tr(R.string.mach_master_action_start),
                kind = Kind.Primary, enabled = !busy && (photo == null || recipient != null) && text.isNotBlank() && device != null && RepairStore.serverId != null) {
                val srvId = RepairStore.serverId ?: return@Action
                val dev = device ?: return@Action
                if (text.isBlank()) { error = emptyError; return@Action }
                scope.launch {
                    busy = true
                    error = null
                    try {
                        val target = RepairEngine.targetFor(context, srvId, dev)
                        val caseId = RepairEngine.caseNew(context, srvId, target, text.trim(), L10n.current().code)
                        val draft = photo
                        if (draft == null) RepairEngine.caseRun(context, srvId, caseId)
                        else RepairEngine.casePhoto(context, srvId, caseId, draft.name, "image/jpeg",
                            draft.base64, checkNotNull(recipient))
                        onStarted(caseId)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Throwable) {
                        error = RepairEngine.errorText(e)
                    } finally {
                        busy = false
                    }
                }
            }
            Action(tr(R.string.common_action_back), enabled = !busy) { onBack() }
        }
    }
}

@Composable
private fun photoRecipient(photo: RepairPhoto.Draft?): String? {
    val context = LocalContext.current
    val server = RepairStore.serverId
    var model by remember(photo, server) { mutableStateOf<String?>(null) }
    var error by remember(photo, server) { mutableStateOf<String?>(null) }
    LaunchedEffect(photo, server) {
        if (photo != null && server != null) {
            try {
                model = RepairEngine.settingsGet(context, server).model.also { check(it.isNotBlank()) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                error = RepairEngine.errorText(e)
            }
        }
    }
    if (photo != null) {
        Caption(error ?: model?.let { tr(R.string.mach_master_photo_model, it) }
            ?: tr(R.string.mach_state_checking))
    }
    return model
}

@Composable
private fun RepairPhotoPicker(photo: RepairPhoto.Draft?, onPhoto: (RepairPhoto.Draft?) -> Unit, enabled: Boolean) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val p = LocalPalette.current
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var pendingUri by remember { mutableStateOf<Uri?>(null) }
    var pendingName by remember { mutableStateOf("photo.jpg") }
    var pendingFile by remember { mutableStateOf<File?>(null) }

    fun prepare(uri: Uri?, name: String, tempFile: File?) {
        if (uri == null) {
            runCatching { tempFile?.delete() }
            return
        }
        busy = true
        error = null
        scope.launch {
            try {
                val draft = RepairPhoto.prepare(context, uri, name)
                onPhoto(draft)
            } catch (e: CancellationException) {
                throw e
            } catch (e: RepairPhoto.TooBig) {
                error = L10n.str(R.string.mach_master_error_photo_too_large)
            } catch (_: Throwable) {
                error = L10n.str(R.string.mach_master_photo_failed)
            } finally {
                busy = false
                // the phone keeps no copy of the photo outside the case: the camera file is removed after reading
                runCatching { tempFile?.delete() }
            }
        }
    }

    val take = rememberLauncherForActivityResult(ActivityResultContracts.TakePicture()) { ok ->
        val uri = pendingUri
        val name = pendingName
        val file = pendingFile
        pendingUri = null
        pendingFile = null
        if (ok) prepare(uri, name, file) else runCatching { file?.delete() }
    }
    val gallery = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        prepare(uri, uri?.lastPathSegment?.substringAfterLast('/')?.take(60) ?: "photo.jpg", null)
    }

    if (photo != null) {
        Image(photo.bitmap.asImageBitmap(), contentDescription = tr(R.string.mach_master_photo_title),
            modifier = Modifier.fillMaxWidth().height(190.dp).clip(RoundedCornerShape(14.dp)),
            contentScale = ContentScale.Crop)
        Txt(tr(R.string.mach_master_photo_warning), 13, p.warn)
        Action(tr(R.string.mach_master_photo_cancel), enabled = enabled && !busy) { onPhoto(null) }
    } else {
        Tabs {
            Action(tr(R.string.mach_master_photo_camera), enabled = enabled && !busy) {
                val file = RepairPhoto.newCameraFile(context)
                val uri = RepairPhoto.uri(context, file)
                pendingUri = uri
                pendingName = file.name
                pendingFile = file
                take.launch(uri)
            }
            Action(tr(R.string.mach_master_photo_gallery), enabled = enabled && !busy) { gallery.launch("image/*") }
        }
    }
    if (busy) Caption(tr(R.string.mach_master_photo_compressing))
    error?.let { Txt(it, 13, p.bad) }
}

// ---------------------------------------------------------------- Problem catalog and manual checks

@Composable
private fun classLabel(cls: String): String = tr(when (cls.lowercase()) {
    "android" -> R.string.mach_master_class_android
    "wireless" -> R.string.mach_master_class_wireless
    "peripheral" -> R.string.mach_master_class_peripheral
    else -> R.string.mach_master_class_pc
})

@Composable
private fun areaLabel(area: String): String = tr(when (area.lowercase()) {
    "software" -> R.string.mach_master_area_software
    else -> R.string.mach_master_area_hardware
})

@Composable
private fun levelLabel(level: String): String = tr(when (level.lowercase()) {
    "medium" -> R.string.mach_master_level_medium
    "complex" -> R.string.mach_master_level_complex
    else -> R.string.mach_master_level_simple
})

@Composable
private fun levelHint(level: String): String = tr(when (level.lowercase()) {
    "medium" -> R.string.mach_master_level_medium_hint
    "complex" -> R.string.mach_master_level_complex_hint
    else -> R.string.mach_master_level_simple_hint
})

@Composable
private fun CatalogView(device: Device?, onBack: () -> Unit, onStarted: (String) -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val p = LocalPalette.current
    val lang = LocalAppLanguage.current.code
    val srv = RepairStore.serverId
    var cls by rememberSaveable(device?.id) { mutableStateOf(RepairRules.catalogClass(device?.os.orEmpty())) }
    var area by rememberSaveable { mutableStateOf("hardware") }
    var level by rememberSaveable { mutableStateOf("simple") }
    var query by rememberSaveable { mutableStateOf("") }
    var items by remember { mutableStateOf<List<CatalogProblem>>(emptyList()) }
    var found by remember { mutableStateOf<List<CatalogProblem>?>(null) }
    var searching by remember { mutableStateOf(false) }
    var loading by remember { mutableStateOf(false) }
    var loadCode by remember { mutableStateOf<String?>(null) }
    var selected by remember { mutableStateOf<Map<String, CatalogProblem>>(emptyMap()) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var reloadKey by remember { mutableIntStateOf(0) }

    LaunchedEffect(srv, cls, area, level, lang, reloadKey) {
        val id = srv ?: return@LaunchedEffect
        loading = true
        loadCode = null
        found = null
        try {
            items = RepairEngine.catalogList(context, id, cls, area, level, lang)
            loadCode = null
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            items = emptyList()
            loadCode = RepairEngine.errorCode(e)
        } finally {
            loading = false
        }
    }

    val local = remember(items, query) { RepairRules.filterCatalog(items, query) }
    val shown = found ?: local

    fun runSearch() {
        val text = query.trim()
        if (text.isBlank()) { found = null; return }
        val id = srv ?: return
        if (searching) return
        searching = true
        scope.launch {
            try {
                // the engine searches by words and with the model; results stay inside the chosen class
                val result = RepairEngine.catalogSearch(context, id, text, lang)
                found = result.filter { it.cls.isBlank() || it.cls == cls }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Throwable) {
                // no engine search: the words are still matched in the loaded list
                found = null
            } finally {
                searching = false
            }
        }
    }

    Panel {
        Heading(tr(R.string.mach_master_catalog_title), 18)
        Txt(tr(R.string.mach_master_class_label), 14, bold = true)
        val classes = RepairRules.CATALOG_CLASSES
        val clsIndex = classes.indexOf(cls).coerceAtLeast(0)
        Dropdown(
            value = classLabel(classes[clsIndex]),
            items = classes.mapIndexed { i, c -> DropdownItem(classLabel(c), i == clsIndex) },
            onSelect = { i -> classes.getOrNull(i)?.let { cls = it; found = null } },
            label = tr(R.string.mach_master_class_label),
        )
        Txt(tr(R.string.mach_master_area_label), 14, bold = true)
        Tabs {
            RepairRules.CATALOG_AREAS.forEach { a ->
                val label = areaLabel(a)
                Action(label, selected = area == a) { area = a; found = null }
            }
        }
        Txt(tr(R.string.mach_master_level_label), 14, bold = true)
        Tabs {
            RepairRules.CATALOG_LEVELS.forEach { l ->
                val label = levelLabel(l)
                Action(label, selected = level == l) { level = l; found = null }
            }
        }
        Caption(levelHint(level))
        Field(query, { query = it; found = null }, tr(R.string.mach_master_catalog_search), singleLine = true)
        Tabs {
            val searchLabel = if (searching) tr(R.string.mach_state_checking) else tr(R.string.mach_master_catalog_search_action)
            Action(searchLabel, enabled = !searching && srv != null) { runSearch() }
        }
        loadCode?.let { code ->
            CodeError(code)
            Action(tr(R.string.common_action_retry)) { reloadKey++ }
        }
        if (loading) Caption(tr(R.string.mach_master_loading))
        else if (shown.isEmpty()) Caption(tr(R.string.mach_master_catalog_empty))
        else Column(Modifier.fillMaxWidth().heightIn(max = 420.dp).verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(8.dp)) {
            shown.forEach { problem ->
                CatalogProblemRow(problem, selected.containsKey(problem.id), enabled = !busy) {
                    selected = if (selected.containsKey(problem.id)) selected - problem.id
                    else selected + (problem.id to problem)
                }
            }
        }
        val chosen = selected.values.toList()
        val checks = RepairRules.catalogChecks(chosen)
        Caption(tr(R.string.mach_master_catalog_selected_problems, chosen.size))
        Caption(tr(R.string.mach_master_catalog_checks, checks.size))
        Caption(tr(if (RepairRules.checksTakeTime(checks)) R.string.mach_master_catalog_takes_time else R.string.mach_master_catalog_no_time))
        error?.let { Txt(it, 13, p.bad) }
        Tabs {
            val startLabel = if (busy) tr(R.string.mach_state_checking) else tr(R.string.mach_master_action_start)
            Action(startLabel, kind = Kind.Primary, enabled = !busy && chosen.isNotEmpty() && device != null && srv != null) {
                if (busy) return@Action
                val dev = device ?: return@Action
                val server = srv ?: return@Action
                val problems = chosen.map { it.id }
                scope.launch {
                    busy = true
                    error = null
                    try {
                        val target = RepairEngine.targetFor(context, server, dev)
                        val caseId = RepairEngine.caseNew(context, server, target, "", lang, problems = problems)
                        RepairEngine.caseRun(context, server, caseId)
                        onStarted(caseId)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Throwable) {
                        error = RepairEngine.errorText(e)
                    } finally {
                        busy = false
                    }
                }
            }
            Action(tr(R.string.common_action_back), enabled = !busy) { onBack() }
        }
    }
}

@Composable
private fun CatalogProblemRow(problem: CatalogProblem, checked: Boolean, enabled: Boolean, onToggle: () -> Unit) {
    val p = LocalPalette.current
    val photoHint = tr(R.string.mach_master_catalog_photo)
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.raised)
        .border(1.dp, p.line, RoundedCornerShape(14.dp))
        .clickable(enabled = enabled, role = Role.Checkbox, onClick = onToggle)
        .padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            CheckBox(checked)
            Spacer(Modifier.width(10.dp))
            Txt(problem.title.ifBlank { problem.id }, 14, bold = true, modifier = Modifier.weight(1f))
        }
        if (problem.symptoms.isNotEmpty()) Caption(problem.symptoms.joinToString(", "))
        if (problem.photo) Caption(photoHint)
    }
}

@Composable
private fun ManualChecksView(device: Device?, onBack: () -> Unit, onStarted: (String) -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val p = LocalPalette.current
    val lang = LocalAppLanguage.current.code
    val srv = RepairStore.serverId
    var skills by remember { mutableStateOf<List<SkillInfo>>(emptyList()) }
    var platform by remember { mutableStateOf(RepairRules.platformKind(RepairRules.targetKind(device?.os.orEmpty()))) }
    var loading by remember { mutableStateOf(false) }
    var loadCode by remember { mutableStateOf<String?>(null) }
    var query by rememberSaveable { mutableStateOf("") }
    var selected by remember { mutableStateOf<Set<String>>(emptySet()) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var reloadKey by remember { mutableIntStateOf(0) }
    val expanded = remember { mutableStateMapOf<String, Boolean>() }

    LaunchedEffect(srv, device?.id, reloadKey, lang) {
        val id = srv ?: return@LaunchedEffect
        loading = true
        loadCode = null
        try {
            skills = RepairEngine.skillsList(context, id, lang)
            if (device != null) {
                val target = RepairEngine.targetFor(context, id, device)
                val kind = RepairEngine.targetKind(context, id, target).ifBlank { RepairRules.targetKind(device.os) }
                platform = RepairRules.platformKind(kind)
            }
            loadCode = null
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            skills = emptyList()
            loadCode = RepairEngine.errorCode(e)
        } finally {
            loading = false
        }
    }

    val probes = remember(skills, platform) { RepairRules.manualChecks(skills, platform) }
    val shown = remember(probes, query) { RepairRules.filterSkills(probes, query) }
    val groups = remember(shown) {
        val known = listOf("version", "boot", "drivers", "services", "disk", "smart", "space", "memory",
            "temperature", "load", "usb", "gpu", "wifi", "network", "bluetooth", "audio", "updates",
            "battery", "power", "startup", "display", "quarantine", "screen", "ports", "label", "led")
        val byArea = shown.groupBy { it.area.trim().lowercase().ifBlank { "other" } }
        val keys = known.filter { byArea.containsKey(it) } + byArea.keys.filter { it !in known }.sorted()
        keys.map { it to byArea.getValue(it) }
    }

    Panel {
        Heading(tr(R.string.mach_master_manual_title), 18)
        Caption(tr(R.string.mach_master_manual_hint))
        Field(query, { query = it }, tr(R.string.mach_master_manual_search), singleLine = true)
        loadCode?.let { code ->
            CodeError(code)
            Action(tr(R.string.common_action_retry)) { reloadKey++ }
        }
        if (loading) Caption(tr(R.string.mach_master_loading))
        else if (probes.isEmpty()) Caption(tr(R.string.mach_master_manual_empty))
        else if (shown.isEmpty()) Caption(tr(R.string.mach_master_catalog_empty))
        else Column(Modifier.fillMaxWidth().heightIn(max = 420.dp).verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(6.dp)) {
            groups.forEach { (areaKey, items) ->
                val open = expanded[areaKey] ?: query.isNotBlank()
                Collapse(
                    title = areaTitle(areaKey),
                    summary = tr(R.string.mach_master_manual_group_count, items.size),
                    open = open,
                    onToggle = { expanded[areaKey] = !open },
                )
                if (open) items.forEach { skill ->
                    ManualCheckRow(skill, selected.contains(skill.id), enabled = !busy) {
                        selected = if (selected.contains(skill.id)) selected - skill.id else selected + skill.id
                    }
                }
            }
        }
        val chosen = probes.filter { selected.contains(it.id) }.map { it.id }
        Caption(tr(R.string.mach_master_manual_selected, chosen.size))
        Caption(tr(if (RepairRules.checksTakeTime(chosen)) R.string.mach_master_catalog_takes_time else R.string.mach_master_catalog_no_time))
        error?.let { Txt(it, 13, p.bad) }
        Tabs {
            val startLabel = if (busy) tr(R.string.mach_state_checking) else tr(R.string.mach_master_action_start)
            Action(startLabel, kind = Kind.Primary, enabled = !busy && chosen.isNotEmpty() && device != null && srv != null) {
                if (busy) return@Action
                val dev = device ?: return@Action
                val server = srv ?: return@Action
                val checks = chosen
                scope.launch {
                    busy = true
                    error = null
                    try {
                        val target = RepairEngine.targetFor(context, server, dev)
                        val caseId = RepairEngine.caseNew(context, server, target, "", lang, checks = checks)
                        RepairEngine.caseRun(context, server, caseId)
                        onStarted(caseId)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Throwable) {
                        error = RepairEngine.errorText(e)
                    } finally {
                        busy = false
                    }
                }
            }
            Action(tr(R.string.common_action_back), enabled = !busy) { onBack() }
        }
    }
}

@Composable
private fun ManualCheckRow(skill: SkillInfo, checked: Boolean, enabled: Boolean, onToggle: () -> Unit) {
    val p = LocalPalette.current
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.raised)
        .border(1.dp, p.line, RoundedCornerShape(14.dp))
        .clickable(enabled = enabled, role = Role.Checkbox, onClick = onToggle)
        .padding(12.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            CheckBox(checked)
            Spacer(Modifier.width(10.dp))
            Txt(RepairRules.skillName(skill.id, skill.name), 14, bold = true, modifier = Modifier.weight(1f))
        }
    }
}

// ---------------------------------------------------------------- Case view

@Composable
private fun CaseView(caseId: String, status: CaseStatus?, loadCode: String?, onChanged: () -> Unit, onBack: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val p = LocalPalette.current
    var actionBusy by remember { mutableStateOf(false) }
    var actionError by remember { mutableStateOf<String?>(null) }
    var photo by remember { mutableStateOf<RepairPhoto.Draft?>(null) }
    var selected by remember { mutableStateOf<Set<String>>(emptySet()) }
    var noRollbackOk by remember { mutableStateOf(false) }
    val steps = status?.plan?.steps.orEmpty()
    val stepIds = steps.map { it.id }

    LaunchedEffect(stepIds) {
        selected = stepIds.toSet()
        noRollbackOk = false
    }

    fun act(block: suspend (String) -> Unit) {
        val srv = RepairStore.serverId ?: return
        scope.launch {
            actionBusy = true
            actionError = null
            try {
                block(srv)
                onChanged()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                actionError = RepairEngine.errorText(e)
            } finally {
                actionBusy = false
            }
        }
    }

    Panel {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Heading(tr(R.string.mach_master_case_title), 18)
            Spacer(Modifier.width(10.dp))
            if (status != null) StateBadge(status.state)
        }
        Ltr { Caption(caseId) }
        status?.progress?.let {
            Meter(it / 100f)
            Caption(tr(R.string.mach_master_progress, it.toString()))
        }
        loadCode?.let { CodeError(it) }
        actionError?.let { Txt(it, 13, p.bad) }
        if (status == null && loadCode == null) Caption(tr(R.string.mach_master_loading))

        if (status != null) {
            status.report.takeIf { it.isNotEmpty() }?.let { list ->
                Txt(tr(R.string.mach_master_report), 15, bold = true)
                list.forEach { ReportCard(it) }
            } ?: run {
                Txt(tr(R.string.mach_master_report), 15, bold = true)
                Caption(tr(R.string.mach_master_report_empty))
            }

            val request = status.photoRequest
            if (request != null || status.state == RepairState.NeedPhoto) {
                Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.raised)
                    .border(1.dp, p.line, RoundedCornerShape(14.dp)).padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Txt(tr(R.string.mach_master_photo_request), 15, bold = true)
                    if (request != null) {
                        if (request.what.isNotBlank()) Txt(request.what, 14)
                        if (request.why.isNotBlank()) Caption(request.why)
                    }
                    RepairPhotoPicker(photo, { photo = it }, enabled = !actionBusy)
                    if (photo != null) {
                        val recipient = photoRecipient(photo)
                        Action(tr(R.string.mach_master_photo_send), Modifier.fillMaxWidth(), kind = Kind.Primary,
                            enabled = !actionBusy && recipient != null) {
                            val draft = photo ?: return@Action
                            act { srv ->
                                RepairEngine.casePhoto(context, srv, caseId, draft.name, "image/jpeg", draft.base64, checkNotNull(recipient))
                                photo = null
                            }
                        }
                    }
                }
            }

            if (steps.isNotEmpty()) {
                Txt(tr(R.string.mach_master_plan), 15, bold = true)
                if (status.plan.estimated.isNotBlank()) Caption(tr(R.string.mach_master_plan_estimated, status.plan.estimated))
                steps.forEach { step ->
                    PlanStepRow(step, step.id in selected, enabled = !actionBusy) {
                        selected = if (step.id in selected) selected - step.id else selected + step.id
                    }
                }
                if (RepairRules.canConsent(status.state)) {
                    val hasNoRollback = RepairRules.stepsWithoutRollback(steps).isNotEmpty()
                    if (hasNoRollback) {
                        CheckRow(noRollbackOk, tr(R.string.mach_master_consent_no_rollback)) { noRollbackOk = !noRollbackOk }
                    }
                    Caption(tr(R.string.mach_master_consent_hint))
                    Action(tr(R.string.mach_master_consent_confirm), Modifier.fillMaxWidth(), kind = Kind.Primary,
                        enabled = !actionBusy && RepairRules.consentAllowed(selected, steps, noRollbackOk)) {
                        val chosen = selected.toList()
                        act { srv -> RepairEngine.caseConsent(context, srv, caseId, chosen, noRollbackOk) }
                    }
                }
            }

            status.result?.let { result ->
                Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.console)
                    .border(1.dp, p.line, RoundedCornerShape(14.dp)).padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Txt(tr(R.string.mach_master_result), 15, bold = true)
                    Txt(result, 14)
                }
            }

            Tabs {
                if (RepairRules.canStop(status.state)) {
                    Action(tr(R.string.mach_master_action_stop_case), kind = Kind.Danger, enabled = !actionBusy) {
                        act { srv -> RepairEngine.caseCancel(context, srv, caseId) }
                    }
                }
                if (RepairRules.canRollback(status.state)) {
                    Action(tr(R.string.mach_master_action_rollback), kind = Kind.Danger, enabled = !actionBusy) {
                        act { srv -> RepairEngine.caseRollback(context, srv, caseId) }
                    }
                }
            }
        }
        Action(tr(R.string.common_action_back), Modifier.fillMaxWidth(), enabled = !actionBusy) { onBack() }
    }
}

@Composable
private fun ReportCard(entry: ReportEntry) {
    val p = LocalPalette.current
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.raised)
        .border(1.dp, p.line, RoundedCornerShape(14.dp)).padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp)) {
        if (entry.title.isNotBlank()) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Txt(entry.title, 14, bold = true, modifier = Modifier.weight(1f))
                if (entry.status.isNotBlank()) {
                    val color = when (entry.status.lowercase()) {
                        "ok" -> p.ok; "warn" -> p.warn; "bad" -> p.bad; else -> p.muted
                    }
                    Badge(entry.status, color)
                }
            }
        }
        if (entry.text.isNotBlank()) Txt(entry.text, 14)
        entry.facts.forEach { (k, v) -> Ltr { Caption(k + ": " + v) } }
        if (entry.advice.isNotBlank()) Caption(tr(R.string.mach_master_advice) + ": " + entry.advice)
    }
}

@Composable
private fun PlanStepRow(step: PlanStep, checked: Boolean, enabled: Boolean, onToggle: () -> Unit) {
    val p = LocalPalette.current
    val riskColor = when (step.risk) {
        "high" -> p.bad; "medium" -> p.warn; else -> p.ok
    }
    val riskLabel = tr(when (step.risk) {
        "high" -> R.string.mach_master_risk_high
        "medium" -> R.string.mach_master_risk_medium
        else -> R.string.mach_master_risk_low
    })
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.raised)
        .border(1.dp, p.line, RoundedCornerShape(14.dp))
        .clickable(enabled = enabled, role = Role.Checkbox, onClick = onToggle)
        .padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            CheckBox(checked)
            Spacer(Modifier.width(10.dp))
            Txt(step.title.ifBlank { step.id }, 14, bold = true, modifier = Modifier.weight(1f))
            Spacer(Modifier.width(6.dp))
            Badge(riskLabel, riskColor)
        }
        if (step.why.isNotBlank()) Caption(step.why)
        if (step.changes.isNotEmpty()) {
            Caption(tr(R.string.mach_master_plan_changes))
            step.changes.forEach { Txt("• " + it, 13, p.muted) }
        }
        Caption(tr(R.string.mach_master_plan_rollback))
        if (RepairRules.hasRollback(step)) Txt(step.rollback.orEmpty(), 13)
        else Txt(tr(R.string.mach_master_plan_no_rollback), 13, p.bad, bold = true)
        if (step.needs.isNotEmpty()) {
            val needs = step.needs.map { needLabel(it) }.joinToString(", ")
            Caption(tr(R.string.mach_master_plan_needs) + ": " + needs)
        }
    }
}

@Composable
private fun needLabel(need: String): String = when (need.lowercase()) {
    "admin" -> tr(R.string.mach_master_need_admin)
    "reboot", "restart" -> tr(R.string.mach_master_need_reboot)
    "network", "net" -> tr(R.string.mach_master_need_network)
    else -> RepairRules.humanizeKey(need)
}

@Composable
private fun CheckBox(checked: Boolean) {
    val p = LocalPalette.current
    Box(Modifier.size(24.dp).clip(RoundedCornerShape(7.dp))
        .then(if (checked) Modifier.background(p.accent) else Modifier)
        .border(1.5.dp, if (checked) p.accent else p.muted, RoundedCornerShape(7.dp)),
        contentAlignment = Alignment.Center) {
        if (checked) Txt("✓", 15, p.onAccent, bold = true)
    }
}

@Composable
private fun CheckRow(checked: Boolean, label: String, toggle: () -> Unit) {
    Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).clickable(role = Role.Checkbox, onClick = toggle).padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        CheckBox(checked)
        Txt(label, 14, modifier = Modifier.weight(1f))
    }
}

// ---------------------------------------------------------------- History

@Composable
private fun HistoryView(cases: List<CaseSummary>, busy: Boolean, errorCode: String?,
                        onBack: () -> Unit, onOpen: (String) -> Unit, onDeleted: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val p = LocalPalette.current
    var deleting by remember { mutableStateOf<String?>(null) }
    var deleteBusy by remember { mutableStateOf(false) }
    var deleteError by remember { mutableStateOf<String?>(null) }

    if (deleting != null) {
        ConfirmDialog(
            title = tr(R.string.mach_master_action_delete),
            body = listOf(tr(R.string.mach_master_case_delete_confirm)),
            actions = listOf(
                DialogAction(tr(R.string.common_action_delete), Kind.Danger) {
                    val id = deleting.orEmpty()
                    val srv = RepairStore.serverId
                    deleting = null
                    if (id.isNotBlank() && srv != null) {
                        deleteBusy = true
                        deleteError = null
                        scope.launch {
                            try {
                                RepairEngine.caseDelete(context, srv, id)
                                onDeleted()
                            } catch (e: CancellationException) {
                                throw e
                            } catch (e: Throwable) {
                                deleteError = RepairEngine.errorText(e)
                            } finally {
                                deleteBusy = false
                            }
                        }
                    }
                },
                DialogAction(tr(R.string.common_action_cancel)) { deleting = null },
            ),
            onDismiss = { deleting = null },
        )
    }

    Panel {
        Heading(tr(R.string.mach_master_action_history), 18)
        if (busy) Caption(tr(R.string.mach_master_loading))
        errorCode?.let { CodeError(it) }
        deleteError?.let { Txt(it, 13, p.bad) }
        if (!busy && cases.isEmpty() && errorCode == null) Caption(tr(R.string.mach_master_history_empty))
        cases.forEach { item ->
            Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.raised)
                .border(1.dp, p.line, RoundedCornerShape(14.dp)).padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Txt(item.title.ifBlank { item.id }, 15, bold = true, modifier = Modifier.weight(1f))
                    StateBadge(item.state)
                }
                if (item.target.isNotBlank()) Caption(tr(R.string.mach_master_case_target, item.target))
                item.created?.let { Caption(tr(R.string.mach_master_case_created, L10n.dateTime(it))) }
                Tabs {
                    Action(tr(R.string.mach_master_case_open)) { onOpen(item.id) }
                    Action(tr(R.string.mach_master_case_delete), kind = Kind.Danger, enabled = !deleteBusy) { deleting = item.id }
                }
            }
        }
        Action(tr(R.string.common_action_back), Modifier.fillMaxWidth()) { onBack() }
    }
}

// ---------------------------------------------------------------- Experience and skills screen

@Composable
fun RepairExperienceScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val p = LocalPalette.current
    val lang = LocalAppLanguage.current.code
    val devices by KassentraData.devices(context).collectAsState(initial = emptyList())
    val stored by KassentraData.settings(context).collectAsState(initial = null)
    val preferred = stored?.repairServer
    val activeId = stored?.activeDevice

    LaunchedEffect(devices.size, preferred) {
        if (devices.isNotEmpty() && RepairStore.serverId == null && !RepairStore.resolving) {
            RepairStore.resolve(context, devices, preferred, activeId)
        }
    }

    var skills by remember { mutableStateOf<List<SkillInfo>>(emptyList()) }
    var drafts by remember { mutableStateOf<List<SkillInfo>>(emptyList()) }
    var memory by remember { mutableStateOf<MemoryInfo?>(null) }
    var notes by remember { mutableStateOf<List<ExperienceNote>>(emptyList()) }
    var notesOpen by remember { mutableStateOf(false) }
    var serverSettings by remember { mutableStateOf<MasterSettings?>(null) }
    var pageError by remember { mutableStateOf<String?>(null) }
    var note by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var loaded by remember { mutableStateOf(false) }
    var reload by remember { mutableIntStateOf(0) }
    var askForget by remember { mutableStateOf(false) }
    var skillFilter by rememberSaveable { mutableIntStateOf(0) }
    var statsOpen by remember { mutableStateOf(false) }
    var statsDialog by remember { mutableStateOf(false) }
    val expandedGroups = remember { mutableStateMapOf<String, Boolean>() }

    LaunchedEffect(RepairStore.serverId, reload, lang) {
        val srv = RepairStore.serverId ?: return@LaunchedEffect
        busy = true
        try {
            skills = RepairEngine.skillsList(context, srv, lang)
            drafts = RepairEngine.skillsDrafts(context, srv)
            memory = RepairEngine.memoryStats(context, srv)
            // An assistant older than 1.0.2 has no notes: the page still works without them.
            notes = try { RepairEngine.memoryNotes(context, srv) } catch (e: CancellationException) { throw e } catch (e: Throwable) { emptyList() }
            serverSettings = RepairEngine.settingsGet(context, srv)
            pageError = null
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            pageError = RepairEngine.errorText(e)
        } finally {
            busy = false
            loaded = true
        }
    }

    fun act(noteOnSuccess: String? = null, block: suspend (String) -> Unit) {
        val srv = RepairStore.serverId ?: return
        scope.launch {
            busy = true
            pageError = null
            note = null
            try {
                block(srv)
                noteOnSuccess?.let { note = it }
                reload++
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                pageError = RepairEngine.errorText(e)
            } finally {
                busy = false
            }
        }
    }

    val pickImport = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        val srv = RepairStore.serverId ?: return@rememberLauncherForActivityResult
        scope.launch {
            busy = true
            pageError = null
            note = null
            try {
                val limit = 5 * 1024 * 1024
                val bytes = context.contentResolver.openInputStream(uri)?.use { inp ->
                    val out = java.io.ByteArrayOutputStream()
                    val buf = ByteArray(8192)
                    while (out.size() <= limit) {
                        val n = inp.read(buf, 0, minOf(buf.size, limit + 1 - out.size()))
                        if (n < 0) break
                        out.write(buf, 0, n)
                    }
                    out.toByteArray()
                } ?: ByteArray(0)
                if (bytes.size > limit) throw RepairFailure("too_large", "import file is larger than 5 MB")
                RepairEngine.memoryImport(context, srv, String(bytes, Charsets.UTF_8))
                note = L10n.str(R.string.mach_master_exp_imported)
                reload++
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                pageError = RepairEngine.errorText(e)
            } finally {
                busy = false
            }
        }
    }

    if (askForget) {
        ConfirmDialog(
            title = tr(R.string.mach_master_exp_forget_title),
            body = listOf(tr(R.string.mach_master_exp_forget_body)),
            actions = listOf(
                DialogAction(tr(R.string.mach_master_exp_forget_confirm), Kind.Danger) {
                    askForget = false
                    act(L10n.str(R.string.mach_master_exp_forgotten)) { srv -> RepairEngine.memoryForget(context, srv) }
                },
                DialogAction(tr(R.string.common_action_cancel)) { askForget = false },
            ),
            onDismiss = { askForget = false },
        )
    }

    // The choice panel below already names the server; show this one only for loading, errors and install.
    if (RepairStore.resolving || RepairStore.serverId == null) ServerPanel(devices)
    if (RepairStore.serverId == null) return

    val bundledVersion = remember { RepairEngine.bundledVersion(context) }
    val installedVersion = RepairStore.version?.version.orEmpty()
    if (RepairInstallRules.needsUpdate(installedVersion, bundledVersion)) {
        Panel {
            Caption(tr(R.string.mach_master_exp_version, installedVersion))
            RepairInstallBox(
                devices = devices,
                update = true,
                fixedId = RepairStore.serverId,
                fixedName = RepairStore.serverName,
                onInstalled = { id, version ->
                    RepairStore.useInstalled(context, devices, id, version, activeId)
                    note = L10n.str(R.string.mach_master_install_done, version.version)
                    reload++
                },
            )
        }
    }

    // Server choice for the master.
    Panel {
        Heading(tr(R.string.mach_master_server), 17)
        if (devices.isNotEmpty()) {
            val selected = devices.indexOfFirst { it.id == RepairStore.serverId }.coerceAtLeast(0)
            Dropdown(
                value = devices.getOrNull(selected)?.name ?: "—",
                items = devices.mapIndexed { i, d -> DropdownItem(d.name, i == selected) },
                onSelect = { i ->
                    val id = devices.getOrNull(i)?.id ?: return@Dropdown
                    scope.launch {
                        KassentraData.update(context) { it.copy(repairServer = id) }
                        RepairStore.resolve(context, devices, id, activeId)
                        reload++
                    }
                },
                label = tr(R.string.mach_master_server),
            )
        }
        RepairStore.version?.let { v ->
            if (v.version.isNotBlank()) Caption(tr(R.string.mach_master_exp_version, v.version))
        }
        Action(tr(R.string.mach_master_exp_server_check), enabled = !busy) {
            val srv = RepairStore.serverId ?: return@Action
            scope.launch {
                busy = true
                pageError = null
                try {
                    val v = RepairEngine.version(context, srv)
                    RepairStore.version = v
                    note = if (v.version.isNotBlank()) L10n.str(R.string.mach_master_exp_version, v.version) else null
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Throwable) {
                    pageError = RepairEngine.errorText(e)
                } finally {
                    busy = false
                }
            }
        }
    }

    if (busy) Caption(tr(R.string.mach_master_loading))
    pageError?.let { Txt(it, 13, p.bad) }
    note?.let { Caption(it) }

    // Skills and drafts, grouped by system and kind, collapsed by default.
    Panel {
        Heading(tr(R.string.mach_master_exp_skills), 17)
        val draftIds = remember(drafts) { drafts.map { it.id }.toSet() }
        val allSkills = remember(skills, drafts) { (skills + drafts).distinctBy { it.id } }
        val shown = allSkills.filter { skill ->
            val status = skill.status.lowercase()
            val draft = status in setOf("draft", "pending") || skill.id in draftIds
            val disabled = skill.disabled || status == "disabled"
            when (skillFilter) { 1 -> draft; 2 -> disabled; else -> true }
        }
        val filters = listOf(
            R.string.mach_master_exp_filter_all,
            R.string.mach_master_exp_filter_drafts,
            R.string.mach_master_exp_filter_disabled,
        )
        val filterIndex = skillFilter.coerceIn(0, filters.lastIndex)
        Dropdown(
            value = tr(filters[filterIndex]),
            items = filters.mapIndexed { i, res -> DropdownItem(tr(res), i == filterIndex) },
            onSelect = { skillFilter = it },
            label = tr(R.string.mach_master_exp_filter),
        )
        if (loaded && shown.isEmpty()) Caption(tr(if (skillFilter == 0) R.string.mach_master_exp_skills_empty else R.string.mach_master_catalog_empty))
        val groups = ArrayList<Pair<String, List<SkillInfo>>>()
        for (system in listOf("linux", "windows", "android", "other")) {
            for (fixes in listOf(false, true)) {
                val items = shown.filter { skill ->
                    val status = skill.status.lowercase()
                    val draft = status in setOf("draft", "pending") || skill.id in draftIds
                    skillSystem(skill) == system && skillFixes(skill, draft) == fixes
                }
                if (items.isNotEmpty()) groups += (if (fixes) "$system:fix" else "$system:check") to items
            }
        }
        for ((groupKey, items) in groups) {
            val system = groupKey.substringBefore(':')
            val fixes = groupKey.endsWith(":fix")
            val draftCount = items.count { it.status.lowercase() in setOf("draft", "pending") || it.id in draftIds }
            val open = expandedGroups[groupKey] == true
            Collapse(
                title = systemTitle(system) + " · " + tr(if (fixes) R.string.mach_master_exp_group_fixes else R.string.mach_master_exp_group_checks),
                summary = tr(R.string.mach_master_exp_group_summary, items.size, draftCount),
                open = open,
                onToggle = { expandedGroups[groupKey] = !open },
            )
            if (open) {
                items.forEach { skill ->
                    val draft = skill.status.lowercase() in setOf("draft", "pending") || skill.id in draftIds
                    SkillRow(skill, busy, draft,
                        onApprove = { act { srv -> RepairEngine.skillApprove(context, srv, skill.id) } },
                        onDisable = { act { srv -> RepairEngine.skillDisable(context, srv, skill.id) } },
                    )
                }
            }
        }
    }

    // Skill statistics: a collapsed block with the summary; the full list opens in a scrolling window.
    val stats = memory?.stats.orEmpty()
    val allSkillsForStats = remember(skills, drafts) { (skills + drafts).distinctBy { it.id } }
    val statRows = remember(stats, allSkillsForStats) {
        val byId = stats.associateBy { it.id }
        val rows = allSkillsForStats.map { s -> byId[s.id] ?: SkillStat(s.id) }
        val known = allSkillsForStats.map { it.id }.toSet()
        rows + stats.filter { it.id !in known }
    }
    val totalRuns = stats.sumOf { it.runs }
    val totalOk = stats.sumOf { it.successes }
    val totalFail = stats.sumOf { it.failures }
    Panel {
        val summary = tr(R.string.mach_master_exp_stats_summary, statRows.size, totalRuns, totalOk, totalFail)
        Collapse(
            title = tr(R.string.mach_master_exp_stats_title),
            summary = summary,
            open = statsOpen,
            onToggle = { statsOpen = !statsOpen },
        )
        if (statsOpen) {
            if (stats.isEmpty()) Caption(tr(R.string.mach_master_exp_stats_empty))
            else {
                Caption(summary)
                Action(tr(R.string.mach_master_exp_stats_open), Modifier.fillMaxWidth()) { statsDialog = true }
            }
        }
    }
    if (statsDialog) {
        SkillStatsDialog(stats = statRows, skills = skills, drafts = drafts) { statsDialog = false }
    }

    // Memory and experience: a few clear numbers instead of raw keys.
    Panel {
        Heading(tr(R.string.mach_master_exp_memory), 17)
        Caption(tr(R.string.mach_master_exp_memory_cases, memory?.cases ?: 0L))
        Caption(tr(R.string.mach_master_exp_memory_skills, skills.size))
        Caption(tr(R.string.mach_master_exp_memory_drafts, drafts.size))
        memory?.size?.let { Caption(tr(R.string.mach_master_exp_memory_size, formatSize(it))) }
        if (notes.isNotEmpty()) Action(tr(R.string.mach_master_exp_notes_button, notes.size), Modifier.fillMaxWidth()) { notesOpen = true }
        if (notesOpen) AppDialog(onDismissRequest = { notesOpen = false }) {
            val pal = LocalPalette.current
            Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(pal.surface).padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Heading(tr(R.string.mach_master_exp_notes_title), 18)
                Column(Modifier.heightIn(max = 460.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    notes.forEach { n ->
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                                Txt(n.kind, 13, pal.muted)
                                Badge(tr(if (n.success) R.string.mach_master_exp_notes_helped else R.string.mach_master_exp_notes_not_helped),
                                    if (n.success) pal.ok else pal.bad)
                            }
                            Txt(n.note, 14)
                        }
                    }
                }
                Action(tr(R.string.common_action_close), Modifier.fillMaxWidth()) { notesOpen = false }
            }
        }
        Tabs {
            Action(tr(R.string.mach_master_exp_export), enabled = !busy) {
                act { srv ->
                    val path = RepairEngine.memoryExport(context, srv)
                    note = L10n.str(R.string.mach_master_exp_exported, path)
                }
            }
            Action(tr(R.string.mach_master_exp_import), enabled = !busy) { pickImport.launch(arrayOf("application/json", "text/plain", "*/*")) }
        }
        Action(tr(R.string.mach_master_exp_forget), Modifier.fillMaxWidth(), kind = Kind.Danger, enabled = !busy) { askForget = true }
    }

    // Model, limit and report language.
    serverSettings?.let { settings ->
        key(settings) {
            var model by remember { mutableStateOf(settings.model.ifBlank { "mcode-deepseek" }) }
            var lang by remember { mutableStateOf(settings.lang.ifBlank { L10n.current().code }) }
            var limit by remember { mutableStateOf((settings.dailyLimit ?: 20).toString()) }
            val models = listOf("mcode-deepseek", "mcode-m4", "codex", "claude")
            val languages = AppLanguage.selectable
            Panel {
                Heading(tr(R.string.mach_master_exp_settings), 17)
                Caption(tr(R.string.mach_master_exp_model))
                val modelIndex = models.indexOf(model).coerceAtLeast(0)
                Dropdown(
                    value = models[modelIndex],
                    items = models.mapIndexed { i, m -> DropdownItem(m, i == modelIndex) },
                    onSelect = { i -> models.getOrNull(i)?.let { model = it } },
                    label = tr(R.string.mach_master_exp_model),
                )
                Field(limit, { limit = it.filter(Char::isDigit).take(5) }, tr(R.string.mach_master_exp_limit), singleLine = true,
                    hint = tr(R.string.mach_master_exp_limit), ltr = true)
                Caption(tr(R.string.mach_master_exp_lang))
                val langIndex = languages.indexOfFirst { it.code == lang }.takeIf { it >= 0 } ?: 0
                Dropdown(
                    value = tr(languages[langIndex].labelRes),
                    items = languages.mapIndexed { i, l -> DropdownItem(tr(l.labelRes), i == langIndex) },
                    onSelect = { i -> languages.getOrNull(i)?.let { lang = it.code } },
                    label = tr(R.string.mach_master_exp_lang),
                )
                Action(tr(R.string.common_action_save), Modifier.fillMaxWidth(), kind = Kind.Primary, enabled = !busy) {
                    val srv = RepairStore.serverId ?: return@Action
                    val parsed = limit.toIntOrNull() ?: 0
                    scope.launch {
                        busy = true
                        pageError = null
                        note = null
                        try {
                            RepairEngine.settingsSet(context, srv, model, parsed, lang)
                            note = L10n.str(R.string.mach_master_exp_saved)
                            reload++
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Throwable) {
                            pageError = RepairEngine.errorText(e)
                        } finally {
                            busy = false
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SkillStatsDialog(stats: List<SkillStat>, skills: List<SkillInfo>, drafts: List<SkillInfo>, onClose: () -> Unit) {
    val p = LocalPalette.current
    val locale = LocalAppLanguage.current.locale
    val byId = remember(skills, drafts) { (skills + drafts).associateBy { it.id } }
    val draftIds = remember(drafts) { drafts.map { it.id }.toSet() }
    val groups = remember(stats, byId, draftIds) {
        val list = ArrayList<Pair<String, List<SkillStat>>>()
        for (system in listOf("linux", "windows", "android", "other")) {
            for (fixes in listOf(false, true)) {
                val items = stats.filter { stat ->
                    val skill = byId[stat.id]
                    val sys = if (skill != null) skillSystem(skill) else when {
                        stat.id.startsWith("android_") -> "android"
                        stat.id.startsWith("windows_") -> "windows"
                        stat.id.startsWith("linux_") -> "linux"
                        else -> "other"
                    }
                    val draft = skill != null && (skill.status.lowercase() in setOf("draft", "pending") || skill.id in draftIds)
                    val fix = if (skill != null) skillFixes(skill, draft) else false
                    sys == system && fix == fixes
                }
                if (items.isNotEmpty()) list += (if (fixes) "$system:fix" else "$system:check") to items
            }
        }
        list
    }
    val expanded = remember { mutableStateMapOf<String, Boolean>() }
    AppDialog(onDismissRequest = onClose, wide = true) {
        val shape = RoundedCornerShape(22.dp)
        Column(Modifier.fillMaxSize().padding(12.dp).clip(shape).background(p.surface)
            .border(1.dp, p.line, shape).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Txt(tr(R.string.mach_master_exp_skill_stats), 18, display = true, bold = true)
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically) {
                Txt(tr(R.string.mach_master_exp_stats_header), 12, p.muted, bold = true,
                    modifier = Modifier.weight(1.4f), maxLines = 2)
                Txt(tr(R.string.mach_master_exp_stats_ok), 12, p.muted, bold = true,
                    modifier = Modifier.weight(0.8f), maxLines = 2)
                Txt(tr(R.string.mach_master_exp_stats_fail), 12, p.muted, bold = true,
                    modifier = Modifier.weight(0.8f), maxLines = 2)
                Txt(tr(R.string.mach_master_exp_stats_time), 12, p.muted, bold = true,
                    modifier = Modifier.weight(1f), maxLines = 2)
            }
            Column(Modifier.fillMaxWidth().weight(1f).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(6.dp)) {
                if (groups.isEmpty()) Caption(tr(R.string.mach_master_exp_stats_empty))
                groups.forEach { (groupKey, items) ->
                    val system = groupKey.substringBefore(':')
                    val fixes = groupKey.endsWith(":fix")
                    val open = expanded[groupKey] ?: true
                    Collapse(
                        title = systemTitle(system) + " · " + tr(if (fixes) R.string.mach_master_exp_group_fixes else R.string.mach_master_exp_group_checks),
                        summary = tr(R.string.mach_master_exp_stats_group_count, items.size),
                        open = open,
                        onToggle = { expanded[groupKey] = !open },
                    )
                    if (open) items.forEach { stat ->
                        val skill = byId[stat.id]
                        val title = if (skill != null) RepairRules.skillName(skill.id, skill.name)
                            else RepairRules.skillName(stat.id, "")
                        Row(Modifier.fillMaxWidth().padding(vertical = 3.dp),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalAlignment = Alignment.CenterVertically) {
                            Txt(title, 13, modifier = Modifier.weight(1.4f), maxLines = 2)
                            Txt(stat.successes.toString(), 13, if (stat.successes > 0) p.ok else p.muted,
                                modifier = Modifier.weight(0.8f), maxLines = 1)
                            Txt(stat.failures.toString(), 13, if (stat.failures > 0) p.bad else p.muted,
                                modifier = Modifier.weight(0.8f), maxLines = 1)
                            Txt(decimalNumber(stat.averageSeconds, 1, locale, grouping = false), 13, p.muted,
                                modifier = Modifier.weight(1f), maxLines = 1)
                        }
                    }
                }
            }
            Action(tr(R.string.common_action_close), Modifier.fillMaxWidth()) { onClose() }
        }
    }
}

private fun skillSystem(skill: SkillInfo): String = when (skill.kind.trim().lowercase()) {
    "linux", "steamos", "server" -> "linux"
    "windows" -> "windows"
    "android" -> "android"
    else -> "other"
}

private fun skillFixes(skill: SkillInfo, draft: Boolean): Boolean =
    draft || skill.id.startsWith("draft_") || skill.rights.any { it.trim().lowercase() == "change" }

@Composable
private fun systemTitle(system: String): String = when (system) {
    "linux" -> tr(R.string.help_filter_linux) + " / " + tr(R.string.help_filter_steamos)
    "windows" -> tr(R.string.help_filter_windows)
    "android" -> tr(R.string.mach_master_exp_system_android)
    else -> tr(R.string.mach_master_exp_system_other)
}

@Composable
private fun SkillRow(skill: SkillInfo, busy: Boolean, isDraft: Boolean, onApprove: () -> Unit, onDisable: () -> Unit) {
    val p = LocalPalette.current
    val status = skill.status.lowercase()
    val draft = isDraft || status in setOf("draft", "pending")
    val disabled = skill.disabled || status == "disabled"
    val ready = status in setOf("enabled", "active", "approved", "ready")
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.raised)
        .border(1.dp, p.line, RoundedCornerShape(14.dp)).padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Txt(RepairRules.skillName(skill.id, skill.name), 15, bold = true, modifier = Modifier.weight(1f))
            val color = when {
                draft -> p.warn
                disabled -> p.muted
                ready -> p.ok
                else -> p.info
            }
            val label = when {
                draft -> tr(R.string.mach_master_exp_skill_draft)
                disabled -> tr(R.string.mach_master_exp_skill_disabled)
                else -> tr(R.string.mach_master_exp_skill_enabled)
            }
            Badge(label, color)
        }
        if (skill.description.isNotBlank()) Caption(skill.description)
        val meta = listOf(skill.kind, skill.system, skill.version).filter { it.isNotBlank() }.joinToString(" · ")
        if (meta.isNotBlank()) Ltr { Caption(meta) }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            if (draft) {
                Action(tr(R.string.mach_master_exp_approve), kind = Kind.Primary, enabled = !busy) { onApprove() }
            } else {
                Action(tr(R.string.mach_master_exp_disable), enabled = !busy && !disabled) { onDisable() }
            }
        }
    }
}

// ---------------------------------------------------------------- Restore notice

@Composable
fun BackupNotice(devices: List<Device>, onKeys: (() -> Unit)? = null, onServers: (() -> Unit)? = null) {
    val context = LocalContext.current
    val notice = remember(devices) { runCatching { BackupStore.notice(context, devices) }.getOrNull() } ?: return
    if (!notice.any) return
    val p = LocalPalette.current
    Panel(highlight = true) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(Glyph.Info, p.warn, 20.dp)
            Spacer(Modifier.width(8.dp))
            Txt(tr(R.string.common_backup_restore_title), 16, bold = true)
        }
        if (notice.missingKeys.isNotEmpty()) {
            Caption(tr(R.string.common_backup_restore_keys))
            if (onKeys != null) Action(tr(R.string.common_backup_action_keys), Modifier.fillMaxWidth(), kind = Kind.Primary) { onKeys() }
        }
        if (notice.serversToRelink.isNotEmpty()) {
            Caption(tr(R.string.common_backup_restore_servers, notice.serversToRelink.joinToString(", ")))
            if (onServers != null) Action(tr(R.string.common_backup_action_servers), Modifier.fillMaxWidth()) { onServers() }
        }
    }
}
