package com.kassentra.idc

import android.app.Activity
import android.content.res.Configuration
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.PopupProperties
import androidx.compose.ui.unit.LayoutDirection
import androidx.core.view.WindowCompat
import kotlinx.coroutines.launch
import com.kassentra.idc.core.design.R

/*
 * App shell (C183): bottom bar Home · AI access · Terminal · Machines · More, a compact header with the machine
 * picker only where a machine matters, nested pages (keys, settings, demos) with a back button.
 */
private val bottom = listOf(Screen.Home, Screen.Idc, Screen.Terminal, Screen.Machines, Screen.More)
private val nested = listOf(Screen.Keys, Screen.Settings, Screen.Code, Screen.Help, Screen.Passwords, Screen.About, Screen.Prompts, Screen.TroubleReport, Screen.UserReports, Screen.Repair, Screen.Donate)
private val machinePages = listOf(Screen.Monitor, Screen.Tasks, Screen.Files, Screen.Devices)

private fun glyph(s: Screen) = when (s) {
    Screen.Home -> Glyph.Home; Screen.Idc -> Glyph.Shield; Screen.Terminal -> Glyph.Terminal
    Screen.Machines -> Glyph.Server; else -> Glyph.Dots
}

@Composable
fun KassentraApp(shared: ImportPreview?, visible: Boolean) {
    val context = LocalContext.current
    // Android may close the app in the background; it opens again where the owner left it, not on Home.
    val nav = remember { context.getSharedPreferences("nav", android.content.Context.MODE_PRIVATE) }
    var screen by rememberSaveable { mutableStateOf(runCatching { Screen.valueOf(nav.getString("screen", "")!!) }.getOrNull()
        ?.takeIf { it !in setOf(Screen.Code, Screen.Passwords, Screen.UserReports, Screen.TroubleReport) } ?: Screen.Home) }
    var machineTab by rememberSaveable { mutableIntStateOf(nav.getInt("tab", 0)) }
    LaunchedEffect(screen, machineTab) { nav.edit().putString("screen", screen.name).putInt("tab", machineTab).apply() }
    val scope = rememberCoroutineScope()
    val stored by KassentraData.settings(context).collectAsState(initial = null)
    val deviceList by KassentraData.devices(context).collectAsState(initial = emptyList())
    val s = stored ?: AppSettings()
    val theme = themeOf(s.theme)
    // The chosen language: services, notifications and the screens all read the same one.
    val lang = L10n.resolve(context, s.lang)
    L10n.apply(context, s.lang)
    DisposableEffect(visible, context) {
        var pending: kotlinx.coroutines.CompletableDeferred<Boolean>? = null
        var retryAfter = 0L
        if (visible) KeyVault.onLocked = {
            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main.immediate) {
                val now = android.os.SystemClock.elapsedRealtime()
                val result = pending ?: kotlinx.coroutines.CompletableDeferred<Boolean>().also { answer ->
                    pending = answer
                    if (now < retryAfter) answer.complete(false)
                    else BiometricGate.authenticate(context, str(R.string.c430_vault), {
                        retryAfter = android.os.SystemClock.elapsedRealtime() + 30000
                        answer.complete(false)
                    }) { answer.complete(true) }
                }
                try { kotlinx.coroutines.withTimeoutOrNull(60000) { result.await() } == true }
                finally { if (pending === result) pending = null }
            }
        }
        onDispose {
            KeyVault.onLocked = null
            pending?.complete(false)
        }
    }
    val picker = screen == Screen.Home || screen == Screen.Terminal || screen == Screen.Machines
    val directory = rememberDirectory(visible, screen)
    var consent by remember { mutableStateOf(ErrorReports.consent(context)) }
    LaunchedEffect(screen) { ErrorReports.setScreen(screen); consent = ErrorReports.consent(context) }
    val remote = directory.machines(deviceList.map { it.name })
    val choices = deviceList.map { Choice(it.id, it.name, it.color) } +
        remote.map { Choice(it.id, it.device.label, 0xff14c8b8, it.device.online) }
    val active = s.activeDevice?.takeIf { id ->
        choices.any { it.id == id } || (id.startsWith("idc:") && directory.links.isNotEmpty() &&
            !directory.complete)
    } ?: choices.firstOrNull()?.id.orEmpty()
    val selected = remote.firstOrNull { it.id == active }
    val idc = active.startsWith("idc:")
    var prefill by rememberSaveable { mutableStateOf<String?>(null) }
    fun addSsh(name: String) { prefill = name; machineTab = 3; screen = Screen.Machines }
    LaunchedEffect(idc, screen) { if (idc && screen == Screen.Terminal) screen = Screen.Home }
    val activeDevice = deviceList.firstOrNull { it.id == active }
    val activeName = activeDevice?.name ?: "—"
    fun setSettings(change: (AppSettings) -> AppSettings) { scope.launch { KassentraData.update(context, change) } }
    LaunchedEffect(active, stored != null) {
        if (stored != null) SshHub.target(context, if (idc) "" else active)
    }
    var editDevice by rememberSaveable { mutableStateOf<String?>(null) }
    var editPath by rememberSaveable { mutableStateOf<String?>(null) }
    // The name of the machine of the open file: it stands in the head of the editor.
    val editMachine = deviceList.firstOrNull { it.id == editDevice }?.name ?: "—"
    val configuration = LocalConfiguration.current
    val wide = configuration.screenWidthDp >= 640 || configuration.orientation == Configuration.ORIENTATION_LANDSCAPE
    val keyboard = WindowInsets.ime.getBottom(LocalDensity.current) > 0
    val colors = palette(theme, androidx.compose.foundation.isSystemInDarkTheme())
    val screens = rememberSaveableStateHolder()
    val machineTabs = rememberSaveableStateHolder()
    val view = LocalView.current

    SideEffect {
        val window = (view.context as? Activity)?.window
        if (window != null) WindowCompat.getInsetsController(window, view).apply {
            isAppearanceLightStatusBars = !colors.dark; isAppearanceLightNavigationBars = !colors.dark
        }
    }

    // Old destinations map onto the new structure: monitor / tasks / profiles are tabs of "Machines".
    var from by rememberSaveable { mutableStateOf(Screen.More) }
    // A file with unsaved changes asks before the owner leaves it.
    var pendingGo by remember { mutableStateOf<Screen?>(null) }
    var pendingBack by remember { mutableStateOf(false) }
    var askExit by remember { mutableStateOf(false) }
    fun currentDoc(): EditorDoc? {
        val d = editDevice
        val p = editPath
        return if (d != null && p != null) EditorStore.get(d, p) else null
    }
    fun leaveEditor() { currentDoc()?.let { if (screen == Screen.Code) EditorStore.forgetSaved(it.deviceId, it.path) } }
    fun navigate(target: Screen) {
        leaveEditor()
        when (target) {
            in machinePages -> { machineTab = machinePages.indexOf(target); screen = Screen.Machines }
            in nested -> { if (screen !in nested) from = screen; screen = target }
            else -> screen = target
        }
    }
    val go: (Screen) -> Unit = { target ->
        if (screen == Screen.Code && currentDoc()?.changed == true) pendingGo = target else navigate(target)
    }
    val back: () -> Unit = {
        if (screen == Screen.Code && currentDoc()?.changed == true) pendingBack = true
        else { leaveEditor(); screen = if (screen in nested) from else Screen.Home }
    }
    fun doPendingNow(target: Screen?, wasBack: Boolean) {
        pendingGo = null; pendingBack = false
        if (target != null) navigate(target)
        else if (wasBack) { leaveEditor(); screen = if (screen in nested) from else Screen.Home }
    }

    LaunchedEffect(FilesNav.open) {
        val open = FilesNav.open ?: return@LaunchedEffect
        if (open.kind == FilesOpenKind.Machine) {
            val id = open.deviceId
            if (!id.isNullOrBlank() && id != active) {
                KassentraData.update(context) { it.copy(activeDevice = id) }
            }
        }
        screen = Screen.Machines
        machineTab = 2
    }
    LaunchedEffect(IdcNav.open) { if (IdcNav.open) { screen = Screen.Idc; IdcNav.open = false } }
    LaunchedEffect(IdcNav.openReports) {
        if (IdcNav.openReports) {
            IdcNav.openReports = false
            if (AuthorKey.has(context)) go(Screen.UserReports)
        }
    }
    LaunchedEffect(shared) { if (shared != null) go(Screen.Files) }

    val baseDensity = LocalDensity.current
    val ui = s.uiScale.takeIf { it in 0.8f..1.4f } ?: 1f
    CompositionLocalProvider(LocalPalette provides colors, LocalAppLanguage provides lang, LocalMonoSize provides s.monoSize,
        LocalUiScale provides ui, LocalDensity provides androidx.compose.ui.unit.Density(baseDensity.density, baseDensity.fontScale * ui),
        // The screen direction follows the language; technical text stays left to right on its own.
        LocalLayoutDirection provides if (lang.rtl) LayoutDirection.Rtl else LayoutDirection.Ltr) {
        // The back button on Home: the first tap shows a hint, the second one within two seconds folds the app away.
        var lastBack by remember { mutableLongStateOf(0L) }
        val minimizeHint = tr(R.string.common_press_again_minimize)
        BackHandler(true) {
            if (screen != Screen.Home) { back(); return@BackHandler }
            val now = System.currentTimeMillis()
            if (now - lastBack < 2000) (context as? Activity)?.moveTaskToBack(true)
            else {
                lastBack = now
                Toast.makeText(context, minimizeHint, Toast.LENGTH_SHORT).show()
            }
        }
        if (pendingGo != null || pendingBack) ConfirmDialog(
            title = tr(R.string.file_editor_unsaved_title),
            body = listOf(tr(R.string.file_editor_unsaved_body)),
            actions = listOf(
                DialogAction(tr(R.string.common_action_save), Kind.Primary) {
                    val d = currentDoc()
                    val target = pendingGo
                    val wasBack = pendingBack
                    pendingGo = null; pendingBack = false
                    if (d == null) doPendingNow(target, wasBack)
                    else scope.launch { if (d.save(context)) doPendingNow(target, wasBack) }
                },
                DialogAction(tr(R.string.file_editor_unsaved_discard), Kind.Danger) {
                    currentDoc()?.let { EditorStore.remove(it.deviceId, it.path) }
                    doPendingNow(pendingGo, pendingBack)
                },
                DialogAction(tr(R.string.file_editor_unsaved_stay)) { pendingGo = null; pendingBack = false },
            ),
            onDismiss = { pendingGo = null; pendingBack = false },
        )
        // The exit of the app: what is closed, what keeps running and what is lost.
        IdcNav.openDiag?.let { issue ->
            val available = issue.canRepair(deviceList.map { it.id })
            AppDialog(onDismissRequest = { IdcNav.openDiag = null }) {
                Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(22.dp)).background(colors.surface)
                    .padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState())) {
                        issue.lines { java.text.DateFormat.getDateTimeInstance().format(java.util.Date(it)) }
                            .forEachIndexed { i, line -> Txt(line, if (i == 0) 18 else 15, bold = i == 0) }
                    }
                    Action(tr(R.string.common_tab_repair), Modifier.fillMaxWidth(), kind = Kind.Primary, enabled = available) {
                        IdcNav.openDiag = null
                        scope.launch {
                            KassentraData.update(context) { it.copy(activeDevice = issue.device) }
                            machineTab = 4
                            go(Screen.Machines)
                        }
                    }
                    Action(tr(R.string.common_action_cancel), Modifier.fillMaxWidth()) { IdcNav.openDiag = null }
                }
            }
        }
        if (askExit) ConfirmDialog(
            title = tr(R.string.common_exit_title),
            body = listOf(
                tr(R.string.common_exit_body_terminal),
                tr(R.string.common_exit_body_notifications),
                tr(R.string.common_exit_body_ai),
            ) + if (EditorStore.hasChanges()) listOf(tr(R.string.common_exit_body_unsaved)) else emptyList(),
            actions = listOf(
                DialogAction(tr(R.string.common_exit_confirm), Kind.Danger) {
                    askExit = false
                    TermSessions.closeAll()
                    SshHub.stop()
                    RemoteFs.closeAll()
                    EditorStore.clear()
                    // The watch service stops and does not start itself before the next start of the app.
                    IdcWatch.suppress(context)
                    (context as? Activity)?.finishAndRemoveTask()
                },
                DialogAction(tr(R.string.common_action_cancel)) { askExit = false },
            ),
            onDismiss = { askExit = false },
        )
        val directoryReady = directory.links.isEmpty() || directory.hero != null
        val noPendingCards = directory.pairings.isEmpty() &&
            (directory.hero?.let { it.pending == 0 && it.confirms == 0 } ?: true)
        if (ReportsConfig.configured && consent == ConsentState.Unknown && directoryReady && noPendingCards && !askExit &&
            screen != Screen.Settings && screen != Screen.TroubleReport && screen != Screen.UserReports) {
            ConsentDialog(
                onAllow = { ErrorReports.setConsent(context, true); consent = ConsentState.Allowed },
                onDeny = { ErrorReports.setConsent(context, false); consent = ConsentState.Denied },
            )
        }
        var navPx by remember { mutableIntStateOf(0) }
        val imePx = WindowInsets.ime.getBottom(LocalDensity.current)
        val sysPx = WindowInsets.navigationBars.getBottom(LocalDensity.current)
        val lift = with(LocalDensity.current) { (imePx - sysPx - navPx).coerceAtLeast(0).toDp() }
        Column(Modifier.fillMaxSize().background(Backdrop(theme))
            .windowInsetsPadding(WindowInsets.systemBars.union(WindowInsets.displayCutout)).padding(bottom = lift)) {
            Row(Modifier.fillMaxWidth().padding(start = 18.dp, end = 14.dp, top = 10.dp, bottom = 4.dp),
                verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.weight(1f)) {
                    when {
                        screen in nested -> BackBar(tr(screen.titleRes), back)
                        screen == Screen.Home -> Ltr { Row(verticalAlignment = Alignment.CenterVertically) {
                            // The brand reads "Kassentra IDC" in every language, so it stays left to right.
                            // The mark is white + cyan: on the light theme it sits on a small navy tile.
                            Box(if (colors.dark) Modifier else Modifier.clip(RoundedCornerShape(9.dp))
                                .background(androidx.compose.ui.graphics.Color(0xff0b1726)).padding(horizontal = 6.dp, vertical = 5.dp)) {
                                Image(painterResource(com.kassentra.idc.app.R.drawable.brand_mark), null, Modifier.height(if (colors.dark) 26.dp else 18.dp))
                            }
                            Spacer(Modifier.width(10.dp)); Txt("Kassentra", 21, display = true, bold = true)
                            Spacer(Modifier.width(6.dp)); Txt("IDC", 21, colors.accent, display = true, bold = true)
                        } }
                        else -> Heading(tr(screen.titleRes), size = 26)
                    }
                }
                if (picker && choices.isNotEmpty()) MachinePicker(choices, active) { id -> setSettings { it.copy(activeDevice = id) } }
            }
            if (screen != Screen.Idc && screen != Screen.Home) Box(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
                RequestBar(directory) { go(Screen.Idc) }
            }
            screens.SaveableStateProvider(if (screen == Screen.Terminal) "Terminal:$active" else screen.name) {
                if (screen == Screen.Terminal && !idc) {
                    Terminal(Modifier.weight(1f).fillMaxWidth().padding(horizontal = 16.dp, vertical = 6.dp),
                        active, activeName, keyboard)
                } else if (screen == Screen.Code) {
                    // The editor has a height of its own: the blocks scroll inside it, the screen itself does not.
                    Code(editDevice, editPath, editMachine, Modifier.weight(1f).fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 6.dp))
                } else if (screen == Screen.Machines && !idc && machineTab == 2) {
                    // C351: the files tab owns its height: a fixed bar on top and one scroll for the list under it.
                    Column(Modifier.weight(1f).fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 8.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        UnderlineTabs(listOf(tr(R.string.common_tab_status), tr(R.string.common_tab_tasks), tr(R.string.common_tab_files), tr(R.string.common_tab_profiles), tr(R.string.common_tab_repair), tr(R.string.common_tab_net)), machineTab.coerceIn(0, 5)) { machineTab = it }
                        machineTabs.SaveableStateProvider("$machineTab:$active") {
                            Files(active, Modifier.weight(1f)) { path -> editDevice = active; editPath = path; go(Screen.Code) }
                        }
                    }
                } else {
                    val scroll = rememberScrollState()
                    val waiting = directory.hero?.remote.orEmpty().filter { machine ->
                        machine.fresh && machine.requests.isNotEmpty() &&
                            (machine.device.id == selected?.device?.id || machine.id == selected?.id ||
                                activeDevice != null && machineNameKey(machine.device.label) == machineNameKey(activeDevice.name))
                    }
                    val status = screen == Screen.Machines && (machineTab == 0 || idc && machineTab != 3)
                    Column(
                        Modifier.weight(1f).fillMaxWidth().verticalScroll(scroll)
                            .padding(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 20.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        when (screen) {
                            Screen.Home -> {
                                waiting.forEach { MachineRequests(it, directory) }
                                IdcHero(directory) { go(Screen.Idc) }
                                UpdateCard()
                                LockOffer()
                                HomePairing(directory)
                                BackupNotice(deviceList, onKeys = { go(Screen.Keys) }, onServers = { go(Screen.Idc) })
                                val homeDevice = activeDevice
                                if (homeDevice != null) RepairHomeCard(homeDevice.id, s.repairServer) { caseId ->
                                    RepairNav.openCase = caseId
                                    machineTab = 4
                                    go(Screen.Machines)
                                }
                                RunningAgents(deviceList.map { it.id to it.name }) { device, pick ->
                                    AgentJump.request = device to pick
                                    scope.launch { KassentraData.update(context) { it.copy(activeDevice = device) }; go(Screen.Terminal) }
                                }
                                if (selected != null) RemoteCard(selected, directory, ::addSsh)
                                else if (!idc) Dashboard(activeName, activeDevice?.os.orEmpty(), wide, s.tasksFirst, go)
                                else Caption(tr(R.string.common_state_no_machine_data))
                            }
                            Screen.Idc -> IdcScreen(directory)
                            Screen.Machines -> {
                                if (status) waiting.forEach { MachineRequests(it, directory) }
                                if (idc) {
                                    Segments(listOf(tr(R.string.common_tab_status), tr(R.string.common_tab_profiles)),
                                        if (machineTab == 3) 1 else 0) { machineTab = if (it == 1) 3 else 0 }
                                } else UnderlineTabs(listOf(tr(R.string.common_tab_status), tr(R.string.common_tab_tasks), tr(R.string.common_tab_files), tr(R.string.common_tab_profiles), tr(R.string.common_tab_repair), tr(R.string.common_tab_net)), machineTab.coerceIn(0, 5)) { machineTab = it }
                                // Each sub-tab keeps its state (open folder, scroll) per machine while you switch away.
                                machineTabs.SaveableStateProvider("$machineTab:$active") { if (idc && machineTab != 3) {
                                    if (selected != null) RemoteCard(selected, directory, ::addSsh)
                                    else Caption(tr(R.string.common_state_no_machine_data))
                                } else when (machineTab) {
                                    0 -> { if (active.isNotEmpty()) ScreenWatchButton(active, activeName, Modifier.fillMaxWidth()); LiveMonitor() }
                                    1 -> LiveTasks(active)
                                    2 -> Files(active) { path -> editDevice = active; editPath = path; go(Screen.Code) }
                                    3 -> DeviceManager(active, remote, directory, prefill, { prefill = null }, { scope.launch { scroll.scrollTo(0) } }) { d -> setSettings { it.copy(activeDevice = d) } }
                                    4 -> RepairMaster(active, s.repairServer)
                                    else -> NetScreen(active)
                                } }
                            }
                            Screen.More -> MoreList(go) { askExit = true }
                            Screen.Code -> Unit
                            Screen.Settings -> Settings(theme, ui, { v -> setSettings { it.copy(uiScale = v) } }, s.lang, s.monoSize, s.tasksFirst,
                                { t -> setSettings { it.copy(theme = t.name) } }, {}, { l -> setSettings { it.copy(lang = l) } },
                                { m -> setSettings { it.copy(monoSize = m) } }, { setSettings { it.copy(tasksFirst = !it.tasksFirst) } })
                            Screen.Keys -> Keys()
                            Screen.Help -> Help { go(Screen.TroubleReport) }
                            Screen.About -> About()
                            Screen.Prompts -> Prompts { go(Screen.Tasks) }
                            Screen.Passwords -> Passwords()
                            Screen.TroubleReport -> TroubleReportScreen { back() }
                            Screen.UserReports -> UserReportsScreen()
                            Screen.Repair -> RepairExperienceScreen()
                            Screen.Donate -> DonateScreen()
                            else -> Unit
                        }
                    }
                }
            }
            Box(Modifier.onSizeChanged { navPx = it.height }) { Navigation(screen, idc) { go(it) } }
        }
    }
}

/** Header chip: dot (green when connected) + machine name; opens a list when there is more than one machine. */
private data class Choice(val id: String, val name: String, val color: Long, val online: Boolean? = null)

@Composable
private fun MachinePicker(devices: List<Choice>, active: String, pick: (String) -> Unit) {
    val p = LocalPalette.current
    var open by remember { mutableStateOf(false) }
    val online = devices.firstOrNull { it.id == active }?.online ?: (SshHub.conn.collectAsState().value is Conn.Online)
    val name = devices.firstOrNull { it.id == active }?.name ?: "—"
    Box {
        Row(Modifier.clip(RoundedCornerShape(20.dp)).background(p.surface).border(1.dp, p.line, RoundedCornerShape(20.dp))
            .clickable(role = Role.Button, enabled = devices.size > 1) { open = true }
            .semantics { contentDescription = name }
            .padding(start = 12.dp, end = if (devices.size > 1) 8.dp else 12.dp, top = 8.dp, bottom = 8.dp),
            verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(8.dp).clip(RoundedCornerShape(4.dp)).background(if (online) p.ok else p.muted))
            Spacer(Modifier.width(8.dp)); Txt(name.take(22), 14, bold = true, maxLines = 1)
            if (devices.size > 1) { Spacer(Modifier.width(4.dp)); Icon(Glyph.Down, p.muted, 16.dp) }
        }
        if (open) AppPopup(alignment = Alignment.TopEnd, offset = androidx.compose.ui.unit.IntOffset(0, 120),
            onDismissRequest = { open = false }, properties = PopupProperties(focusable = true)) {
            Column(Modifier.widthIn(min = 200.dp).heightIn(max = 440.dp).verticalScroll(rememberScrollState()).clip(RoundedCornerShape(16.dp)).background(p.raised)
                .border(1.dp, p.line, RoundedCornerShape(16.dp)).padding(6.dp)) {
                devices.forEach { d ->
                    Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp))
                        .then(if (d.id == active) Modifier.background(p.accentSoft) else Modifier)
                        .clickable { pick(d.id); open = false }.padding(horizontal = 12.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically) {
                        Box(Modifier.size(8.dp).clip(RoundedCornerShape(4.dp)).background(androidx.compose.ui.graphics.Color(d.color)))
                        Spacer(Modifier.width(10.dp)); Txt(d.name, 15, if (d.id == active) p.accent else p.ink, bold = d.id == active)
                    }
                }
            }
        }
    }
}

@Composable
private fun Navigation(screen: Screen, idc: Boolean, navigate: (Screen) -> Unit) {
    val p = LocalPalette.current
    val barShape = RoundedCornerShape(24.dp)
    Row(Modifier.padding(horizontal = 12.dp, vertical = 8.dp).fillMaxWidth().clip(barShape)
        .background(p.surface).border(1.dp, p.line, barShape).padding(horizontal = 4.dp, vertical = 4.dp)) {
        bottom.filterNot { idc && it == Screen.Terminal }.forEach { page ->
            val on = page == screen || (page == Screen.More && screen in nested)
            Column(
                Modifier.weight(1f).heightIn(min = 56.dp).clip(RoundedCornerShape(18.dp)).semantics { selected = on }
                    .clickable(role = Role.Tab) { navigate(page) }.padding(vertical = 5.dp),
                verticalArrangement = Arrangement.Center, horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Box(Modifier.clip(RoundedCornerShape(12.dp)).then(if (on) Modifier.background(p.accentSoft) else Modifier)
                    .padding(horizontal = 14.dp, vertical = 4.dp)) { Icon(glyph(page), if (on) p.accent else p.muted, 22.dp) }
                Spacer(Modifier.height(2.dp))
                Txt(tr(page.titleRes), 11, if (on) p.ink else p.muted, bold = on, maxLines = 1)
            }
        }
    }
}

@Composable
private fun MoreList(go: (Screen) -> Unit, exit: () -> Unit) {
    Section(tr(R.string.common_section_app))
    val context = LocalContext.current
    ListRow(Glyph.Shield, tr(R.string.common_row_passwords_title), tr(R.string.common_row_passwords_subtitle)) { go(Screen.Passwords) }
    ListRow(Glyph.Key, tr(R.string.common_row_keys_title), tr(R.string.common_row_keys_subtitle)) { go(Screen.Keys) }
    ListRow(Glyph.Gear, tr(R.string.common_row_settings_title), tr(R.string.common_row_settings_subtitle)) { go(Screen.Settings) }
    ListRow(Glyph.Help, tr(R.string.common_row_help_title), tr(R.string.common_row_help_subtitle)) { go(Screen.Help) }
    ListRow(Glyph.Info, tr(R.string.common_row_about_title), tr(R.string.common_row_about_subtitle)) { go(Screen.About) }
    ListRow(Glyph.Help, tr(R.string.report_trouble_title), tr(R.string.report_trouble_subtitle)) { go(Screen.TroubleReport) }
    ListRow(Glyph.Info, tr(R.string.donate_write_author), Donate.EMAIL) { Donate.writeAuthor(context) }
    ListRow(Glyph.Pulse, tr(R.string.donate_title), tr(R.string.donate_row_subtitle)) { go(Screen.Donate) }
    if (AuthorKey.has(context)) {
        ListRow(Glyph.Tasks, tr(R.string.report_author_title), tr(R.string.report_author_subtitle)) { go(Screen.UserReports) }
    }
    Section(tr(R.string.common_section_machine_work))
    ListRow(Glyph.Pulse, tr(R.string.common_nav_master_experience), tr(R.string.common_row_master_subtitle)) { go(Screen.Repair) }
    ListRow(Glyph.Tasks, tr(R.string.common_row_prompts_title), tr(R.string.common_row_prompts_subtitle)) { go(Screen.Prompts) }
    ListRow(Glyph.Folder, tr(R.string.common_row_files_title), tr(R.string.common_row_files_subtitle)) { go(Screen.Files) }
    ListRow(Glyph.Code, tr(R.string.common_row_editor_title), tr(R.string.common_row_editor_subtitle)) { go(Screen.Code) }
    Spacer(Modifier.height(4.dp))
    ListRow(Glyph.Exit, tr(R.string.common_row_exit_title), tr(R.string.common_row_exit_subtitle)) { exit() }
}

@Composable
private fun Dashboard(name: String, os: String, wide: Boolean, tasksFirst: Boolean, go: (Screen) -> Unit) {
    val device: @Composable () -> Unit = { LiveDeviceCard(go, name, os) }
    val task: @Composable () -> Unit = { LiveTaskCard(go) }
    val first = if (tasksFirst) task else device
    val second = if (tasksFirst) device else task
    if (wide) {
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Column(Modifier.weight(1f)) { first() }
            Column(Modifier.weight(1f)) { second() }
        }
    } else { first(); second() }
}

@Composable
private fun LockOffer() {
    val c = LocalContext.current
    val prefs = remember { c.getSharedPreferences("idc", 0) }
    var show by remember { mutableStateOf(!prefs.getBoolean("lock_offer_430", false) &&
        !AppPrefs.lockOn(c) && AppLock.deviceSecure(c)) }
    if (!show) return
    LaunchedEffect(Unit) { prefs.edit().putBoolean("lock_offer_430", true).apply() }
    Panel {
        Txt(tr(R.string.c430_lock), 16, bold = true)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Action(tr(R.string.common_action_no), Modifier.weight(1f)) { show = false }
            Action(tr(R.string.c430_enable), Modifier.weight(1f), kind = Kind.Primary) {
                AppPrefs.setLock(c, true)
                show = false
            }
        }
    }
}
