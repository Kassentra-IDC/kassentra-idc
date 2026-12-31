package com.kassentra.idc

import android.graphics.Paint
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.drawIntoCanvas
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.input.key.*
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInRoot
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalTextToolbar
import androidx.compose.ui.platform.TextToolbarStatus
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.text.PlatformTextStyle
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.text.style.LineHeightStyle
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.kassentra.idc.core.design.R
import kotlinx.coroutines.delay

/** Invisible input sink keeps two spaces so Backspace on an "empty" line still reaches us. */
private const val SENTINEL = "  "

private fun ctrlCode(c: Char): String? = when (c) {
    in 'a'..'z' -> (c - 'a' + 1).toChar().toString()
    in 'A'..'Z' -> (c - 'A' + 1).toChar().toString()
    ' ', '@', '2' -> "\u0000"
    '[', '3' -> "\u001b"
    '\\', '4' -> "\u001c"
    ']', '5' -> "\u001d"
    '^', '6' -> "\u001e"
    '_', '-', '7' -> "\u001f"
    '?', '8' -> "\u007f"
    else -> null
}

/**
 * Real terminal (P1.10б): SSH shell with a PTY (xterm-256color) drawn from the emulator grid.
 * Tap opens the keyboard, vertical swipe scrolls history (arrow keys in full-screen programs).
 * Long-press selects text on the grid (handles); Copy / Paste / Select all is Android's own floating
 * toolbar; pasting also works from the keyboard's clipboard. Keys, templates and history go straight into the live session.
 */
@Composable
fun Terminal(modifier: Modifier, deviceId: String, name: String, hasMetrics: Boolean, wide: Boolean, keyboard: Boolean) {
    val p = LocalPalette.current
    val context = LocalContext.current
    // The chosen agent session survives leaving the Terminal screen (saved as plain strings).
    var agentTarget by rememberSaveable(deviceId) { mutableStateOf<String?>(null) }
    var agentControl by rememberSaveable(deviceId) { mutableStateOf(false) }
    val agent = agentTarget?.let { AgentPick(it, agentControl) }
    val jump = AgentJump.request
    LaunchedEffect(deviceId, jump) {
        if (jump?.first == deviceId) { agentTarget = jump.second.target; agentControl = jump.second.control; AgentJump.request = null }
    }
    val key = agent?.key(deviceId) ?: deviceId
    var session by remember(key) { mutableStateOf(TermSessions.peek(key)) }
    var size by remember(deviceId) { mutableStateOf(0 to 0) }
    var history by remember { mutableStateOf(TermStore.history(context)) }
    var templates by remember { mutableStateOf(TermStore.templates(context)) }
    var stats by rememberSaveable { mutableStateOf(true) }
    var ctrl by rememberSaveable { mutableStateOf(false) }
    var alt by rememberSaveable { mutableStateOf(false) }
    var panel by rememberSaveable { mutableStateOf("") }
    // A short message in the header: the resource and its argument. The text itself is read here,
    // so plain code (click handlers, the keyboard) can set a message without Compose.
    var noticeId by remember { mutableStateOf(0) }
    var noticeArg by remember { mutableStateOf<Any?>(null) }
    val notice = if (noticeId == 0) "" else if (noticeArg == null) tr(noticeId) else tr(noticeId, noticeArg!!)
    var focused by remember { mutableStateOf(false) }
    var sink by remember { mutableStateOf(TextFieldValue(SENTINEL, TextRange(SENTINEL.length))) }
    val view = remember(key) { TermViewState() }
    val focus = remember { FocusRequester() }
    val ime = LocalSoftwareKeyboardController.current
    val clipboard = LocalClipboardManager.current

    LaunchedEffect(key, size) {
        val (c, r) = size
        if (c > 0 && r > 0) {
            // The keyboard and the key panel animate the height frame by frame. Every size change used to resize the
            // remote terminal (SIGWINCH), so tmux/the shell redrew many times and the text jumped. This effect restarts
            // on each change, so waiting here sends one resize when the layout has settled.
            if (session != null) delay(250)
            val s = TermSessions.obtain(context, key, deviceId, c, r, agent?.command())
            s.resize(c, r); session = s
        }
    }
    LaunchedEffect(noticeId, noticeArg) { if (noticeId != 0) { delay(3_000); noticeId = 0; noticeArg = null } }
    DisposableEffect(Unit) { onDispose { ime?.hide() } }

    fun openKeyboard() { focus.requestFocus(); ime?.show() }
    val selection = remember(session) { CommandSelection() }
    fun raw(s: String, selected: Boolean = false) {
        val t = session ?: return
        if (!t.online) { noticeId = R.string.term_notice_not_connected; noticeArg = null; return }
        view.offset = 0; view.clearSel()
        t.send(s)
        selection.sent(s, selected)?.let { history = TermStore.addHistory(context, history, it) }
    }
    fun mods() = 1 + (if (alt) 2 else 0) + (if (ctrl) 4 else 0)
    fun clearMods() { ctrl = false; alt = false }
    /** Cursor/editing keys: honours DECCKM (application cursor keys) and sticky CTRL/ALT as xterm modifiers. */
    fun key(final: Char, tilde: Int = 0) {
        val app = session?.emu?.cursorKeysApplicationMode == true
        val m = mods(); clearMods()
        raw(when {
            tilde > 0 -> if (m > 1) "\u001b[$tilde;$m~" else "\u001b[$tilde~"
            m > 1 -> "\u001b[1;$m$final"
            app -> "\u001bO$final"
            else -> "\u001b[$final"
        })
    }
    fun fkey(n: Int) {
        if (n <= 4) {
            val m = mods(); clearMods(); val f = "PQRS"[n - 1]
            raw(if (m > 1) "\u001b[1;$m$f" else "\u001bO$f")
        } else key('~', intArrayOf(15, 17, 18, 19, 20, 21, 23, 24)[n - 5])
    }
    /** Typed text: newline → CR (Enter), sticky CTRL/ALT apply to the first character. */
    fun type(text: String) {
        if (text.isEmpty()) return
        val s = text.replace("\r\n", "\r").replace('\n', '\r')
        val head = when {
            ctrl -> (if (alt) "\u001b" else "") + (ctrlCode(s[0]) ?: s[0].toString())
            alt -> "\u001b" + s[0]
            else -> null
        }
        if (head != null) { clearMods(); raw(head + s.substring(1)) } else raw(s)
    }
    /**
     * Text inserted at once by the keyboard (its clipboard, voice, a suggestion). Never executes:
     * a trailing newline is dropped; several lines go in only as bracketed paste.
     */
    fun insert(text: String) {
        val t = text.replace("\r\n", "\n").replace('\r', '\n').trimEnd('\n')
        when {
            t.isEmpty() -> Unit
            '\n' !in t -> type(t)
            session?.bracketedPaste == true -> raw("\u001b[200~" + t.replace('\n', '\r') + "\u001b[201~")
            else -> { noticeId = R.string.term_notice_no_multiline_paste; noticeArg = null }
        }
    }
    var draft by remember { mutableStateOf<String?>(null) }
    draft?.let { value ->
        AppDialog(onDismissRequest = { draft = null }) {
            Column {
                Field(value, { if ('\n' !in it && '\r' !in it) draft = it },
                    tr(R.string.help_label_command), true, mono = true, ltr = true)
                Action(tr(R.string.common_action_save), enabled = value.isNotBlank()) {
                    templates = TermStore.addTemplate(context, templates, value)
                    noticeId = R.string.term_notice_template_saved; noticeArg = value
                    draft = null
                    panel = "tpl"
                }
            }
        }
    }
    fun pick(cmd: String) {
        if (cmd.any { it.isISOControl() }) return
        clearMods()
        raw(cmd, selected = true)
        panel = ""
        openKeyboard()
    }

    val st = session?.state?.collectAsState()?.value
    // The phone slept or the network changed while the app was away: the terminal connects again when it is seen.
    val seen = androidx.compose.ui.platform.LocalWindowInfo.current.isWindowFocused
    LaunchedEffect(session, st, seen) { if (seen) session?.resume(context) }
    Column(modifier, verticalArrangement = Arrangement.spacedBy(6.dp)) {
            AgentBar(deviceId, agent, panelOpen = panel.isNotEmpty(), onOpened = { panel = "" }) { agentTarget = it?.target; agentControl = it?.control == true }
            Row(Modifier.weight(1f).fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Panel(Modifier.weight(1f).fillMaxHeight(), console = true) {
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        val (label, color) = when (st) {
                            null, TermSession.State.Connecting -> tr(R.string.term_state_connecting) to p.warn
                            is TermSession.State.Online -> st.route to p.ok
                            is TermSession.State.Closed -> st.reason to p.bad
                        }
                        Box(Modifier.size(8.dp).clip(RoundedCornerShape(4.dp)).background(if (notice.isNotEmpty()) p.info else color))
                        Spacer(Modifier.width(8.dp))
                        Txt(if (notice.isNotEmpty()) notice else label, 13, if (notice.isNotEmpty()) p.info else p.ink, mono = true, maxLines = 1,
                            modifier = Modifier.weight(1f))
                        val toggleLabel = if (stats) tr(R.string.term_action_hide_metrics) else tr(R.string.term_action_show_metrics)
                        Box(Modifier.size(32.dp).clip(RoundedCornerShape(16.dp))
                            .clickable(role = Role.Button, onClickLabel = toggleLabel) { stats = !stats }
                            .semantics { contentDescription = toggleLabel }, contentAlignment = Alignment.Center) {
                            Icon(Glyph.Down, p.muted, 16.dp, Modifier.rotate(if (stats) 180f else 0f))
                        }
                    }
                    if (stats && !wide && hasMetrics) {
                        val m = SshHub.metrics.collectAsState().value
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            MetricChip("CPU", m?.let { "${it.cpu.toInt()}%" } ?: "—", Modifier.weight(1f))
                            MetricChip("RAM", m?.let { if (it.memTotal > 0) "${it.memUsed * 100 / it.memTotal}%" else "—" } ?: "—", Modifier.weight(1f))
                            MetricChip(tr(R.string.term_metric_temp), m?.temps?.values?.maxOrNull()?.let { "${it.toInt()}°" } ?: "—", Modifier.weight(1f))
                        }
                    }
                    agent?.let { a ->
                        Txt(tr(R.string.term_session_line, a.target.substringBeforeLast(":"),
                            if (a.control) tr(R.string.term_session_control) else tr(R.string.term_session_view)),
                            12, if (a.control) p.warn else p.info, mono = true)
                    }
                    if (st is TermSession.State.Closed) KeyRow { TermKey(tr(R.string.term_action_reconnect)) { session?.reconnect(context) } }
                    // The terminal itself and its input stay left to right, whatever the language of the interface.
                    Box(Modifier.weight(1f).fillMaxWidth()) {
                        Ltr {
                        // Invisible input sink (IME + hardware keyboard → session). First child: lies under the terminal layers,
                        // so touches never reach it (otherwise a long-press opened its own paste menu).
                        BasicTextField(
                            value = sink,
                            onValueChange = { nv ->
                                val old = sink.text; val new = nv.text
                                var pre = 0
                                while (pre < old.length && pre < new.length && old[pre] == new[pre]) pre++
                                val dels = old.length - pre
                                if (dels > 0) raw("\u007f".repeat(dels))
                                val add = new.substring(pre)
                                if (add.length > 1) insert(add) else type(add)
                                // C419: clearing the field after every key restarted the keyboard, and it jumped from digits back to
                                // letters. The text stays (only the difference is sent); it is cleared when the spare characters for
                                // backspace are gone, when it gets long, and on Enter.
                                sink = if (nv.composition == null && (new.length < SENTINEL.length || new.length > 400))
                                    TextFieldValue(SENTINEL, TextRange(SENTINEL.length)) else nv
                            },
                            modifier = Modifier.size(1.dp).alpha(0f).focusRequester(focus)
                                .onFocusChanged { focused = it.isFocused }
                                .onPreviewKeyEvent { e ->
                                    if (e.type != KeyEventType.KeyDown) return@onPreviewKeyEvent false
                                    when (e.key) {
                                        Key.Enter, Key.NumPadEnter -> { type("\r"); sink = TextFieldValue(SENTINEL, TextRange(SENTINEL.length)) }
                                        Key.DirectionUp -> key('A')
                                        Key.DirectionDown -> key('B')
                                        Key.DirectionRight -> key('C')
                                        Key.DirectionLeft -> key('D')
                                        Key.MoveHome -> key('H')
                                        Key.MoveEnd -> key('F')
                                        Key.PageUp -> key('~', 5)
                                        Key.PageDown -> key('~', 6)
                                        Key.Delete -> key('~', 3)
                                        Key.Tab -> raw("\t")
                                        Key.Escape -> raw("\u001b")
                                        Key.F1, Key.F2, Key.F3, Key.F4, Key.F5, Key.F6, Key.F7, Key.F8, Key.F9, Key.F10, Key.F11, Key.F12 ->
                                            fkey(e.nativeKeyEvent.keyCode - android.view.KeyEvent.KEYCODE_F1 + 1)
                                        else -> {
                                            val u = e.nativeKeyEvent.getUnicodeChar(0)
                                            if ((e.isCtrlPressed || e.isAltPressed) && u > 0) {
                                                val c = u.toChar()
                                                raw((if (e.isAltPressed) "\u001b" else "") + (if (e.isCtrlPressed) ctrlCode(c) ?: c.toString() else c.toString()))
                                            } else return@onPreviewKeyEvent false
                                        }
                                    }
                                    true
                                },
                            keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None,
                                autoCorrectEnabled = false, keyboardType = KeyboardType.Text)
                        )
                        TermCanvas(Modifier.fillMaxSize(), session, view, focused,
                            onSize = { c, r -> if (size != c to r) size = c to r },
                            onTap = { openKeyboard() },
                            onAltScroll = { up -> key(if (up) 'A' else 'B') },
                            onCopy = { t -> clipboard.setText(AnnotatedString(t)); noticeId = R.string.term_notice_copied_chars; noticeArg = t.length },
                            onPaste = {
                                val t = clipboard.getText()?.text
                                if (t.isNullOrEmpty()) { noticeId = R.string.term_notice_clipboard_empty; noticeArg = null } else insert(t)
                            })
                        }
                        if (view.offset > 0) Box(Modifier.align(Alignment.BottomEnd)) {
                            TermKey(tr(R.string.term_action_scroll_bottom)) { view.offset = 0 }
                        }
                    }
                }
                if (stats && wide) {
                    Panel(Modifier.width(164.dp)) {
                        Txt(tr(R.string.term_section_metrics), bold = true)
                        Caption(if (hasMetrics) (SshHub.metrics.collectAsState().value?.shortLine() ?: "—") else tr(R.string.term_state_unavailable))
                    }
                }
            }
            when (panel) {
                "tpl" -> CmdList(
                    tr(R.string.term_title_templates),
                    tr(R.string.term_templates_hint),
                    templates, tr(R.string.term_templates_empty),
                    onTap = { pick(it) },
                    onLong = { templates = TermStore.removeTemplate(context, templates, it); noticeId = R.string.term_notice_template_removed; noticeArg = it },
                    onClose = { panel = "" })
                "hist" -> {
                    var confirm by remember { mutableStateOf(false) }
                    CmdList(
                        tr(R.string.term_title_history),
                        tr(R.string.term_history_hint),
                        history.asReversed().take(100), tr(R.string.term_history_empty),
                        onTap = { pick(it) }, onLong = null, onClose = { panel = "" },
                        action = if (history.isEmpty()) null else (if (confirm) tr(R.string.term_action_really_clear) else tr(R.string.term_action_clear)) to {
                            if (confirm) { history = TermStore.clearHistory(context); confirm = false } else confirm = true
                        })
                }
                "fn" -> KeyRow {
                    for (i in 1..12) TermKey("F$i") { fkey(i) }
                    TermKey("DEL") { key('~', 3) }
                    TermKey("INS") { key('~', 2) }
                    TermKey("Ctrl+D") { raw("\u0004") }
                    TermKey("Ctrl+L") { raw("\u000c") }
                    TermKey("Ctrl+Z") { raw("\u001a") }
                    TermKey("Ctrl+R") { raw("\u0012") }
                }
                "tmux" -> KeyRow {
                    val shortcuts = listOf(
                        "d" to tr(R.string.term_tmux_detach), "c" to tr(R.string.term_tmux_new_window),
                        "n" to tr(R.string.term_tmux_next_window), "p" to tr(R.string.term_tmux_prev_window),
                        "%" to tr(R.string.term_tmux_split_horizontal), "\"" to tr(R.string.term_tmux_split_vertical),
                        "o" to tr(R.string.term_tmux_next_pane), "[" to tr(R.string.term_tmux_copy_mode)
                    )
                    TermKey("Ctrl+B") { raw("\u0002") }
                    for ((k, label) in shortcuts) TermKey(label) { raw("\u0002" + k) }
                }
            }
            if (panel == "more") {
                // Everything that is not used every second, in a tidy grid (opened by "⋯").
                val grid: List<List<Pair<String, () -> Unit>>> = listOf(
                    listOf("★" to { draft = "" }, tr(R.string.term_title_templates) to { panel = "tpl" },
                        tr(R.string.term_action_history) to { panel = "hist" }, "⌨" to { panel = ""; if (keyboard) ime?.hide() else openKeyboard() }),
                    listOf((if (alt) "ALT ●" else "ALT") to { alt = !alt }, "^C" to { clearMods(); raw("\u0003") },
                        "HOME" to { key('H') }, "END" to { key('F') }),
                    listOf("PGUP" to { key('~', 5) }, "PGDN" to { key('~', 6) }, "Fn" to { panel = "fn" }, "tmux" to { panel = "tmux" }),
                    listOf("-" to { type("-") }, "/" to { type("/") }, "|" to { type("|") }, "~" to { type("~") }),
                )
                Ltr {
                    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        grid.forEach { row ->
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                row.forEach { (label, run) -> TermKey(label, active = label.startsWith("ALT") && alt, modifier = Modifier.weight(1f)) { run() } }
                            }
                        }
                    }
                }
            }
            // The main row always fits the screen: no scrolling. The keys keep the left-to-right order.
            Ltr {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    val w = Modifier.weight(1f)
                    TermKey("ESC", modifier = w) { clearMods(); raw("\u001b") }
                    TermKey("TAB", modifier = w) { clearMods(); raw("\t") }
                    TermKey(if (ctrl) "CTRL●" else "CTRL", active = ctrl, modifier = Modifier.weight(1.3f)) { ctrl = !ctrl }
                    TermKey("↑", modifier = w) { key('A') }
                    TermKey("↓", modifier = w) { key('B') }
                    TermKey("←", modifier = w) { key('D') }
                    TermKey("→", modifier = w) { key('C') }
                    TermKey(if (panel == "more") "✕" else "⋯", active = panel == "more" || alt, modifier = w) { panel = if (panel == "more") "" else "more" }
                }
            }
        }
}

/**
 * Emulator grid on a canvas. Selection works on the grid cells themselves (exact, any text, survives
 * the keyboard opening/closing and new output); the Copy / Paste / Select all menu is Android's own
 * floating text toolbar. Long-press: select the word (or open Paste on an empty place); drag the
 * handles to adjust; tap: clear the selection (or open the keyboard). Vertical swipe: history.
 */
@OptIn(ExperimentalComposeUiApi::class)
@Composable
private fun TermCanvas(modifier: Modifier, session: TermSession?, view: TermViewState, focused: Boolean,
    onSize: (Int, Int) -> Unit, onTap: () -> Unit, onAltScroll: (Boolean) -> Unit,
    onCopy: (String) -> Unit, onPaste: () -> Unit) {
    val p = LocalPalette.current
    val mono = LocalMonoSize.current
    val context = LocalContext.current
    val density = LocalDensity.current
    val toolbar = LocalTextToolbar.current
    val fonts = remember {
        context.resources.getFont(com.kassentra.idc.core.design.R.font.noto_mono) to context.resources.getFont(com.kassentra.idc.core.design.R.font.noto_mono_bold)
    }
    val uiScale = LocalUiScale.current
    val metrics = remember(mono, density.density, density.fontScale, uiScale) {
        val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply { typeface = fonts.first; textSize = with(density) { mono.sp.toPx() } / uiScale }
        TermMetrics(paint, fonts.first, fonts.second, 3 * density.density)
    }
    val colors = remember(p) { TermColors(p.ink.toArgb(), p.console.toArgb(), p.accent.toArgb(), p.console.luminance() > .5f) }
    val painter = remember { TermPainter() }
    val ver = session?.version?.collectAsState()
    val v = ver?.value
    val text = remember(session, v, view.offset) { session?.let { visibleText(it, view.offset) }.orEmpty() }
    var origin by remember { mutableStateOf(Offset.Zero) }
    val shiftY = remember { floatArrayOf(0f) }
    val boxH = remember { floatArrayOf(0f) }
    val handleR = with(density) { 11.dp.toPx() }
    val handleTouch = with(density) { 28.dp.toPx() }
    val cw = metrics.cellW; val ch = metrics.cellH
    // Blinking block cursor while the keyboard is active; new output shows it again at once.
    var blinkOn by remember { mutableStateOf(true) }
    val still = reducedMotion()
    painter.cursorShape = CursorPref.load(LocalContext.current)
    // A soft blink: a long "on", a short "off"; none with less motion. New output or typing shows it again at once.
    LaunchedEffect(focused, v, still) { blinkOn = true; if (focused && !still) while (true) { delay(900); blinkOn = false; delay(400); blinkOn = true } }

    // New output scrolls the selected text up: move the selection with it.
    LaunchedEffect(session, v) {
        val s = session ?: return@LaunchedEffect
        val sc = s.emu.scrollCounter
        val d = sc - view.mark; view.mark = sc
        if (d != 0 && view.selA != null) {
            view.selA = view.selA?.let { intArrayOf(it[0] - d, it[1]) }; view.selB = view.selB?.let { intArrayOf(it[0] - d, it[1]) }
        }
    }
    DisposableEffect(Unit) { onDispose { toolbar.hide() } }

    fun cell(o: Offset, s: TermSession) = intArrayOf(((o.y - shiftY[0]) / ch).toInt().coerceIn(0, s.rows - 1) - view.offset,
        (o.x / cw).toInt().coerceIn(0, s.cols - 1))
    fun startPoint(r: IntArray) = Offset(r[1] * cw, (r[0] + view.offset + 1) * ch)
    fun endPoint(r: IntArray) = Offset((r[3] + 1) * cw, (r[2] + view.offset + 1) * ch)
    fun showMenu(s: TermSession) {
        val r = view.range()
        val rect = if (r != null) Rect(0f, (r[0] + view.offset) * ch, s.cols * cw, (r[2] + view.offset + 1) * ch)
            else Rect(0f, 0f, s.cols * cw, ch)
        fun selectAll() {
            val hist = synchronized(s.lock) { s.emu.screen.activeTranscriptRows }
            view.selA = intArrayOf(-hist, 0); view.selB = intArrayOf(s.rows - 1, s.cols - 1); view.mark = s.emu.scrollCounter
            showMenu(s)
        }
        toolbar.showMenu(rect.translate(origin),
            onCopyRequested = if (r == null) null else ({
                val t = synchronized(s.lock) { s.emu.getSelectedText(r[1], r[0], r[3], r[2]) }.orEmpty()
                view.clearSel(); toolbar.hide(); onCopy(t)
            }),
            onPasteRequested = { view.clearSel(); toolbar.hide(); onPaste() },
            onCutRequested = null,
            onSelectAllRequested = { selectAll() })
    }
    /** Extending a selection with the finger at the top or bottom edge scrolls the history, so a long text can be selected. */
    fun edgeScroll(y: Float, s: TermSession): Boolean {
        if (s.emu.isAlternateScreen) return false
        val max = synchronized(s.lock) { s.emu.screen.activeTranscriptRows }
        return when {
            y < ch && view.offset < max -> { view.offset++; true }
            y > boxH[0] - ch && view.offset > 0 -> { view.offset--; true }
            else -> false
        }
    }
    /** Long-press: select the word under the finger; an empty place selects nothing and offers Paste. */
    fun selectWord(o: Offset, s: TermSession) {
        val c = cell(o, s); val cells = rowCells(s, c[0])
        var col = c[1]; if (cells[col] == 0 && col > 0) col--
        if (cells[col] == ' '.code) { view.clearSel(); showMenu(s); return }
        var a = col; var b = col
        while (a > 0 && cells[a - 1] != ' '.code) a--
        while (b < s.cols - 1 && cells[b + 1] != ' '.code) b++
        view.selA = intArrayOf(c[0], a); view.selB = intArrayOf(c[0], b); view.mark = s.emu.scrollCounter
    }

    Box(
        modifier
            .onGloballyPositioned { origin = it.positionInRoot() }
            .onSizeChanged { sz ->
                boxH[0] = sz.height.toFloat()
                onSize((sz.width / cw).toInt().coerceAtLeast(10), (sz.height / ch).toInt().coerceAtLeast(4))
            }
            .semantics { testTagsAsResourceId = true; contentDescription = text }
            .testTag("kassentra-terminal")
            .pointerInput(session) {
                awaitEachGesture {
                    val down = awaitFirstDown(requireUnconsumed = false)
                    val s = session ?: return@awaitEachGesture
                    // 1) dragging a selection handle: the other end stays put
                    val r = view.range()
                    val handle = when {
                        r == null -> 0
                        (down.position - (startPoint(r) + Offset(-handleR, handleR))).getDistance() < handleTouch -> 1
                        (down.position - (endPoint(r) + Offset(handleR, handleR))).getDistance() < handleTouch -> 2
                        else -> 0
                    }
                    if (handle != 0 && r != null) {
                        toolbar.hide(); down.consume()
                        val anchor = if (handle == 1) intArrayOf(r[2], r[3]) else intArrayOf(r[0], r[1])
                        val lift = Offset(0f, -ch * 0.8f)   // finger is below the text line
                        var at = down.position
                        while (true) {
                            val ev = withTimeoutOrNull(80) { awaitPointerEvent() }
                            if (ev == null) { if (edgeScroll(at.y, s)) { view.selA = anchor; view.selB = cell(at + lift, s) }; continue }
                            val c = ev.changes.firstOrNull { it.id == down.id } ?: break
                            if (!c.pressed) break
                            at = c.position
                            c.consume(); edgeScroll(at.y, s); view.selA = anchor; view.selB = cell(at + lift, s)
                        }
                        showMenu(s); return@awaitEachGesture
                    }
                    // 2) tap / long-press (select) / vertical swipe (history or arrow keys)
                    var dragging = false; var far = false; var long = false; var lastY = down.position.y; var lastPos = down.position
                    while (true) {
                        val ev = when {
                            long -> withTimeoutOrNull(80) { awaitPointerEvent() }
                            far -> awaitPointerEvent()
                            else -> withTimeoutOrNull(viewConfiguration.longPressTimeoutMillis) { awaitPointerEvent() }
                        }
                        if (ev == null) {
                            if (!long) { long = true; toolbar.hide(); selectWord(down.position, s) }
                            else if (view.selA != null && lastPos != down.position && edgeScroll(lastPos.y, s)) view.selB = cell(lastPos, s)
                            continue
                        }
                        val c = ev.changes.firstOrNull { it.id == down.id } ?: break
                        if (!c.pressed) {
                            when {
                                long -> showMenu(s)
                                // after scrolling, the copy menu comes back for the text that is still selected
                                dragging || far -> if (view.selA != null) showMenu(s)
                                // a tap first brings the menu back; a second tap clears the selection
                                view.selA != null && toolbar.status != TextToolbarStatus.Shown -> showMenu(s)
                                view.selA != null || toolbar.status == TextToolbarStatus.Shown -> { view.clearSel(); toolbar.hide() }
                                else -> onTap()
                            }
                            break
                        }
                        val dist = c.position - down.position
                        if (long) {   // keep the finger down and drag: extend the selection like Android
                            if (view.selA != null && dist.getDistance() > viewConfiguration.touchSlop) {
                                lastPos = c.position; edgeScroll(c.position.y, s); view.selB = cell(c.position, s); c.consume()
                            }
                            continue
                        }
                        if (dist.getDistance() > viewConfiguration.touchSlop) far = true
                        if (!dragging && far && kotlin.math.abs(dist.y) > kotlin.math.abs(dist.x)) { dragging = true; toolbar.hide() }
                        if (dragging) {
                            c.consume()
                            view.drag += c.position.y - lastY
                            while (kotlin.math.abs(view.drag) >= ch) {
                                val downward = view.drag > 0
                                view.drag += if (downward) -ch else ch
                                if (s.emu.isAlternateScreen) onAltScroll(downward)
                                else {
                                    val max = synchronized(s.lock) { s.emu.screen.activeTranscriptRows }
                                    view.offset = (view.offset + if (downward) 1 else -1).coerceIn(0, max)
                                }
                            }
                        }
                        lastY = c.position.y
                    }
                    view.drag = 0f
                }
            }
    ) {
        Canvas(Modifier.fillMaxSize().clipToBounds()) {
            ver?.value  // redraw on new output
            val s = session ?: return@Canvas
            val cursorOn = s.online && (!focused || blinkOn)  // no connection, no cursor: nothing can be typed
            val visible = (size.height / ch).toInt().coerceAtLeast(1)
            val hidden = if (view.offset == 0) (s.emu.cursorRow + 1 - visible).coerceAtLeast(0) else 0
            val shift = -hidden * ch; shiftY[0] = shift
            drawIntoCanvas { c -> c.nativeCanvas.save(); c.nativeCanvas.translate(0f, shift)
                painter.draw(c.nativeCanvas, s, view, metrics, colors, cursorOn); c.nativeCanvas.restore() }
            view.range()?.let { r ->   // Android-style teardrop handles
                val a = startPoint(r); val b = endPoint(r)
                drawCircle(p.accent, handleR, a + Offset(-handleR, handleR))
                drawRect(p.accent, Offset(a.x - handleR, a.y), androidx.compose.ui.geometry.Size(handleR, handleR))
                drawCircle(p.accent, handleR, b + Offset(handleR, handleR))
                drawRect(p.accent, b, androidx.compose.ui.geometry.Size(handleR, handleR))
            }
        }
    }
}

/** Vertical list of commands (templates / history): one line each, with a short explanation. */
@Composable
private fun CmdList(title: String, hint: String, items: List<String>, empty: String,
    onTap: (String) -> Unit, onLong: ((String) -> Unit)?, onClose: () -> Unit, action: Pair<String, () -> Unit>? = null) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(12.dp)
    Column(Modifier.fillMaxWidth().clip(shape).background(p.surface).border(1.dp, p.line, shape).padding(10.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Txt(title, 15, bold = true, modifier = Modifier.weight(1f))
            action?.let { (label, run) -> TermKey(label) { run() } }
            TermKey("✕") { onClose() }
        }
        Txt(hint, 12, p.muted)
        if (items.isEmpty()) Txt(empty, 13, p.muted)
        Column(Modifier.fillMaxWidth().heightIn(max = 200.dp).verticalScroll(rememberScrollState())) {
            for (cmd in items) {
                Ltr {
                    Box(Modifier.fillMaxWidth().heightIn(min = 44.dp)
                        .pointerInput(cmd) { detectTapGestures(onTap = { onTap(cmd) }, onLongPress = { onLong?.invoke(cmd) }) }
                        .padding(horizontal = 6.dp), contentAlignment = Alignment.CenterStart) {
                        BasicText(cmd, maxLines = 1, overflow = TextOverflow.Ellipsis,
                            style = TextStyle(color = p.ink, fontFamily = MonoFamily, fontSize = 14.sp))
                    }
                }
                Box(Modifier.fillMaxWidth().height(1.dp).background(p.line))
            }
        }
    }
}

/** Horizontally scrollable key row; fades with ‹ › show that more keys are off-screen. */
@Composable
private fun KeyRow(content: @Composable RowScope.() -> Unit) {
    val p = LocalPalette.current
    val s = rememberScrollState()
    val clear = Color.Transparent
    Ltr {
        Box(Modifier.fillMaxWidth()) {
            Row(Modifier.fillMaxWidth().horizontalScroll(s), horizontalArrangement = Arrangement.spacedBy(4.dp), content = content)
            if (s.canScrollForward) Box(Modifier.align(Alignment.CenterEnd).width(40.dp).height(48.dp)
                .background(androidx.compose.ui.graphics.Brush.horizontalGradient(listOf(clear, p.base))),
                contentAlignment = Alignment.CenterEnd) { Txt("›", 24, p.accent, bold = true) }
            if (s.canScrollBackward) Box(Modifier.align(Alignment.CenterStart).width(32.dp).height(48.dp)
                .background(androidx.compose.ui.graphics.Brush.horizontalGradient(listOf(p.base, clear))),
                contentAlignment = Alignment.CenterStart) { Txt("‹", 24, p.accent, bold = true) }
        }
    }
}

@Composable
private fun TermKey(label: String, active: Boolean = false, modifier: Modifier = Modifier, onClick: () -> Unit) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(10.dp)
    Box(
        modifier.sizeIn(minWidth = 36.dp, minHeight = 46.dp).clip(shape)
            .then(if (active) Modifier.background(p.accentSoft) else Modifier.background(p.raised))
            .border(1.dp, if (active) p.accent else p.line, shape)
            .clickable(role = Role.Button, onClick = onClick)
            .padding(horizontal = 4.dp),
        contentAlignment = Alignment.Center
    ) {
        Txt(label, size = 14, color = if (active) p.accent else p.ink, mono = true, bold = active, maxLines = 1)
    }
}

/** Equal-width metric chip for the terminal header. */
@Composable
private fun MetricChip(label: String, value: String, modifier: Modifier) {
    val p = LocalPalette.current
    Row(modifier.clip(RoundedCornerShape(10.dp)).background(p.raised).padding(horizontal = 10.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Txt(label, 11, p.muted, mono = true, maxLines = 1)
        Spacer(Modifier.weight(1f))
        Txt(value, 13, p.ink, mono = true, bold = true, maxLines = 1)
    }
}
