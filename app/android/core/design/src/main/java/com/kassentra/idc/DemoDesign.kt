package com.kassentra.idc

import androidx.compose.ui.layout.positionInParent

import androidx.compose.ui.layout.onGloballyPositioned

import androidx.compose.ui.layout.onSizeChanged

import android.provider.Settings
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.SizeTransform
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.runtime.*
import androidx.compose.animation.core.tween
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.Popup
import androidx.compose.ui.window.PopupProperties
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.ExperimentalTextApi
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontVariation
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.kassentra.idc.core.design.R

/*
 * Kassentra design system (C183).
 * One brand theme taken from the logo (deep night navy, signal cyan, white), plus a light and a neutral graphite
 * variant. Button roles are explicit: Primary (one main action per block), Normal, Danger (destructive), and
 * selected toggles. Headings use the display face (Exo 2, close to the wordmark); body text stays Noto Sans.
 */
enum class Theme(val labelRes: Int) {
    Dark(R.string.set_theme_name_kassentra),
    Light(R.string.set_theme_name_pearl),
    System(R.string.set_theme_name_graphite),
}

/** C354: two themes plus "as the phone". The old dark themes (Kassentra, Graphite) become the dark one. */
fun themeOf(name: String?): Theme = when (name) {
    "Light" -> Theme.Light
    "System" -> Theme.System
    else -> Theme.Dark
}

data class Palette(
    val base: Color, val glow: Color, val surface: Color, val raised: Color, val line: Color,
    val ink: Color, val muted: Color, val accent: Color, val accent2: Color, val onAccent: Color,
    val console: Color, val round: Int,
    val ok: Color, val warn: Color, val bad: Color, val info: Color,
    val dark: Boolean = true,
    /** Between [warn] and [bad]: soon a problem. */
    val high: Color = Color(0xfffb923c),
) {
    /** C354: one solid accent, no gradients. Kept as a brush for older call sites. */
    val gradient: Brush get() = SolidColor(accent)
    val accentSoft: Color get() = accent.copy(alpha = if (dark) .14f else .10f)
    /** Kept for older call sites: outline of a normal button. */
    val buttonLine: Color get() = line
}

private val DarkPalette = Palette(
    base = Color(0xff0e1014), glow = Color(0xff0e1014), surface = Color(0xff16191e), raised = Color(0xff1d2128),
    line = Color(0xff272c34), ink = Color(0xffeceff3), muted = Color(0xff8d96a3),
    accent = Color(0xff2ee3f5), accent2 = Color(0xff2ee3f5), onAccent = Color(0xff03191c),
    console = Color(0xff0b0d10), round = 16,
    ok = Color(0xff4ade80), warn = Color(0xfffbbf24), bad = Color(0xfff87171), info = Color(0xff60a5fa))

private val LightPalette = Palette(
    base = Color(0xfff6f5f2), glow = Color(0xfff6f5f2), surface = Color(0xffffffff), raised = Color(0xfff0efeb),
    line = Color(0xffe3e1db), ink = Color(0xff14161a), muted = Color(0xff5e6570),
    accent = Color(0xff067a8a), accent2 = Color(0xff067a8a), onAccent = Color(0xffffffff),
    console = Color(0xfff3f2ee), round = 16,
    ok = Color(0xff15803d), warn = Color(0xffb45309), bad = Color(0xffc2393b), info = Color(0xff1d4ed8), dark = false, high = Color(0xffc2410c))

/** [systemDark] decides the "as the phone" theme. */
fun palette(theme: Theme, systemDark: Boolean = true): Palette = when (theme) {
    Theme.Dark -> DarkPalette
    Theme.Light -> LightPalette
    Theme.System -> if (systemDark) DarkPalette else LightPalette
}

// Bundled fonts: OEM font overrides (e.g. OPPO serif) must not replace UI or monospace terminal text.
val SansFamily = FontFamily(
    Font(R.font.noto_sans, FontWeight.Normal),
    Font(R.font.noto_sans_bold, FontWeight.SemiBold),
    Font(R.font.noto_sans_bold, FontWeight.Bold)
)

val MonoFamily = FontFamily(
    Font(R.font.noto_mono, FontWeight.Normal),
    Font(R.font.noto_mono_bold, FontWeight.SemiBold),
    Font(R.font.noto_mono_bold, FontWeight.Bold)
)

/** Display face for titles and big numbers: Exo 2 (OFL), static SemiBold/Bold cut from the variable font
 *  (variation settings on resource fonts were ignored on the test phone). */
val DisplayFamily = FontFamily(
    Font(R.font.kassentra_display_semibold, FontWeight.SemiBold),
    Font(R.font.kassentra_display_bold, FontWeight.Bold),
)

val OnlineColor = Color(0xff34d399)

val LocalPalette = staticCompositionLocalOf { palette(Theme.Dark) }

val LocalMonoSize = staticCompositionLocalOf { 14 }

/** Interface text size chosen in Settings (multiplies the system font scale). */
val LocalUiScale = staticCompositionLocalOf { 1f }
val UiScales = listOf(0.85f, 1f, 1.12f, 1.25f)

/**
 * Technical text: a path, an address, a key, a command or a line of code. It stays left to right whatever the
 * language of the interface, so the signs are not swapped around the text.
 */
@Composable
fun Ltr(content: @Composable () -> Unit) {
    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr, content = content)
}

/**
 * A dialog in a window of its own. The window does not inherit the values of the screen, so the language,
 * the direction, the palette and the text scale are taken here and given to the dialog again.
 */
@Composable
fun AppDialog(onDismissRequest: () -> Unit, wide: Boolean = false, content: @Composable () -> Unit) {
    val lang = LocalAppLanguage.current
    val palette = LocalPalette.current
    val mono = LocalMonoSize.current
    val ui = LocalUiScale.current
    val density = LocalDensity.current
    val direction = LocalLayoutDirection.current
    val properties = if (wide) DialogProperties(usePlatformDefaultWidth = false) else DialogProperties()
    Dialog(onDismissRequest = onDismissRequest, properties = properties) {
        CompositionLocalProvider(
            LocalAppLanguage provides lang, LocalPalette provides palette, LocalMonoSize provides mono,
            LocalUiScale provides ui, LocalDensity provides density, LocalLayoutDirection provides direction,
            content = content,
        )
    }
}

/** A popup in a window of its own: it gets the language, direction, palette and text scale of the screen as well. */
@Composable
fun AppPopup(
    alignment: Alignment,
    offset: IntOffset,
    onDismissRequest: () -> Unit,
    properties: PopupProperties = PopupProperties(),
    content: @Composable () -> Unit,
) {
    val lang = LocalAppLanguage.current
    val palette = LocalPalette.current
    val mono = LocalMonoSize.current
    val ui = LocalUiScale.current
    val density = LocalDensity.current
    val direction = LocalLayoutDirection.current
    Popup(alignment = alignment, offset = offset, onDismissRequest = onDismissRequest, properties = properties) {
        CompositionLocalProvider(
            LocalAppLanguage provides lang, LocalPalette provides palette, LocalMonoSize provides mono,
            LocalUiScale provides ui, LocalDensity provides density, LocalLayoutDirection provides direction,
            content = content,
        )
    }
}

/** C370: terminal cursor: 0 = line under the letter, 1 = block, 2 = bar before the letter. */
object CursorPref {
    var shape by mutableIntStateOf(-1)
    fun load(c: android.content.Context): Int {
        if (shape < 0) shape = c.getSharedPreferences("app_prefs", android.content.Context.MODE_PRIVATE).getInt("cursor", 0)
        return shape
    }
    fun set(c: android.content.Context, v: Int) { shape = v; c.getSharedPreferences("app_prefs", android.content.Context.MODE_PRIVATE).edit().putInt("cursor", v).apply() }
}

/** C354: the owner's choice for motion: 0 = as the phone, 1 = less, 2 = full. */
object MotionPref { var mode by mutableIntStateOf(-1) }

/** Decorative motion stops when the owner asks for less, or when the phone's "remove animations" is on. */
@Composable
fun reducedMotion(): Boolean {
    val c = LocalContext.current
    if (MotionPref.mode < 0) MotionPref.mode = c.getSharedPreferences("app_prefs", android.content.Context.MODE_PRIVATE).getInt("motion", 0)
    val system = remember { runCatching { Settings.Global.getFloat(c.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) == 0f }.getOrDefault(false) }
    return when (MotionPref.mode) { 1 -> true; 2 -> false; else -> system }
}

/** One setting that is on or off: title, a short line under it and a switch; the whole row is the target. */
@Composable
fun SwitchRow(title: String, note: String?, on: Boolean, enabled: Boolean = true, toggle: () -> Unit) {
    val p = LocalPalette.current
    Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp))
        .clickable(enabled = enabled, role = Role.Switch, onClick = toggle)
        .semantics { this.selected = on }.padding(vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Txt(title, 15, if (enabled) p.ink else p.muted)
            if (note != null) Caption(note)
        }
        Spacer(Modifier.width(12.dp))
        Box(Modifier.size(width = 46.dp, height = 28.dp).clip(RoundedCornerShape(14.dp))
            .background(if (on) p.accent else p.raised).border(1.dp, if (on) p.accent else p.line, RoundedCornerShape(14.dp)),
            contentAlignment = if (on) Alignment.CenterEnd else Alignment.CenterStart) {
            Box(Modifier.padding(3.dp).size(22.dp).clip(RoundedCornerShape(11.dp)).background(if (on) p.onAccent else p.muted))
        }
    }
}

@Composable
fun Txt(
    value: String, size: Int = 15, color: Color = LocalPalette.current.ink,
    bold: Boolean = false, mono: Boolean = false, modifier: Modifier = Modifier, maxLines: Int = Int.MAX_VALUE,
    display: Boolean = false, overflow: TextOverflow = TextOverflow.Ellipsis,
) {
    BasicText(value, modifier, maxLines = maxLines, overflow = overflow, style = TextStyle(
        color = color, fontSize = size.sp, lineHeight = (size + if (display) 4 else 6).sp,
        fontWeight = if (display) (if (bold) FontWeight.Bold else FontWeight.SemiBold) else if (bold) FontWeight.SemiBold else FontWeight.Normal,
        fontFamily = when { mono -> MonoFamily; display -> DisplayFamily; else -> SansFamily },
        // C402: in Hebrew and Arabic a line that starts with a Latin name (Kassentra IDC, sshj) must still read
        // and align right to left; mono text (paths, commands, keys) stays left to right.
        textDirection = when {
            mono -> androidx.compose.ui.text.style.TextDirection.Ltr
            LocalLayoutDirection.current == LayoutDirection.Rtl -> androidx.compose.ui.text.style.TextDirection.Rtl
            else -> androidx.compose.ui.text.style.TextDirection.Content
        },
    ))
}

@Composable
fun Heading(value: String, size: Int = 22) {
    Txt(value, size, bold = size >= 24, display = true, modifier = Modifier.semantics { heading() })
}

@Composable
fun Caption(value: String, color: Color = LocalPalette.current.muted) = Txt(value, 13, color)

/** Section title between blocks, with an optional small trailing action. */
@Composable
fun Section(title: String, trailing: (@Composable () -> Unit)? = null) {
    Row(Modifier.fillMaxWidth().padding(top = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Txt(title, 17, display = true, modifier = Modifier.weight(1f).semantics { heading() })
        trailing?.invoke()
    }
}

/** Title row with a visible back button for nested screens. */
@Composable
fun BackBar(title: String, onBack: () -> Unit) {
    val p = LocalPalette.current
    val label = tr(R.string.common_action_back)
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Box(
            Modifier.size(44.dp).clip(RoundedCornerShape(22.dp)).background(p.surface)
                .border(1.dp, p.line, RoundedCornerShape(22.dp))
                .clickable(role = Role.Button, onClickLabel = label, onClick = onBack)
                .semantics { contentDescription = label },
            contentAlignment = Alignment.Center
        ) { Icon(Glyph.Back, p.ink, 20.dp) }
        Spacer(Modifier.width(12.dp))
        Heading(title, size = 24)
    }
}

@Composable
fun Panel(
    modifier: Modifier = Modifier,
    console: Boolean = false,
    highlight: Boolean = false,
    content: @Composable ColumnScope.() -> Unit
) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(p.round.dp)
    Column(
        modifier.fillMaxWidth().clip(shape)
            .background(if (console) p.console else p.surface)
                        .border(1.dp, if (highlight) p.accent.copy(alpha = .55f) else p.line, shape).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp), content = content
    )
}

enum class Kind { Normal, Primary, Danger }

/**
 * Button. [kind] gives the role (Primary = the one main action, Danger = destructive); [selected] is only for
 * toggles and segments (tinted, not filled), so "chosen" never looks like "press me".
 */
@Composable
fun Action(
    label: String, modifier: Modifier = Modifier,
    selected: Boolean = false, enabled: Boolean = true, dot: Color? = null, kind: Kind = Kind.Normal,
    icon: Glyph? = null, onClick: () -> Unit
) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(14.dp)
    val fg = when {
        !enabled -> p.muted.copy(alpha = .7f)
        kind == Kind.Primary -> p.onAccent
        kind == Kind.Danger -> p.bad
        selected -> p.accent
        else -> p.ink
    }
    val bg: Modifier = when {
        kind == Kind.Primary && enabled -> Modifier.background(p.gradient)
        kind == Kind.Primary -> Modifier.background(p.raised)
        selected -> Modifier.background(p.accentSoft)
        else -> Modifier.background(p.raised)
    }
    val border = when {
        kind == Kind.Primary -> Color.Transparent
        kind == Kind.Danger -> p.bad.copy(alpha = .45f)
        selected -> p.accent.copy(alpha = .8f)
        else -> p.line
    }
    Box(
        modifier.heightIn(min = 48.dp).clip(shape).then(bg).border(1.dp, border, shape)
            .semantics { if (selected) this.selected = true }
            .clickable(enabled = enabled, role = Role.Button, onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 10.dp),
        contentAlignment = Alignment.Center
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (dot != null) {
                Box(Modifier.size(8.dp).clip(RoundedCornerShape(4.dp)).background(dot))
                Spacer(Modifier.width(8.dp))
            }
            if (icon != null) { Icon(icon, fg, 18.dp); Spacer(Modifier.width(8.dp)) }
            Txt(label, 14, fg, bold = kind == Kind.Primary || selected, maxLines = 1)
        }
    }
}

/** Segmented control: equal parts in one rounded track. */
@Composable
fun Segments(options: List<String>, selected: Int, onSelect: (Int) -> Unit) {
    val p = LocalPalette.current
    Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.surface)
        .border(1.dp, p.line, RoundedCornerShape(14.dp)).padding(4.dp), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        options.forEachIndexed { i, o ->
            val on = i == selected
            Box(Modifier.weight(1f).heightIn(min = 40.dp).clip(RoundedCornerShape(10.dp))
                .then(if (on) Modifier.background(p.raised).border(1.dp, p.accent.copy(alpha = .6f), RoundedCornerShape(10.dp)) else Modifier)
                .semantics { this.selected = on }.clickable(role = Role.Tab) { onSelect(i) }.padding(horizontal = 6.dp),
                contentAlignment = Alignment.Center) {
                Txt(o, 14, if (on) p.ink else p.muted, bold = on, maxLines = 1)
            }
        }
    }
}

/**
 * Segmented control that wraps its parts into short rows instead of cutting the labels on a narrow phone.
 * Every row fills the width, so the last row has wider parts; no horizontal scrolling, RTL follows the language.
 */
@Composable
fun SegmentsGrid(options: List<String>, selected: Int, perRow: Int = 3, onSelect: (Int) -> Unit) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(14.dp)
    Column(Modifier.fillMaxWidth().clip(shape).background(p.surface)
        .border(1.dp, p.line, shape).padding(4.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp)) {
        options.chunked(perRow.coerceAtLeast(1)).forEachIndexed { rowIndex, row ->
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                row.forEachIndexed { column, o ->
                    val i = rowIndex * perRow.coerceAtLeast(1) + column
                    val on = i == selected
                    Box(Modifier.weight(1f).heightIn(min = 40.dp).clip(RoundedCornerShape(10.dp))
                        .then(if (on) Modifier.background(p.raised).border(1.dp, p.accent.copy(alpha = .6f), RoundedCornerShape(10.dp)) else Modifier)
                        .semantics { this.selected = on }.clickable(role = Role.Tab) { onSelect(i) }
                        .padding(horizontal = 4.dp, vertical = 4.dp),
                        contentAlignment = Alignment.Center) {
                        Txt(o, 14, if (on) p.ink else p.muted, bold = on, maxLines = 2, overflow = TextOverflow.Clip)
                    }
                }
            }
        }
    }
}

@Composable
fun Tabs(content: @Composable RowScope.() -> Unit) {
    val scroll = androidx.compose.foundation.rememberScrollState()
    Row(Modifier.fillMaxWidth().horizontalScroll(scroll),
        horizontalArrangement = Arrangement.spacedBy(8.dp), content = content)
}

/** Small status label: dot + text in a tinted capsule. */
@Composable
fun Badge(text: String, color: Color) {
    Row(Modifier.clip(RoundedCornerShape(10.dp)).background(color.copy(alpha = .14f)).padding(horizontal = 8.dp, vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.size(6.dp).clip(RoundedCornerShape(3.dp)).background(color))
        Spacer(Modifier.width(6.dp))
        Txt(text, 12, color, bold = true, maxLines = 1)
    }
}

/** Navigation row: icon tile, title, one-line explanation, chevron. */
@Composable
fun ListRow(icon: Glyph, title: String, subtitle: String, badge: String? = null, onClick: () -> Unit) {
    val p = LocalPalette.current
    Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(p.round.dp)).background(p.surface)
        .border(1.dp, p.line, RoundedCornerShape(p.round.dp)).clickable(role = Role.Button, onClick = onClick)
        .padding(horizontal = 14.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.size(40.dp).clip(RoundedCornerShape(12.dp)).background(p.accentSoft), contentAlignment = Alignment.Center) {
            Icon(icon, p.accent, 20.dp)
        }
        Spacer(Modifier.width(14.dp))
        Column(Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Txt(title, 16, bold = true, maxLines = 2, overflow = TextOverflow.Clip, modifier = Modifier.weight(1f, fill = false))
                if (badge != null) { Spacer(Modifier.width(8.dp)); Badge(badge, p.warn) }
            }
            Caption(subtitle)
        }
        Spacer(Modifier.width(8.dp))
        Icon(Glyph.Chevron, p.muted, 18.dp)
    }
}

@Composable
fun Meter(fraction: Float, modifier: Modifier = Modifier, color: Color? = null) {
    val p = LocalPalette.current
    Box(modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(3.dp)).background(p.line)) {
        Box(Modifier.fillMaxWidth(fraction.coerceIn(0f, 1f)).fillMaxHeight().clip(RoundedCornerShape(3.dp))
            .then(if (color != null) Modifier.background(color) else Modifier.background(p.gradient)))
    }
}

/** App background: base colour with a soft brand glow at the top. */
@Composable
fun Backdrop(theme: Theme): Brush {
    val p = LocalPalette.current
    return SolidColor(p.base)
}

/** Big number that rolls to its new value (up when it grows, down when it falls). [order] compares values. */
@Composable
fun Rolling(value: String, order: Float, size: Int = 22, color: Color = LocalPalette.current.ink) {
    var last by remember { mutableFloatStateOf(order) }
    val up = order >= last
    SideEffect { last = order }
    AnimatedContent(value, transitionSpec = {
        (if (up) slideInVertically(tween(320)) { it } else slideInVertically(tween(320)) { -it }) + fadeIn(tween(320)) togetherWith
            (if (up) slideOutVertically(tween(320)) { -it } else slideOutVertically(tween(320)) { it }) + fadeOut(tween(200)) using SizeTransform(clip = true)
    }, label = "roll") { v -> Txt(v, size, color, display = true, bold = true, maxLines = 1) }
}

/**
 * C354: tabs of one screen in a single row: the chosen one is bright with an accent line under it.
 * The row scrolls sideways when the labels do not fit; the chosen tab stays in view.
 */
@Composable
fun UnderlineTabs(options: List<String>, selected: Int, onSelect: (Int) -> Unit) {
    val p = LocalPalette.current
    val scroll = androidx.compose.foundation.rememberScrollState()
    val starts = remember(options) { IntArray(options.size) }
    val widths = remember(options) { IntArray(options.size) }
    var viewport by remember { mutableIntStateOf(0) }
    LaunchedEffect(selected, viewport) {
        if (viewport > 0 && selected in starts.indices) {
            val l = starts[selected]; val r = l + widths[selected]
            if (l < scroll.value) scroll.animateScrollTo(l)
            else if (r > scroll.value + viewport) scroll.animateScrollTo(r - viewport)
        }
    }
    Column(Modifier.fillMaxWidth()) {
        Row(Modifier.fillMaxWidth().onSizeChanged { viewport = it.width }.horizontalScroll(scroll), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            options.forEachIndexed { i, o ->
                val on = i == selected
                Column(Modifier.onGloballyPositioned { c -> starts[i] = c.positionInParent().x.toInt(); widths[i] = c.size.width }
                    .clip(RoundedCornerShape(10.dp)).semantics { this.selected = on }
                    .clickable(role = Role.Tab) { onSelect(i) }.padding(horizontal = 10.dp).heightIn(min = 44.dp)
                    .width(IntrinsicSize.Max),
                    verticalArrangement = Arrangement.Bottom, horizontalAlignment = Alignment.CenterHorizontally) {
                    Txt(o, 15, if (on) p.ink else p.muted, bold = on, maxLines = 1)
                    Spacer(Modifier.height(9.dp))
                    Box(Modifier.fillMaxWidth().height(2.dp).clip(RoundedCornerShape(1.dp))
                        .background(if (on) p.accent else Color.Transparent))
                }
            }
        }
        Box(Modifier.fillMaxWidth().height(1.dp).background(p.line))
    }
}
