package com.kassentra.idc

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.kassentra.idc.core.design.R

/** Short description per theme. */
private val themeNotes = mapOf(
    Theme.Dark to R.string.set_theme_note_kassentra,
    Theme.Light to R.string.set_theme_note_light,
    Theme.System to R.string.set_theme_note_graphite,
)

/** Miniature of the theme itself: its background, a card, a text line and the accent bar. */
@Composable
fun ThemeTile(theme: Theme) {
    val t = palette(theme, theme != Theme.System)
    val shape = RoundedCornerShape(12.dp)
    Box(Modifier.size(width = 64.dp, height = 48.dp).clip(shape).background(t.base).border(1.dp, t.line, shape).padding(7.dp)) {
        Column(Modifier.fillMaxSize().clip(RoundedCornerShape(6.dp)).background(t.surface).padding(5.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Box(Modifier.fillMaxWidth(.7f).height(4.dp).clip(RoundedCornerShape(2.dp)).background(t.ink))
            Box(Modifier.fillMaxWidth(.45f).height(3.dp).clip(RoundedCornerShape(2.dp)).background(t.muted))
            Box(Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(3.dp)).background(t.gradient))
        }
    }
}

/** Settings row: preview, name, short description, check mark when selected. */
@Composable
fun ThemeRow(theme: Theme, selected: Boolean, onClick: () -> Unit) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(16.dp)
    Row(
        Modifier.fillMaxWidth().clip(shape).background(if (selected) p.accentSoft else Color.Transparent)
            .border(1.dp, if (selected) p.accent.copy(alpha = .8f) else p.line, shape)
            .semantics { this.selected = selected }
            .clickable(role = Role.RadioButton, onClick = onClick).padding(10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        ThemeTile(theme)
        Spacer(Modifier.width(14.dp))
        Column(Modifier.weight(1f)) {
            Txt(tr(theme.labelRes), 16, bold = true)
            themeNotes[theme]?.let { Caption(tr(it)) }
        }
        if (selected) Box(Modifier.size(24.dp).clip(RoundedCornerShape(12.dp)).background(p.accent), contentAlignment = Alignment.Center) {
            Txt("✓", 14, p.onAccent, bold = true)
        }
    }
}
