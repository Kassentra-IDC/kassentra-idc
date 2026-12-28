package com.kassentra.idc

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.PopupProperties

/** One point of a [Dropdown]: the name in the language of the interface and whether it is the chosen one. */
class DropdownItem(val label: String, val selected: Boolean = false)

/**
 * A field that shows the chosen value and opens a list on a tap.
 *
 * The list is made for many points (10 and more): it scrolls, it stays inside the screen and the chosen point is
 * marked with a check. The list opens under the field and follows the direction of the language (right to left
 * included), so it never covers the wrong edge. Every point is a button for TalkBack: the name is read and the
 * chosen one is read as chosen.
 */
@Composable
fun Dropdown(
    value: String,
    items: List<DropdownItem>,
    onSelect: (Int) -> Unit,
    modifier: Modifier = Modifier,
    label: String = "",
    enabled: Boolean = true,
    maxHeight: Dp = 420.dp,
) {
    val p = LocalPalette.current
    var open by remember { mutableStateOf(false) }
    var fieldHeight by remember { mutableIntStateOf(0) }
    val shape = RoundedCornerShape(14.dp)
    Box(modifier) {
        Row(
            Modifier.fillMaxWidth().heightIn(min = 48.dp).clip(shape)
                .background(p.surface).border(1.dp, p.line, shape)
                .clickable(enabled = enabled, role = Role.Button, onClickLabel = label) { open = true }
                .onSizeChanged { fieldHeight = it.height }
                .semantics { contentDescription = if (label.isBlank()) value else "$label: $value" }
                .padding(start = 14.dp, end = 10.dp, top = 12.dp, bottom = 12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Txt(value, 15, modifier = Modifier.weight(1f), maxLines = 1)
            Spacer(Modifier.width(8.dp))
            Icon(Glyph.Down, p.muted, 18.dp)
        }
        if (open) AppPopup(
            alignment = Alignment.TopStart,
            offset = IntOffset(0, fieldHeight),
            onDismissRequest = { open = false },
            properties = PopupProperties(focusable = true)
        ) {
            Column(
                Modifier.widthIn(min = 220.dp, max = 320.dp).heightIn(max = maxHeight)
                    .clip(RoundedCornerShape(16.dp)).background(p.raised).border(1.dp, p.line, RoundedCornerShape(16.dp))
                    .verticalScroll(rememberScrollState())
                    .padding(6.dp)
            ) {
                items.forEachIndexed { i, item ->
                    Row(
                        Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp))
                            .then(if (item.selected) Modifier.background(p.accentSoft) else Modifier)
                            .semantics { if (item.selected) this.selected = true }
                            .clickable(role = Role.RadioButton) { onSelect(i); open = false }
                            .padding(horizontal = 12.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Box(Modifier.size(18.dp), contentAlignment = Alignment.Center) {
                            if (item.selected) Txt("\u2713", 15, p.accent, bold = true)
                        }
                        Spacer(Modifier.width(6.dp))
                        Txt(item.label, 15, if (item.selected) p.accent else p.ink, bold = item.selected,
                            modifier = Modifier.weight(1f))
                    }
                }
            }
        }
    }
}
