package com.kassentra.idc

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp

/**
 * The header of a block that opens and closes: the title, a short summary and an arrow.
 *
 * The title itself is the button: a tap on it opens or closes the block. TalkBack reads it as a button and the
 * arrow shows the state.
 */
@Composable
fun Collapse(title: String, summary: String?, open: Boolean, modifier: Modifier = Modifier, onToggle: () -> Unit) {
    val p = LocalPalette.current
    Row(
        modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp))
            .clickable(role = Role.Button, onClick = onToggle)
            .semantics { contentDescription = if (open) title else "$title — $summary" }
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(Modifier.weight(1f)) {
            Txt(title, 16, bold = true)
            summary?.let { Caption(it) }
        }
        Spacer(Modifier.width(10.dp))
        Icon(Glyph.Down, if (open) p.accent else p.muted, 18.dp, Modifier.rotate(if (open) 180f else 0f))
    }
}
