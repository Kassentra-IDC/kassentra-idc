package com.kassentra.idc

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.unit.dp

/** One answer of a question. */
class DialogAction(val label: String, val kind: Kind = Kind.Normal, val onClick: () -> Unit)

/**
 * A small window with a question and the answers. The buttons stand one under the other, so every one of them is
 * easy to reach on a phone.
 */
@Composable
fun ConfirmDialog(title: String, body: List<String>, actions: List<DialogAction>, onDismiss: () -> Unit) {
    val p = LocalPalette.current
    AppDialog(onDismissRequest = onDismiss) {
        val shape = RoundedCornerShape(22.dp)
        Column(Modifier.fillMaxWidth().clip(shape).background(p.surface).border(1.dp, p.line, shape).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Txt(title, 18, display = true, bold = true)
            body.forEach { Txt(it, 14, p.muted) }
            actions.forEach { a ->
                Action(a.label, Modifier.fillMaxWidth(), kind = a.kind) { a.onClick() }
            }
        }
    }
}
