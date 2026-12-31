package com.kassentra.idc

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.rememberScrollState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.kassentra.idc.core.design.R

/** The windows of one computer above the terminal. A second tap on the open one gives its name and closing. */
@Composable
fun WindowTabs(list: List<TermWindow>, current: Int?, onPick: (Int) -> Unit, onAdd: () -> Unit,
    onRename: (Int, String) -> Unit, onClose: (Int) -> Unit) {
    var edit by remember { mutableStateOf<TermWindow?>(null) }
    var text by remember { mutableStateOf("") }
    val scroll = rememberScrollState()
    LaunchedEffect(list.size) { if (current == list.last().id) scroll.animateScrollTo(scroll.maxValue) }
    Row(Modifier.horizontalScroll(scroll), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
        list.forEach { w ->
            Action(title(w) + if (w.id == current) "  ▾" else "", selected = w.id == current) {
                if (w.id == current) { text = w.name; edit = w } else onPick(w.id)
            }
        }
        if (list.size < TermWindow.MAX) {
            val label = tr(R.string.c431_window_new)
            Action("+", Modifier.semantics { contentDescription = label }) { onAdd() }
        }
    }
    edit?.let { w ->
        AppDialog(onDismissRequest = { edit = null }) {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Field(text, { if (it.length <= TermWindow.NAME && '\n' !in it) text = it }, tr(R.string.c431_window_name), singleLine = true)
                Action(tr(R.string.common_action_save), kind = Kind.Primary) { onRename(w.id, text); edit = null }
                if (list.size > 1) {
                    Caption(tr(R.string.c431_window_close_note))
                    Action(tr(R.string.c431_window_close)) { onClose(w.id); edit = null }
                }
            }
        }
    }
}

@Composable
private fun title(w: TermWindow) = w.name.ifEmpty { if (w.id == 1) tr(R.string.term_shell) else tr(R.string.c431_window, w.id) }
