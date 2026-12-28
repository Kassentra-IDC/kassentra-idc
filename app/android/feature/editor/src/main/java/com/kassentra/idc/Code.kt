package com.kassentra.idc

import android.content.Intent
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.input.OffsetMapping
import androidx.compose.ui.text.input.TransformedText
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.kassentra.idc.core.design.R
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The editor for a text file on a machine.
 *
 * The text is kept in blocks (about 60 lines or 4000 signs each), so a big file does not freeze the screen: the
 * blocks are shown in a scrolling list and every block is a field of its own. The blocks joined give the file back
 * sign for sign, the line ends (LF or CRLF) and the absence of a last line end included. Reading, splitting and
 * joining happen away from the main thread.
 *
 * Saving goes through RemoteFs.saveText: if the file changed on the machine in the meantime, nothing is written and
 * the owner chooses "overwrite with mine" or "load the machine's version".
 */
@Composable
fun Code(deviceId: String?, path: String?, machineName: String = "—", modifier: Modifier = Modifier) {
    CodeScreen(deviceId, path, machineName, modifier)
}

@Composable
private fun CodeScreen(deviceId: String?, path: String?, machineName: String, modifier: Modifier = Modifier) {
    val c = LocalContext.current
    val p = LocalPalette.current
    val mono = LocalMonoSize.current
    val scope = rememberCoroutineScope()
    if (deviceId == null || path == null) {
        Panel(modifier) {
            Txt(tr(R.string.file_editor_not_open), 17, display = true)
            Caption(tr(R.string.file_editor_hint))
            Caption(tr(R.string.file_editor_open_any))
        }
        return
    }
    // The document lives in the process: a turn of the screen does not lose the changes of a big file.
    val doc = remember(deviceId, path) {
        EditorStore.get(deviceId, path) ?: EditorDoc(deviceId, path, fileName(path), machineName, fileKind(path)).also { EditorStore.put(it) }
    }
    val listState = rememberLazyListState()
    var reload by remember { mutableIntStateOf(0) }

    LaunchedEffect(deviceId, path, reload) {
        if (reload == 0 && doc.base != null) return@LaunchedEffect
        doc.loading = true; doc.error = null; doc.conflict = false
        try {
            val r = RemoteFs.readText(c, deviceId, path)
            doc.load(r)
        } catch (e: Throwable) {
            doc.error = RemoteFs.explain(e)
        } finally {
            doc.loading = false
        }
    }

    // The search runs away from the main thread and only when the word changes.
    LaunchedEffect(doc.query) {
        val q = doc.query
        if (q.isBlank()) { doc.matches = emptyList(); doc.matchIndex = 0; return@LaunchedEffect }
        delay(250)
        val found = withContext(Dispatchers.Default) { doc.blocks.findAll(q) }
        doc.matches = found
        doc.matchIndex = 0
        found.firstOrNull()?.let { listState.scrollToItem(it.block.coerceAtMost(doc.blocks.size - 1)) }
    }

    // After a cut or a join the cursor may stand in a block that is not on the screen yet.
    LaunchedEffect(doc.focusAt) {
        val at = doc.focusAt ?: return@LaunchedEffect
        if (listState.layoutInfo.visibleItemsInfo.none { it.index == at } && at < doc.blocks.size) listState.scrollToItem(at)
    }

    fun jump(block: Int) {
        if (doc.blocks.size > 0) scope.launch { listState.scrollToItem(block.coerceIn(0, doc.blocks.size - 1)) }
    }

    Column(modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Ltr { Txt(doc.name, 17, display = true, bold = true, maxLines = 1) }
                Caption(tr(R.string.file_meta_pair, doc.machine, doc.kind + " \u00b7 " + formatSize(doc.size)))
            }
            // Android does not hand over a bigger text to another app.
            if (doc.base != null && doc.size < 200_000) Action(tr(R.string.file_action_share_text)) {
                scope.launch {
                    val whole = doc.text()
                    c.startActivity(Intent.createChooser(
                        Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, whole), null))
                }
            }
        }
        val lines = doc.blocks.lineCount
        val lineText = trPlural(R.plurals.file_editor_lines, lines, lines)
        Caption(if (doc.changed) tr(R.string.file_editor_meta_dirty, lineText) else tr(R.string.file_editor_meta, lineText))
        doc.error?.let { Panel { Txt(it, 14, p.bad) } }
        if (doc.conflict) Panel(highlight = true) {
            Txt(tr(R.string.file_editor_changed_title), 16, p.warn, bold = true)
            Caption(tr(R.string.file_editor_changed_body))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action(tr(R.string.file_editor_load_from_machine), Modifier.weight(1f)) { reload++ }
                Action(tr(R.string.file_editor_overwrite_mine), Modifier.weight(1f), kind = Kind.Danger, enabled = !doc.busy) {
                    scope.launch { doc.save(c, true) }
                }
            }
        }
        if (doc.base == null) {
            if (doc.loading) Caption(tr(R.string.common_state_loading))
        } else {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Field(doc.query, { doc.query = it }, tr(R.string.file_editor_search), singleLine = true, modifier = Modifier.weight(1f))
                Action(tr(R.string.file_editor_search_prev), enabled = doc.matches.isNotEmpty()) { doc.moveMatch(-1)?.let { jump(it) } }
                Action(tr(R.string.file_editor_search_next), enabled = doc.matches.isNotEmpty()) { doc.moveMatch(1)?.let { jump(it) } }
                Txt(tr(R.string.file_editor_search_counter, if (doc.matches.isEmpty()) 0 else doc.matchIndex + 1, doc.matches.size), 13, p.muted)
            }
            val shape = RoundedCornerShape(p.round.dp)
            val codeMod = Modifier.weight(1f).fillMaxWidth().clip(shape).background(p.console).border(1.dp, p.line, shape).padding(8.dp)
            // The code and the line numbers stay left to right, whatever the language of the interface.
            Ltr {
                Column(codeMod) {
                    LazyColumn(Modifier.fillMaxWidth(), state = listState, contentPadding = PaddingValues(2.dp)) {
                        items(doc.blocks.size) { index -> BlockRow(index, doc, mono) }
                    }
                }
            }
            // The buttons stand under the list: they are always in sight.
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action(if (doc.busy) tr(R.string.file_action_saving) else tr(R.string.common_action_save), Modifier.weight(1f),
                    kind = Kind.Primary, enabled = doc.changed && !doc.busy) { scope.launch { doc.save(c) } }
                Action(tr(R.string.file_action_discard), Modifier.weight(1f), enabled = doc.changed && !doc.busy) { scope.launch { doc.discard() } }
            }
            doc.note?.let { Caption(it, p.ok) }
        }
    }
}

/**
 * One block of the file: the number of the first line and the field of the block itself.
 *
 * Backspace at the start of a block joins it with the block before it; the text of the file stays the same.
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun BlockRow(index: Int, doc: EditorDoc, mono: Int) {
    val p = LocalPalette.current
    val value = doc.values.getOrNull(index) ?: return
    val focus = remember { FocusRequester() }
    val view = remember { BringIntoViewRequester() }
    var layout by remember { mutableStateOf<TextLayoutResult?>(null) }
    val found = doc.currentMatch()?.takeIf { it.block == index }
    val from = found?.offset?.takeIf { it <= value.text.length }
    val to = from?.let { minOf(it + doc.query.length, value.text.length) }
    val mark = p.accent.copy(alpha = .4f)
    LaunchedEffect(doc.focusAt) { if (doc.focusAt == index) { runCatching { focus.requestFocus() }; doc.focusAt = null } }
    // The found word may stand far below the top of its block.
    LaunchedEffect(found, layout != null) {
        val l = layout
        if (from != null && l != null && from <= l.layoutInput.text.length) view.bringIntoView(l.getCursorRect(from).inflate(60f))
    }
    Row(Modifier.fillMaxWidth()) {
        Box(Modifier.width(40.dp), contentAlignment = Alignment.TopEnd) {
            Txt(doc.blocks.lineStart(index).toString(), 11, p.muted, mono = true)
        }
        Spacer(Modifier.width(6.dp))
        BasicTextField(
            value = value,
            onValueChange = { doc.edit(index, it) },
            modifier = Modifier.weight(1f).bringIntoViewRequester(view).focusRequester(focus).onPreviewKeyEvent { ev ->
                if (ev.type == KeyEventType.KeyDown && ev.key == Key.Backspace &&
                    value.selection.collapsed && value.selection.start == 0 && index > 0) {
                    doc.backspace(index)
                    true
                } else false
            },
            onTextLayout = { layout = it },
            visualTransformation = if (from == null || to == null || to <= from) VisualTransformation.None else VisualTransformation { t ->
                val end = minOf(to, t.length)
                TransformedText(if (from >= end) t else buildAnnotatedString { append(t); addStyle(SpanStyle(background = mark), from, end) }, OffsetMapping.Identity)
            },
            textStyle = TextStyle(color = p.ink, fontSize = mono.sp, lineHeight = (mono + 7).sp, fontFamily = MonoFamily),
            cursorBrush = SolidColor(p.accent),
        )
    }
}
