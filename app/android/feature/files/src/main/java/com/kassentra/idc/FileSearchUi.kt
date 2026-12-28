package com.kassentra.idc

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import com.kassentra.idc.core.design.R
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.yield

/** Search by name in the open folder (filter) and in its subfolders (walk). One state per open folder. */
class FolderSearch {
    var query by mutableStateOf("")
    var walk by mutableStateOf<SearchWalk?>(null)
    var running by mutableStateOf(false)
    var progress by mutableIntStateOf(0)
    var job: Job? = null
    val matcher: NameMatcher get() = NameMatcher(query)
    fun matches(name: String) = matcher.matches(name)
    fun stop() { job?.cancel(); job = null; running = false }
    fun clear() { stop(); query = ""; walk = null }
}

@Composable
fun rememberFolderSearch(folder: Any?): FolderSearch {
    val s = remember { FolderSearch() }
    // A new folder drops the results of the old one but keeps the typed text for the filter.
    LaunchedEffect(folder) { s.stop(); s.walk = null }
    DisposableEffect(Unit) { onDispose { s.stop() } }
    return s
}

/**
 * The search field, the button for subfolders, the progress and the results.
 * [list] lists one folder of the source; [onOpen] opens the folder of a hit (and picks a file).
 */
@Composable
fun FolderSearchBar(
    s: FolderSearch,
    rootKey: String?,
    hidden: Boolean,
    list: suspend (String) -> List<SearchWalk.Node>,
    onOpen: (SearchWalk.Hit) -> Unit,
) {
    val p = LocalPalette.current
    val scope = rememberCoroutineScope()
    Field(s.query, { s.query = it.take(100); if (s.walk != null && !s.running) s.walk = null },
        tr(R.string.file_search_hint), singleLine = true, ltr = true)
    if (s.query.isBlank()) return
    if (s.running) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Txt(tr(R.string.file_search_running, s.progress), 13, p.info, modifier = Modifier.weight(1f))
            Action(tr(R.string.common_action_stop)) { s.stop() }
        }
    } else {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Action(tr(R.string.file_search_deep), Modifier.fillMaxWidth(), icon = Glyph.Folder, enabled = rootKey != null) {
                val root = rootKey ?: return@Action
                val walk = SearchWalk(root, s.matcher, hidden)
                s.walk = walk; s.running = true; s.progress = 0
                s.job = scope.launch {
                    try {
                        while (true) {
                            val (key, chain) = walk.next() ?: break
                            val kids = try { list(key) } catch (e: CancellationException) { throw e } catch (e: Throwable) { null }
                            if (kids == null) walk.failed() else walk.add(chain, kids)
                            s.progress = walk.folders
                            yield()
                        }
                    } catch (e: CancellationException) {
                        // stopped by the owner or the folder changed
                    } finally {
                        s.running = false
                        // A new state object makes the result list recompose with the final hits.
                        if (s.walk === walk) { s.walk = null; s.walk = walk }
                    }
                }
            }
            Action(tr(R.string.file_search_clear), Modifier.fillMaxWidth()) { s.clear() }
        }
    }
    val walk = s.walk ?: return
    if (s.running) return
    val hits = walk.hits
    Caption(when {
        hits.isEmpty() -> tr(R.string.file_search_none)
        walk.limited -> tr(R.string.file_search_found_limited, hits.size)
        else -> tr(R.string.file_search_found, hits.size)
    }, if (hits.isEmpty()) p.muted else p.ok)
    if (walk.failed > 0) Caption(tr(R.string.file_search_failed, walk.failed), p.muted)
    if (hits.isEmpty()) return
    val shape = RoundedCornerShape(p.round.dp)
    Column(Modifier.fillMaxWidth().clip(shape).background(p.surface).border(1.dp, p.line, shape)) {
        hits.forEachIndexed { i, h ->
            if (i > 0) Box(Modifier.fillMaxWidth().height(1.dp).background(p.line))
            Row(Modifier.fillMaxWidth().clickable(role = Role.Button) { onOpen(h); s.clear() }
                .padding(horizontal = 14.dp, vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                Icon(if (h.node.dir) Glyph.Folder else Glyph.Code, if (h.node.dir) p.accent else p.muted, 18.dp)
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Ltr { Txt(h.node.name, 15, bold = h.node.dir, maxLines = 1) }
                    Ltr { Caption(walk.relative(h)) }
                }
                Icon(Glyph.Chevron, p.muted, 16.dp)
            }
        }
    }
}
