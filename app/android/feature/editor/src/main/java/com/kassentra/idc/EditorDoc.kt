package com.kassentra.idc

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.text.TextRange
import com.kassentra.idc.core.design.R
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * The open file of the editor.
 *
 * The document lives in the store of the process, so a turn of the screen (rotation) does not lose the changes of
 * a big file: the text is never put into the saved state of Compose, where a big file would not fit.
 *
 * The text is kept in blocks (see [TextBlocks]); every block has its own field, so only the block that is being
 * written is touched. The number of lines and the place of the blocks are kept as they change, so the screen does
 * not build the whole text again after every letter.
 */
class EditorDoc(
    val deviceId: String,
    val path: String,
    val name: String,
    val machine: String,
    val kind: String,
) {
    /** The state of the file when it was read: the size and the time the check of the save uses. */
    var base by mutableStateOf<RText?>(null)
    /** The text as blocks. */
    var blocks by mutableStateOf(TextBlocks.of(""))
    /** The text of every block with the cursor: the blocks and these values always have the same length. */
    var values by mutableStateOf(listOf(TextFieldValue("")))
    /** There are changes that were not saved. */
    var changed by mutableStateOf(false)
    var busy by mutableStateOf(false)
    var note by mutableStateOf<String?>(null)
    var error by mutableStateOf<String?>(null)
    var conflict by mutableStateOf(false)
    var loading by mutableStateOf(true)
    /** The size of the file on the machine. */
    var size by mutableStateOf(0L)
    /** The search: the word, the places where it stands and the place that is shown. */
    var query by mutableStateOf("")
    var matches by mutableStateOf<List<TextBlocks.Match>>(emptyList())
    var matchIndex by mutableStateOf(0)

    /** The block that should take the cursor after a cut or a join. */
    var focusAt by mutableStateOf<Int?>(null)
    /** Every line ends with CRLF: the editor works with LF and the file gets its line ends back when it is saved. */
    private var crlf = false

    private fun whole(from: TextBlocks) = from.join().let { if (crlf) it.replace("\n", "\r\n") else it }

    /** The whole text, put together away from the main thread. */
    suspend fun text(from: TextBlocks = blocks): String = withContext(Dispatchers.Default) { whole(from) }

    /** Puts the text of the machine into the document; the splitting runs away from the main thread. */
    suspend fun load(r: RText) {
        val (ends, tb, vals) = withContext(Dispatchers.Default) {
            val pairs = Regex("\r\n").findAll(r.text).count()
            val ends = pairs > 0 && pairs == r.text.count { it == '\n' }
            val tb = TextBlocks.of(if (ends) r.text.replace("\r\n", "\n") else r.text)
            Triple(ends, tb, List(tb.size) { TextFieldValue(tb.visible(it)) })
        }
        crlf = ends; blocks = tb; values = vals; base = r; size = r.size
        changed = false; note = null; conflict = false; focusAt = null; matches = emptyList(); query = ""
    }

    private fun apply(c: TextBlocks.Change, typed: TextFieldValue?) {
        val vals = values.toMutableList()
        repeat(c.removed) { vals.removeAt(c.from) }
        for (i in 0 until c.added) {
            val at = c.from + i
            val shown = c.text.visible(at)
            vals.add(at, if (typed != null && c.added == 1) typed
                else if (at == c.block) TextFieldValue(shown, TextRange(c.cursor)) else TextFieldValue(shown))
        }
        blocks = c.text
        values = vals
        changed = true
        note = null
        if (typed == null || c.added > 1) focusAt = c.block
    }

    /** The owner writes in a block or only moves the cursor; moving the cursor is no change of the file. */
    fun edit(index: Int, value: TextFieldValue) {
        if (index !in values.indices) return
        val c = blocks.write(index, value.text, value.selection.end)
        if (c == null) values = values.toMutableList().also { it[index] = value } else apply(c, value)
    }

    /** Backspace at the start of a block. */
    fun backspace(index: Int) { blocks.backspace(index)?.let { apply(it, null) } }

    /** Throws the changes away and takes the version that was read from the machine. */
    suspend fun discard() { base?.let { load(it) } }

    /** The place of the search that is shown now. */
    fun currentMatch(): TextBlocks.Match? = matches.getOrNull(matchIndex)

    /** The next (or the previous) place of the search; returns the block to show. */
    fun moveMatch(step: Int): Int? {
        if (matches.isEmpty()) return null
        matchIndex = ((matchIndex + step) % matches.size + matches.size) % matches.size
        return matches[matchIndex].block
    }
}

/**
 * The open documents of the editor. The store belongs to the process, so the changes survive a turn of the screen
 * and a restart of the activity.
 */
object EditorStore {
    private val docs = HashMap<String, EditorDoc>()

    private fun key(deviceId: String, path: String) = "$deviceId|$path"

    @Synchronized fun get(deviceId: String, path: String): EditorDoc? = docs[key(deviceId, path)]

    @Synchronized fun put(doc: EditorDoc) { docs[key(doc.deviceId, doc.path)] = doc }

    /** A file without changes is read again when it is opened the next time. */
    @Synchronized fun forgetSaved(deviceId: String, path: String) { if (docs[key(deviceId, path)]?.changed == false) remove(deviceId, path) }

    @Synchronized fun clear() { docs.clear() }

    @Synchronized fun remove(deviceId: String, path: String) { docs.remove(key(deviceId, path)) }

    /** Are there changes in some file that were not saved? */
    @Synchronized fun hasChanges(): Boolean = docs.values.any { it.changed }
}

/**
 * Writes the file on the machine. The text is put together away from the main thread; if the file changed on the
 * machine in the meantime, nothing is written and the owner chooses.
 */
suspend fun EditorDoc.save(context: Context, force: Boolean = false): Boolean {
    val b = base ?: return false
    busy = true
    error = null
    return try {
        val sent = blocks
        val whole = text(sent)
        base = RemoteFs.saveText(context, deviceId, b, whole, force)
        size = base?.size ?: size
        // What was written while the file was on its way is still not saved.
        changed = blocks !== sent
        conflict = false
        note = str(R.string.file_editor_saved)
        true
    } catch (e: RemoteConflict) {
        conflict = true
        false
    } catch (e: Throwable) {
        error = RemoteFs.explain(e)
        false
    } finally {
        busy = false
    }
}

/** The name of the file for the header. */
fun fileName(path: String): String = path.substringAfterLast('/')

/**
 * The kind of a file for the header: the name of the language or of the format. The names of the languages stay as
 * they are; a plain text, a log and a configuration are named in the language of the interface.
 */
fun fileKind(path: String): String {
    val name = path.substringAfterLast('/')
    val ext = name.substringAfterLast('.', "").lowercase()
    return when (ext) {
        "kt", "kts" -> "Kotlin"
        "java" -> "Java"
        "py" -> "Python"
        "js", "mjs", "cjs" -> "JavaScript"
        "ts" -> "TypeScript"
        "sh", "bash", "zsh" -> "Shell"
        "json" -> "JSON"
        "xml" -> "XML"
        "yaml", "yml" -> "YAML"
        "toml" -> "TOML"
        "html", "htm" -> "HTML"
        "css" -> "CSS"
        "sql" -> "SQL"
        "go" -> "Go"
        "rs" -> "Rust"
        "c", "h" -> "C"
        "cpp", "cc", "hpp" -> "C++"
        "md", "markdown" -> "Markdown"
        "log" -> str(R.string.file_kind_log)
        "txt", "text" -> str(R.string.file_kind_text)
        "conf", "cfg", "ini", "env", "properties" -> str(R.string.file_kind_config)
        else -> str(R.string.file_kind_text)
    }
}
