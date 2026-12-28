package com.kassentra.idc

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import com.kassentra.idc.core.design.R
import org.json.JSONArray
import org.json.JSONObject

/**
 * Prompt library (C196): ready prompts for AI agents in Russian and English (assets/prompts.json, generated from
 * prompts-source.py), fields for {{placeholders}}, optional modes prepended, copy or hand to an AI task. The owner's
 * own prompts live in SharedPreferences on this phone only.
 */
data class PromptText(val title: String, val desc: String, val body: String)

/**
 * A prompt of the library. The texts are kept by the code of the language, so a new language is a new entry and the
 * prompts that are already there keep working; a language without a text of its own falls back to English.
 */
data class PromptItem(val id: String, val cat: String, val mode: Boolean, val texts: Map<String, PromptText>,
    val mine: Boolean = false, val keys: String = "") {
    /** The text in the language that is shown. */
    fun text(lang: PromptLanguage): PromptText =
        texts[lang.code] ?: texts["en"] ?: texts.values.firstOrNull() ?: PromptText("", "", "")
}

object PromptLib {
    private var cache: Pair<List<Pair<String, Pair<String, String>>>, List<PromptItem>>? = null
    /** The texts of a prompt by the code of the language: every language of the file is taken. */
    private fun textsOf(o: JSONObject): Map<String, PromptText> {
        val out = LinkedHashMap<String, PromptText>()
        o.keys().forEach { key ->
            val value = o.optJSONObject(key) ?: return@forEach
            if (value.has("t")) out[key] = PromptText(value.getString("t"), value.optString("d"), value.getString("p"))
        }
        return out
    }
    /** An own prompt: one text, shown in every language. */
    fun own(id: String, text: PromptText) =
        PromptItem(id, "mine", false, PromptLanguage.entries.associate { it.code to text }, mine = true)
    fun builtin(c: Context): Pair<List<Pair<String, Pair<String, String>>>, List<PromptItem>> = cache ?: run {
        val j = JSONObject(c.assets.open("prompts.json").use { String(it.readBytes(), Charsets.UTF_8) })
        val cats = j.getJSONArray("categories").let { a -> (0 until a.length()).map { a.getJSONObject(it) }.map { it.getString("id") to (it.getString("ru") to it.getString("en")) } }
        val items = j.getJSONArray("prompts").let { a -> (0 until a.length()).map { a.getJSONObject(it) }.map {
            PromptItem(it.getString("id"), it.getString("cat"), it.optBoolean("mode"), textsOf(it), keys = it.optString("k"))
        } }
        (cats to items).also { cache = it }
    }
    private fun sp(c: Context) = c.getSharedPreferences("prompts", Context.MODE_PRIVATE)
    /** The owner's prompts: one text, shown for both languages. */
    fun mine(c: Context): List<PromptItem> = runCatching {
        val a = JSONArray(sp(c).getString("mine", "[]"))
        (0 until a.length()).map { a.getJSONObject(it) }.map { o ->
            val x = PromptText(o.getString("t"), o.optString("d"), o.getString("p"))
            own(o.getString("id"), x)
        }
    }.getOrDefault(emptyList())
    fun saveMine(c: Context, list: List<PromptItem>) {
        val a = JSONArray(); list.forEach { val x = it.text(PromptLanguage.Ru); a.put(JSONObject().put("id", it.id).put("t", x.title).put("d", x.desc).put("p", x.body)) }
        sp(c).edit().putString("mine", a.toString()).apply()
    }
    /** The saved choice of the language of the prompts: the code of the language, empty when nothing was chosen yet. */
    fun promptLang(c: Context): String? = sp(c).getString("lang", null)?.takeIf { it.isNotBlank() }
    /** Remember the choice of the language of the prompts; it stays when the language of the interface changes. */
    fun setPromptLang(c: Context, code: String) { sp(c).edit().putString("lang", code).apply() }
    /**
     * Forgiving search: words of 3+ letters are compared by their first 3–5 letters (Russian endings vary), titles and
     * keywords weigh more than the body; a prompt matches when most of the words are found. Returns a score, 0 = no match.
     * The language that is shown is searched first, the other languages are a fallback: a query finds the prompt in
     * either language, but the prompts of the language that is shown come first.
     */
    fun score(x: PromptItem, query: String, lang: PromptLanguage): Int {
        val words = query.lowercase().split(Regex("[^\\p{L}\\p{N}]+")).filter { it.length >= 3 }
        if (words.isEmpty()) return 1
        val shown = scoreOf(x.text(lang), x.keys, words, 3)
        if (shown > 0) return shown
        var best = 0
        PromptLanguage.entries.forEach { if (it != lang) best = maxOf(best, scoreOf(x.text(it), x.keys, words, 2)) }
        return best
    }

    /** The score of one text: the title, the description and the keywords weigh more than the body. */
    private fun scoreOf(text: PromptText, keys: String, words: List<String>, head: Int): Int {
        val title = listOf(text.title, text.desc, keys).joinToString(" ").lowercase()
        val body = text.body.lowercase()
        var hits = 0; var score = 0
        words.forEach { w -> val stem = w.take(maxOf(3, minOf(5, w.length - 1)))
            when { title.contains(stem) -> { hits++; score += head }; body.contains(stem) -> { hits++; score += 1 } } }
        return if (hits * 3 >= words.size * 2) score else 0
    }
    val field = Regex("""\{\{(.+?)\}\}""")
    fun fields(body: String) = field.findAll(body).map { it.groupValues[1] }.distinct().toList()
    fun fill(body: String, values: Map<String, String>) = field.replace(body) { m -> values[m.groupValues[1]]?.trim()?.ifEmpty { null } ?: m.value }
}

/**
 * The name of a group of the library. The groups are the categories of the library, their ids stay as they are;
 * the name on the button follows the language of the interface, the texts of the prompts keep their own language.
 */
@Composable
private fun catLabel(id: String): String = when (id) {
    "project" -> tr(R.string.prompt_cat_project)
    "dev" -> tr(R.string.prompt_cat_dev)
    "quality" -> tr(R.string.prompt_cat_quality)
    "docs" -> tr(R.string.prompt_cat_docs)
    "machine" -> tr(R.string.prompt_cat_machine)
    "git" -> tr(R.string.prompt_cat_git)
    "everyday" -> tr(R.string.prompt_cat_everyday)
    "modes" -> tr(R.string.prompt_cat_modes)
    else -> id   // an unknown group keeps its technical name
}

@Composable
fun Prompts(toAgent: () -> Unit) {
    val c = LocalContext.current
    val p = LocalPalette.current
    val (cats, builtin) = remember { PromptLib.builtin(c) }
    var mine by remember { mutableStateOf(PromptLib.mine(c)) }
    // The language of the prompts: only the Russian and the Ukrainian interface may choose, the others show English.
    val interfaceLang = LocalAppLanguage.current
    val languages = remember(interfaceLang) { promptLanguages(interfaceLang) }
    // The saved choice is read once and kept: another language of the interface does not erase it.
    var savedLang by remember { mutableStateOf(PromptLib.promptLang(c)) }
    val lang = promptLanguage(languages, savedLang)
    var cat by rememberSaveable { mutableStateOf("all") }
    var query by rememberSaveable { mutableStateOf("") }
    var open by rememberSaveable { mutableStateOf<String?>(null) }
    var editing by remember { mutableStateOf<PromptItem?>(null) }
    val modes = builtin.filter { it.mode }

    Caption(tr(R.string.prompt_lib_caption))
    // The switch is only where there is a choice; elsewhere the prompts stay English.
    if (languages.size > 1) Segments(languages.map { tr(it.labelRes) }, languages.indexOf(lang)) { i ->
        savedLang = languages[i].code
        PromptLib.setPromptLang(c, languages[i].code)
    }
    Field(query, { query = it.take(60) }, tr(R.string.prompt_field_search), singleLine = true, hint = tr(R.string.prompt_hint_search))
    Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        val all = listOf("all" to tr(R.string.prompt_cat_all)) + cats.map { it.first to catLabel(it.first) } + listOf("mine" to tr(R.string.prompt_cat_mine))
        all.forEach { (id, name) -> Action(name, selected = cat == id) { cat = id; open = null } }
    }
    editing?.let { e ->
        PromptEditor(e, onCancel = { editing = null }) { saved ->
            mine = (mine.filter { it.id != saved.id } + saved); PromptLib.saveMine(c, mine); editing = null; open = saved.id; cat = "mine"
        }
        return
    }
    if (cat == "mine" && query.isBlank()) Action(tr(R.string.prompt_action_new_prompt), Modifier.fillMaxWidth(), icon = Glyph.Plus, kind = Kind.Primary) {
        editing = PromptLib.own("my-" + System.currentTimeMillis(), PromptText("", "", ""))
    }
    val q = query.trim().lowercase()
    // A search looks through everything (not only the chosen group), best matches first.
    val list = if (q.isNotEmpty()) (builtin + mine).map { it to PromptLib.score(it, q, lang) }.filter { it.second > 0 }.sortedByDescending { it.second }.map { it.first }
        else if (cat == "mine") mine else if (cat == "all") builtin.filter { !it.mode } + mine + modes else builtin.filter { it.cat == cat }
    if (list.isEmpty()) Caption(if (cat == "mine" && q.isEmpty()) tr(R.string.prompt_empty_mine) else tr(R.string.prompt_empty_none))
    list.forEach { item ->
        PromptCard(item, lang, open == item.id, modes, { open = if (open == item.id) null else item.id }, toAgent,
            onCopyToMine = {
                editing = PromptLib.own("my-" + System.currentTimeMillis(), item.text(lang))
            },
            onEdit = { editing = item },
            onDelete = { mine = mine.filter { it.id != item.id }; PromptLib.saveMine(c, mine); open = null })
    }
}

@Composable
private fun PromptCard(item: PromptItem, lang: PromptLanguage, expanded: Boolean, modes: List<PromptItem>, toggle: () -> Unit, toAgent: () -> Unit,
                       onCopyToMine: () -> Unit, onEdit: () -> Unit, onDelete: () -> Unit) {
    val c = LocalContext.current
    val p = LocalPalette.current
    val t = item.text(lang)
    Panel(highlight = expanded) {
        Row(Modifier.fillMaxWidth().clickable(role = Role.Button, onClick = toggle), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Txt(t.title, 16, bold = true)
                if (t.desc.isNotEmpty()) Caption(t.desc)
            }
            if (item.mode) Badge(tr(R.string.prompt_badge_mode), p.accent)
            Spacer(Modifier.width(8.dp))
            Icon(Glyph.Down, if (expanded) p.accent else p.muted, 18.dp, Modifier.rotate(if (expanded) 180f else 0f))
        }
        if (!expanded) return@Panel
        val names = remember(t.body) { PromptLib.fields(t.body) }
        val values = remember(item.id, lang) { mutableStateMapOf<String, String>() }
        val chosen = remember(item.id) { mutableStateListOf<String>() }
        names.forEach { n -> Field(values[n] ?: "", { values[n] = it.take(2000) }, n, singleLine = n.length < 40 && !n.contains("ошибк", true) && !n.contains("error", true)) }
        if (!item.mode && modes.isNotEmpty()) {
            Caption(tr(R.string.prompt_prepend))
            Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                modes.forEach { m -> Action(m.text(lang).title, selected = m.id in chosen) { if (m.id in chosen) chosen.remove(m.id) else chosen.add(m.id) } }
            }
        }
        val final = (modes.filter { it.id in chosen }.map { it.text(lang).body } + PromptLib.fill(t.body, values)).joinToString("\n\n")
        Box(Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).background(p.console).padding(12.dp)) {
            SelectionContainer { Txt(final, 13) }
        }
        val left = PromptLib.fields(final).size
        if (left > 0) Caption(tr(R.string.prompt_fields_empty, left), p.warn)
        var copied by remember(final) { mutableStateOf(false) }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Action(if (copied) tr(R.string.common_action_copied) else tr(R.string.common_action_copy), Modifier.weight(1f), kind = Kind.Primary) {
                (c.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(ClipData.newPlainText(t.title, final)); copied = true
            }
            if (!item.mode) Action(tr(R.string.prompt_action_to_agent), Modifier.weight(1f)) { AiDraft.text = final; toAgent() }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (item.mine) {
                var sure by remember { mutableStateOf(false) }
                Action(tr(R.string.common_action_edit), Modifier.weight(1f)) { onEdit() }
                Action(if (sure) tr(R.string.common_action_really_delete) else tr(R.string.common_action_delete), Modifier.weight(1f), kind = Kind.Danger) { if (sure) onDelete() else sure = true }
            } else Action(tr(R.string.prompt_action_to_mine), Modifier.fillMaxWidth()) { onCopyToMine() }
        }
    }
}

@Composable
private fun PromptEditor(item: PromptItem, onCancel: () -> Unit, onSave: (PromptItem) -> Unit) {
    // An own prompt is one text, in every language.
    val own = item.texts.values.firstOrNull() ?: PromptText("", "", "")
    var title by rememberSaveable { mutableStateOf(own.title) }
    var desc by rememberSaveable { mutableStateOf(own.desc) }
    var body by rememberSaveable { mutableStateOf(own.body) }
    Panel(highlight = true) {
        Txt(tr(R.string.prompt_editor_title), 18, display = true)
        Field(title, { title = it.take(80) }, tr(R.string.prompt_field_title), singleLine = true)
        Field(desc, { desc = it.take(120) }, tr(R.string.prompt_field_desc), singleLine = true)
        Field(body, { body = it.take(20000) }, tr(R.string.prompt_field_body), singleLine = false)
        Caption(tr(R.string.prompt_fields_hint))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Action(tr(R.string.common_action_cancel), Modifier.weight(1f)) { onCancel() }
            Action(tr(R.string.common_action_save), Modifier.weight(1f), kind = Kind.Primary, enabled = title.isNotBlank() && body.isNotBlank()) {
                onSave(PromptLib.own(item.id, PromptText(title.trim(), desc.trim(), body.trim())))
            }
        }
    }
}
