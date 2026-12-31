package com.kassentra.idc

import android.content.Context
import org.json.JSONArray

class CommandSelection {
    private var selected: String? = null

    // Only an unchanged selection followed by Enter can reach persistent history.
    fun sent(input: String, selection: Boolean = false): String? {
        val submitted = selected.takeIf { input == "\r" && !selection }
        selected = if (selection) input else null
        return submitted
    }
}

/** One shell of the terminal; the first one keeps the key it always had. An empty name means the usual one. */
data class TermWindow(val id: Int, val name: String = "") {
    companion object {
        const val MAX = 6
        const val NAME = 24
        fun key(device: String, id: Int) = if (id == 1) device else "$device#window#$id"
        /** The smallest free number, so that "Window 2" comes back after it was closed; null when there are enough. */
        fun add(list: List<TermWindow>): List<TermWindow>? {
            if (list.size >= MAX) return null
            return list + TermWindow((1..MAX).first { n -> list.none { it.id == n } })
        }
        fun rename(list: List<TermWindow>, id: Int, name: String) =
            list.map { if (it.id == id) it.copy(name = name.filter { c -> !c.isISOControl() }.trim().take(NAME).trim()) else it }
        /** One line per window, "number name": a name has no line breaks. */
        fun write(list: List<TermWindow>) = list.joinToString("\n") { "${it.id} ${it.name}" }
        fun read(text: String?): List<TermWindow> = text.orEmpty().lines().mapNotNull { line ->
            line.substringBefore(' ').toIntOrNull()?.takeIf { it in 1..MAX }?.let { TermWindow(it, line.substringAfter(' ', "")) }
        }.distinctBy { it.id }.ifEmpty { listOf(TermWindow(1)) }
    }
}

/** Persistent terminal command history (last 200, no consecutive duplicates) and user command templates. */
object TermStore {
    fun migrate(c: Context) {
        val store = prefs(c)
        if (store.getInt("history_version", 0) < 1) {
            store.edit().remove("history").putInt("history_version", 1).apply()
        }
    }
    private fun prefs(c: Context) = c.getSharedPreferences("nova_terminal", Context.MODE_PRIVATE)
    private fun read(c: Context, key: String): ArrayList<String> {
        val a = runCatching { JSONArray(prefs(c).getString(key, "[]")) }.getOrElse { JSONArray() }
        return ArrayList((0 until a.length()).map { a.getString(it) })
    }
    private fun write(c: Context, key: String, list: List<String>) =
        prefs(c).edit().putString(key, JSONArray(list).toString()).apply()

    fun windows(c: Context, device: String) = TermWindow.read(prefs(c).getString("windows|$device", null))
    fun saveWindows(c: Context, device: String, list: List<TermWindow>) =
        prefs(c).edit().putString("windows|$device", TermWindow.write(list)).apply()

    fun history(c: Context): ArrayList<String> = read(c, "history")
    fun addHistory(c: Context, list: List<String>, cmd: String): ArrayList<String> {
        val next = ArrayList(list)
        if (next.lastOrNull() != cmd) next.add(cmd)
        while (next.size > 200) next.removeAt(0)
        write(c, "history", next)
        return next
    }
    fun clearHistory(c: Context): ArrayList<String> { write(c, "history", emptyList()); return arrayListOf() }
    fun templates(c: Context): ArrayList<String> = read(c, "templates")
    fun addTemplate(c: Context, list: List<String>, cmd: String): ArrayList<String> {
        val next = ArrayList(list.filter { it != cmd }); next.add(0, cmd)
        write(c, "templates", next); return next
    }
    fun removeTemplate(c: Context, list: List<String>, cmd: String): ArrayList<String> {
        val next = ArrayList(list.filter { it != cmd }); write(c, "templates", next); return next
    }
}
