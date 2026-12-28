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
