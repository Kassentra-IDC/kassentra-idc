package com.kassentra.idc

/**
 * Search by name in a folder and its subfolders, for any file source (machine over SFTP, phone storage,
 * a granted phone folder). The walk is breadth-first and has hard caps; the caller lists the folders,
 * so the same walk works for every source and can be stopped between two folders.
 */
class NameMatcher(query: String) {
    private val q = query.trim()
    private val glob: Regex? = if ('*' in q || '?' in q) {
        Regex(q.split('*').joinToString(".*") { part -> part.split('?').joinToString(".") { Regex.escape(it) } },
            setOf(RegexOption.IGNORE_CASE))
    } else null

    val empty: Boolean get() = q.isEmpty()

    /** Without * or ? the name has to contain the text; with them the whole name has to fit the pattern. Case is ignored. */
    fun matches(name: String): Boolean = when {
        q.isEmpty() -> true
        glob != null -> glob.matches(name)
        else -> name.contains(q, ignoreCase = true)
    }
}

class SearchWalk(
    rootKey: String,
    private val matcher: NameMatcher,
    private val hidden: Boolean,
    val maxHits: Int = 200,
    val maxFolders: Int = 5000,
) {
    data class Node(val key: String, val name: String, val dir: Boolean, val link: Boolean)
    /** A found file or folder; [chain] holds the folders from the search folder (not included) down to its parent. */
    data class Hit(val node: Node, val chain: List<Node>)

    private val queue = ArrayDeque<Pair<String, List<Node>>>().apply { add(rootKey to emptyList()) }
    private val found = ArrayList<Hit>()
    val hits: List<Hit> get() = found
    var folders = 0; private set
    var failed = 0; private set
    /** A cap was reached: there may be more. */
    var limited = false; private set
    val done: Boolean get() = limited || queue.isEmpty()

    /** The next folder to list, with its chain; null when the walk is over. */
    fun next(): Pair<String, List<Node>>? {
        if (done) return null
        if (folders >= maxFolders) { limited = true; return null }
        folders++
        return queue.removeFirst()
    }

    fun failed() { failed++ }

    fun add(chain: List<Node>, children: List<Node>) {
        for (n in children.sortedWith(compareBy({ !it.dir }, { it.name.lowercase() }))) {
            if (!hidden && n.name.startsWith('.')) continue
            if (matcher.matches(n.name)) {
                if (found.size >= maxHits) { limited = true; return }
                found.add(Hit(n, chain))
            }
            // Links are not followed: they can loop or lead out of the folder.
            if (n.dir && !n.link) queue.add(n.key to chain + n)
        }
    }

    /** The path of a hit from the search folder, names only, with / between them. */
    fun relative(hit: Hit): String = (hit.chain.map { it.name } + hit.node.name).joinToString("/")
}
