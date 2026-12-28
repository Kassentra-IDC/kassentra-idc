package com.kassentra.idc

import com.kassentra.idc.core.design.R
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.util.ArrayDeque

/** One item of a folder returned by a reader: a remote listing, a phone folder or a system tree. */
data class FolderEntry(val key: String, val name: String, val dir: Boolean, val link: Boolean, val size: Long)

/** The result of counting a folder. [limited] means the scan cap was reached, [stopped] means the owner stopped it. */
data class FolderStats(
    val files: Int = 0,
    val folders: Int = 0,
    val bytes: Long = 0,
    val links: Int = 0,
    val limited: Boolean = false,
    val stopped: Boolean = false,
    val tooDeep: Int = 0,
)

object FolderRules {
    /** Deeper folders are skipped, both while counting and while transferring. */
    const val MAX_DEPTH = 32
    /** The counting of one folder stops here, so a giant folder never freezes the screen or the service. */
    const val SCAN_LIMIT = 20_000
    /** A folder above this size or this number of files asks the owner before the transfer. */
    const val LARGE_BYTES = 1024L * 1024 * 1024
    const val LARGE_FILES = 5000

    fun isLarge(stats: FolderStats): Boolean =
        stats.bytes > LARGE_BYTES || stats.files > LARGE_FILES || stats.limited
}

/** Free names: "photo.jpg", then "photo (2).jpg", "photo (3).jpg" — existing names are never replaced. */
object FileNames {
    fun numbered(name: String, n: Int): String {
        val dot = name.lastIndexOf('.').takeIf { it > 0 } ?: name.length
        return name.substring(0, dot) + " (" + n + ")" + name.substring(dot)
    }

    fun free(name: String, taken: Set<String>): String {
        if (name !in taken) return name
        var n = 2
        while (true) {
            val candidate = numbered(name, n)
            if (candidate !in taken) return candidate
            n++
        }
    }
}

/** Permissions as "rwxr-xr-x" and as an octal number "755". */
object FilePerms {
    fun rwx(mask: Int): String {
        val letters = "rwxrwxrwx"
        return buildString(9) {
            for (i in 0..8) append(if ((mask and (1 shl (8 - i))) != 0) letters[i] else '-')
        }
    }

    fun octal(mask: Int): String = Integer.toOctalString(mask and 0x1ff)
}

/**
 * Walks a folder tree with a reader supplied by the caller. Symbolic links are never followed: they are only counted.
 * The walk has a depth limit and an item limit, can be stopped by the owner or cancelled with the coroutine.
 */
suspend fun scanFolder(
    rootKey: String,
    list: suspend (String) -> List<FolderEntry>,
    maxDepth: Int = FolderRules.MAX_DEPTH,
    maxItems: Int = FolderRules.SCAN_LIMIT,
    cancelled: () -> Boolean = { false },
    onProgress: (FolderStats) -> Unit = {},
): FolderStats {
    var stats = FolderStats()
    val queue = ArrayDeque<Pair<String, Int>>()
    queue.add(rootKey to 0)
    var items = 0
    var lastReport = 0
    walk@ while (queue.isNotEmpty()) {
        currentCoroutineContext().ensureActive()
        if (cancelled()) { stats = stats.copy(stopped = true); break }
        val (key, depth) = queue.removeFirst()
        val children = list(key)
        for (entry in children) {
            currentCoroutineContext().ensureActive()
            if (cancelled()) { stats = stats.copy(stopped = true); break@walk }
            items++
            if (items > maxItems) { stats = stats.copy(limited = true); break@walk }
            if (entry.link) {
                stats = stats.copy(links = stats.links + 1)
            } else if (entry.dir) {
                stats = stats.copy(folders = stats.folders + 1)
                if (depth + 1 >= maxDepth) stats = stats.copy(tooDeep = stats.tooDeep + 1)
                else queue.add(entry.key to depth + 1)
            } else {
                stats = stats.copy(files = stats.files + 1, bytes = stats.bytes + entry.size.coerceAtLeast(0))
            }
            if (items - lastReport >= 200) {
                lastReport = items
                onProgress(stats)
            }
        }
        onProgress(stats)
    }
    return stats
}

/** Size in the language of the interface: the number as the language writes it and the unit as a resource. */
fun formatBytes(v: Long): String {
    val u = listOf(R.string.file_size_b, R.string.file_size_kb, R.string.file_size_mb, R.string.file_size_gb, R.string.file_size_tb)
    var x = v.toDouble()
    var i = 0
    while (x >= 1024 && i < u.lastIndex) { x /= 1024; i++ }
    if (i == 0) return str(u[0], v)
    val s = String.format(L10n.current().locale, if (x < 10) "%.1f" else "%.0f", x)
    return str(u[i], s)
}
