package com.kassentra.idc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FileSearchTest {
    private fun d(k: String) = SearchWalk.Node(k, k.substringAfterLast('/'), dir = true, link = false)
    private fun f(k: String) = SearchWalk.Node(k, k.substringAfterLast('/'), dir = false, link = false)

    private val tree = mapOf(
        "/r" to listOf(d("/r/docs"), f("/r/Report.pdf"), d("/r/.git"), SearchWalk.Node("/r/loop", "loop", dir = true, link = true)),
        "/r/docs" to listOf(f("/r/docs/report-2026.txt"), d("/r/docs/old")),
        "/r/docs/old" to listOf(f("/r/docs/old/notes.md")),
        "/r/.git" to listOf(f("/r/.git/report")),
        "/r/loop" to listOf(f("/r/loop/report")),
    )

    private fun walk(q: String, hidden: Boolean = false, maxHits: Int = 200, maxFolders: Int = 5000): SearchWalk {
        val w = SearchWalk("/r", NameMatcher(q), hidden, maxHits, maxFolders)
        while (true) {
            val (key, chain) = w.next() ?: break
            val kids = tree[key]
            if (kids == null) w.failed() else w.add(chain, kids)
        }
        return w
    }

    @Test fun containsIgnoresCaseSkipsHiddenAndLinks() {
        val w = walk("report")
        assertEquals(listOf("Report.pdf", "docs/report-2026.txt"), w.hits.map { w.relative(it) })
        assertFalse(w.limited)
        assertEquals(3, w.folders)
    }

    @Test fun hiddenFoldersWhenAsked() {
        val w = walk("report", hidden = true)
        assertTrue(w.hits.any { w.relative(it) == ".git/report" })
    }

    @Test fun globAndChain() {
        val w = walk("*.md")
        assertEquals(1, w.hits.size)
        assertEquals(listOf("/r/docs", "/r/docs/old"), w.hits[0].chain.map { it.key })
        assertFalse(NameMatcher("*.md").matches("a.mdx"))
        assertTrue(NameMatcher("rep?rt*").matches("REPORT.pdf"))
    }

    @Test fun caps() {
        assertTrue(walk("r", maxHits = 1).limited)
        val w = walk("zzz", maxFolders = 1)
        assertTrue(w.limited)
        assertEquals(1, w.folders)
    }

    @Test fun failedFoldersAreCounted() {
        val w = SearchWalk("/none", NameMatcher("x"), false)
        val (k, _) = w.next()!!
        assertEquals("/none", k)
        w.failed()
        assertEquals(1, w.failed)
        assertTrue(w.done)
    }
}
