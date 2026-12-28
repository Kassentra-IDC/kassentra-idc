package com.kassentra.idc

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Whole-folder rules without Android: free names, permissions, the scan limits and links. */
class FilesLogicTest {
    @Test fun freeNameAddsTwoBeforeTheExtension() {
        assertEquals("photo.jpg", FileNames.free("photo.jpg", emptySet()))
        assertEquals("photo (2).jpg", FileNames.free("photo.jpg", setOf("photo.jpg")))
        assertEquals("photo (3).jpg", FileNames.free("photo.jpg", setOf("photo.jpg", "photo (2).jpg")))
        assertEquals("notes (2)", FileNames.free("notes", setOf("notes")))
        assertEquals(".env (2)", FileNames.free(".env", setOf(".env")))
    }

    @Test fun permissionsAreRwxAndOctal() {
        assertEquals("rwxr-xr-x", FilePerms.rwx(0b111101101))
        assertEquals("rw-r--r--", FilePerms.rwx(0b110100100))
        assertEquals("---------", FilePerms.rwx(0))
        assertEquals("755", FilePerms.octal(0b111101101))
        assertEquals("644", FilePerms.octal(0b110100100))
        assertEquals("0", FilePerms.octal(0))
    }

    @Test fun largeFolderIsMoreThanOneGigabyteOrFiveThousandFiles() {
        assertFalse(FolderRules.isLarge(FolderStats(files = 10, bytes = 1000)))
        assertTrue(FolderRules.isLarge(FolderStats(files = 5001)))
        assertTrue(FolderRules.isLarge(FolderStats(bytes = 1024L * 1024 * 1024 + 1)))
        assertTrue(FolderRules.isLarge(FolderStats(limited = true)))
    }

    @Test fun scanCountsFilesFoldersAndSkipsLinksAndDeepFolders() = runBlocking {
        val tree = mapOf(
            "root" to listOf(
                FolderEntry("root/link", "link", false, true, 10),
                FolderEntry("root/a", "a", true, false, 0),
                FolderEntry("root/f", "f", false, false, 100),
            ),
            "root/a" to listOf(
                FolderEntry("root/a/sub", "sub", true, false, 0),
            ),
            "root/a/sub" to listOf(
                FolderEntry("root/a/sub/deep", "deep", true, false, 0),
                FolderEntry("root/a/sub/x", "x", false, false, 5),
            ),
        )
        val stats = scanFolder("root", { key -> tree[key] ?: emptyList() }, maxDepth = 2)
        assertEquals(1, stats.files)
        assertEquals(100, stats.bytes)
        assertEquals(2, stats.folders)
        assertEquals(1, stats.links)
        assertEquals(1, stats.tooDeep)
        assertFalse(stats.limited)
    }

    @Test fun scanStopsAtTheItemLimit() = runBlocking {
        val children = (1..10).map { FolderEntry("root/f$it", "f$it", false, false, 1) }
        val stats = scanFolder("root", { children }, maxItems = 3)
        assertEquals(3, stats.files)
        assertEquals(3, stats.bytes)
        assertTrue(stats.limited)
    }

    @Test fun scanCanBeStoppedByTheOwner() = runBlocking {
        val children = (1..10).map { FolderEntry("root/f$it", "f$it", false, false, 1) }
        val stats = scanFolder("root", { children }, cancelled = { true })
        assertEquals(0, stats.files)
        assertTrue(stats.stopped)
    }
}
