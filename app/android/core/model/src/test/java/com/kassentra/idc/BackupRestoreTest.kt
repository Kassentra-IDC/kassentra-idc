package com.kassentra.idc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BackupRestoreTest {
    @Test fun findsIdAndBuildsScript() {
        assertEquals("b-1797000000000-0a1b2c3d", BackupRestore.idIn("{written} 12 {bytes}; {backup} b-1797000000000-0a1b2c3d"))
        assertNull(BackupRestore.idIn("{written} 12 {bytes}"))
        val s = BackupRestore.script("b-1797000000000-0a1b2c3d")
        assertTrue(s.contains("backups/b-1797000000000-0a1b2c3d.json") || s.contains("\$D/b-1797000000000-0a1b2c3d.json"))
        assertTrue(s.contains("\$HOME/.local/state"))
        assertEquals("a/b.txt" to null, BackupRestore.parse("RESTORED a/b.txt\n"))
        assertEquals(null to "missing", BackupRestore.parse("NO_BACKUP"))
    }

    @Test(expected = IllegalArgumentException::class) fun refusesOddId() {
        BackupRestore.script("b-1; rm -rf ~")
    }
}
