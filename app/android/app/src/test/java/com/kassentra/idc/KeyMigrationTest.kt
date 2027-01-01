package com.kassentra.idc

import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class KeyMigrationTest {
    @get:Rule val temp = TemporaryFolder()

    @Test fun verifiedCopyBecomesActive() {
        val root = temp.newFolder()
        val source = File(root, "sample.sealed").apply { writeText("test") }
        val pass = File(root, "sample.pass").apply { writeText("pass") }
        val index = File(root, "index.json").apply { writeText("index") }
        val migration = KeyMigration(root)
        migration.switch(true, { it.reversedArray() }, { it.reversedArray() })
        assertTrue(migration.enabled)
        assertFalse(source.exists())
        assertFalse(pass.exists())
        assertEquals("tset", File(migration.active, source.name).readText())
        val protected = migration.active
        migration.switch(false, { it.reversedArray() }, { it.reversedArray() })
        assertFalse(migration.enabled)
        assertEquals("test", File(KeyMigration(root).active, source.name).readText())
        assertEquals("pass", File(migration.active, pass.name).readText())
        assertFalse(protected.exists())
        assertEquals("index", index.readText())
    }

    @Test fun restartDuringDisable() {
        val root = temp.newFolder()
        val old = File(root, "authenticated").apply { mkdir() }
        for (name in listOf("a.sealed", "a.pass")) File(old, name).writeText(name)
        var count = 0
        assertTrue(runCatching {
            KeyMigration(root).switch(false, { if (++count == 2) error("stop") else it }, { it })
        }.isFailure)
        File(root, "current.tmp").writeText("incomplete")
        assertEquals(old, KeyMigration(root).active)
        KeyMigration(root).switch(false, { it }, { it })
        KeyMigration(root).switch(false, { error("already done") }, { it })
        for (name in listOf("a.sealed", "a.pass")) {
            assertEquals(name, File(KeyMigration(root).active, name).readText())
        }
        assertFalse(old.exists())
    }

    @Test fun damagedPointerDeletesNothing() {
        val root = temp.newFolder()
        File(root, "a.sealed").writeText("key")
        KeyMigration(root).switch(true, { it }, { it })
        val kept = KeyMigration(root).active
        for (bad in listOf("", "authenticated-gone")) {
            File(root, "current").writeText(bad)
            KeyMigration(root).tidy()
            assertEquals(kept, KeyMigration(root).active)
            assertTrue(KeyMigration(root).enabled)
            assertEquals("key", File(KeyMigration(root).active, "a.sealed").readText())
        }
    }

    @Test fun failedReadKeepsOriginal() {
        val root = temp.newFolder()
        val original = File(root, "sample.sealed").apply { writeText("test") }
        val migration = KeyMigration(root)
        assertTrue(runCatching { migration.switch(true, { it }, { byteArrayOf() }) }.isFailure)
        assertFalse(migration.enabled)
        assertEquals("test", original.readText())
    }
}
