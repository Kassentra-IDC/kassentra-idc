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
        migration.switch(false, { it.reversedArray() }, { it.reversedArray() })
        assertFalse(migration.enabled)
        assertEquals("test", source.readText())
        assertEquals("pass", pass.readText())
        assertEquals("index", index.readText())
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
