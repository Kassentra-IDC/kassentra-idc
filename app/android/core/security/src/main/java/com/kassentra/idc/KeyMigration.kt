package com.kassentra.idc

import java.io.File

/** Only SSH private material moves. The index and server credentials keep their locations. */
class KeyMigration(private val root: File) {
    private val pointer = File(root, "current")
    private val target get() = pointer.takeIf { it.exists() }?.readText()?.takeIf { it.isNotBlank() }
        ?.let { File(root, it) }?.takeIf { it.isDirectory }
    val active get() = when {
        target != null -> target!!
        pointer.exists() -> root.listFiles()?.filter { d -> d.isDirectory && d.listFiles()?.any { it.extension == "sealed" } == true }
            ?.maxByOrNull { it.lastModified() } ?: root
        File(root, "authenticated").isDirectory -> File(root, "authenticated")
        else -> root
    }
    val enabled get() = active.let { it != root && it.name.startsWith("authenticated") }

    /** Earlier copies go only after the new set is in use and was read back. Left behind, they would be open without the fingerprint. */
    fun tidy() {
        if (pointer.exists() && target == null) return // A damaged pointer: nothing may be deleted on a guess.
        val current = active
        root.listFiles()?.filter { it.isDirectory && it != current }?.forEach { it.deleteRecursively() }
        if (current != root) root.listFiles()?.filter { it.extension in setOf("sealed", "pass") }?.forEach { it.delete() }
    }

    fun switch(on: Boolean, seal: (ByteArray) -> ByteArray, verify: (ByteArray) -> ByteArray,
               open: (ByteArray) -> ByteArray = { it }) {
        if (enabled == on) return
        val source = active
        val files = checkNotNull(source.listFiles()).filter { it.extension in setOf("sealed", "pass") }
        val prefix = if (on) "authenticated-" else "standard-"
        val stage = File(root, prefix + java.util.UUID.randomUUID())
        check(stage.mkdir())
        for (file in files) {
            val plain = open(file.readBytes())
            try {
                val copy = File(stage, file.name)
                copy.outputStream().use { it.write(seal(plain)); it.fd.sync() }
                val read = verify(copy.readBytes())
                try { check(plain.contentEquals(read)) } finally { read.fill(0) }
            } finally { plain.fill(0) }
        }
        // Publish the whole verified set in one rename. Interrupted copies stay inactive.
        val next = File(root, "current.tmp")
        next.outputStream().use { it.write(stage.name.toByteArray()); it.fd.sync() }
        check(next.renameTo(pointer))
        tidy()
    }
}
