package com.kassentra.idc

import java.io.File

/** Only SSH private material moves. The index and server credentials keep their locations. */
class KeyMigration(private val root: File) {
    private val protectedDir = File(root, "authenticated")
    val enabled get() = protectedDir.isDirectory
    val active get() = if (enabled) protectedDir else root

    /** Copies that a switch could not delete at once. The switch itself is over, so this is tried again later. */
    fun tidy() {
        File(root, "retired").deleteRecursively()
        if (enabled) root.listFiles()?.filter { it.extension in setOf("sealed", "pass") }?.forEach { it.delete() }
    }

    fun switch(on: Boolean, seal: (ByteArray) -> ByteArray, verify: (ByteArray) -> ByteArray,
               open: (ByteArray) -> ByteArray = { it }) {
        if (enabled == on) return
        val source = active
        val files = checkNotNull(source.listFiles()).filter { it.extension in setOf("sealed", "pass") }
        val stage = File(root, "pending")
        check(stage.deleteRecursively() && stage.mkdir())
        try {
            for (file in files) {
                val plain = open(file.readBytes())
                try {
                    val copy = File(stage, file.name)
                    copy.outputStream().use { it.write(seal(plain)); it.fd.sync() }
                    val read = verify(copy.readBytes())
                    try { check(plain.contentEquals(read)) } finally { read.fill(0) }
                } finally { plain.fill(0) }
            }
            if (on) {
                check(stage.renameTo(protectedDir))
                tidy()
            } else {
                for (file in files) check(File(stage, file.name).renameTo(File(root, file.name)))
                val retired = File(root, "retired")
                check(retired.deleteRecursively() && protectedDir.renameTo(retired))
                tidy()
            }
        } finally { stage.deleteRecursively() }
    }
}
