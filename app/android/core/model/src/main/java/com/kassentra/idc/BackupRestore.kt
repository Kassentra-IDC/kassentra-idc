package com.kassentra.idc

/**
 * Putting a file back from the device service's backup (C324). The service keeps the old content
 * before an AI write in <state>/kassentra-idc/device/backups/<id>.bak with <id>.json (root, path).
 * The owner restores it over SSH; the current content is kept as <id>.undo first.
 */
object BackupRestore {
    private val ID = Regex("""\bb-\d{13}-[0-9a-f]{8}\b""")

    /** The backup id named in a journal result, if any. */
    fun idIn(text: String): String? = ID.find(text)?.value

    /** A POSIX sh script for Linux and SteamOS. Prints "RESTORED <path>" or "NO_BACKUP" / "BAD_BACKUP". */
    fun script(id: String): String {
        require(ID.matches(id)) { "invalid backup id" }
        return """
            D="${'$'}{XDG_STATE_HOME:-${'$'}HOME/.local/state}/kassentra-idc/device/backups"
            J="${'$'}D/$id.json"; B="${'$'}D/$id.bak"
            if [ ! -f "${'$'}J" ] || [ ! -f "${'$'}B" ]; then echo NO_BACKUP; exit 3; fi
            R=${'$'}(sed -n 's/.*"root":"\([^"]*\)".*/\1/p' "${'$'}J")
            P=${'$'}(sed -n 's/.*"path":"\([^"]*\)".*/\1/p' "${'$'}J")
            case "${'$'}R" in /*) ;; *) echo BAD_BACKUP; exit 4;; esac
            case "${'$'}P" in ""|/*|*..*) echo BAD_BACKUP; exit 4;; esac
            T="${'$'}R/${'$'}P"
            if [ -f "${'$'}T" ]; then cp -p "${'$'}T" "${'$'}D/$id.undo"; fi
            cp "${'$'}B" "${'$'}T.idc-restore" && mv -f "${'$'}T.idc-restore" "${'$'}T" && echo "RESTORED ${'$'}P"
        """.trimIndent()
    }

    /** The restored path from the script's output, or null with the reason code. */
    fun parse(output: String): Pair<String?, String?> {
        val line = output.lineSequence().map { it.trim() }.lastOrNull { it.isNotEmpty() } ?: return null to "empty"
        return when {
            line.startsWith("RESTORED ") -> line.removePrefix("RESTORED ") to null
            line == "NO_BACKUP" -> null to "missing"
            else -> null to line.take(120)
        }
    }
}
