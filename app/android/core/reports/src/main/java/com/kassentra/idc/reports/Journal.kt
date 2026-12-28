package com.kassentra.idc.reports

/** One record as a single JSON line. The decoder reads only whitelisted keys, so foreign fields are never kept. */
object JournalCodec {
    fun encode(entry: JournalEntry): String {
        val e = entry.sanitized()
        val map = LinkedHashMap<String, Any?>()
        map["time"] = e.time
        map["kind"] = e.kind.wire
        map["screen"] = e.screen.name
        map["exception"] = e.exception
        map["causes"] = e.causes
        map["frames"] = e.frames
        map["app_version"] = e.appVersion
        map["build"] = e.buildNumber
        map["model"] = e.deviceModel
        map["android"] = e.androidVersion
        map["lang"] = e.appLanguage
        map["count"] = e.count
        map["first_time"] = e.firstTime
        map["last_time"] = e.lastTime
        return MiniJson.stringify(map)
    }

    fun decode(line: String): JournalEntry? = try {
        val root = MiniJson.parse(line) as? Map<*, *> ?: return null
        // Unknown keys are dropped on purpose: only the whitelist below is ever read.
        val kind = ReportKind.byWire(root["kind"] as? String) ?: return null
        val screen = ReportScreen.byWire(root["screen"] as? String) ?: return null
        val time = (root["time"] as? Number)?.toLong() ?: return null
        val exception = root["exception"] as? String ?: ""
        val causes = stringList(root["causes"])
        val frames = stringList(root["frames"])
        val appVersion = root["app_version"] as? String ?: ""
        val build = (root["build"] as? Number)?.toInt() ?: 0
        val model = root["model"] as? String ?: ""
        val android = root["android"] as? String ?: ""
        val lang = root["lang"] as? String ?: ""
        val count = ((root["count"] as? Number)?.toInt() ?: 1).coerceAtLeast(1)
        val first = (root["first_time"] as? Number)?.toLong() ?: time
        val last = (root["last_time"] as? Number)?.toLong() ?: time
        JournalEntry(time, kind, screen, exception, causes, frames, appVersion, build, model, android, lang,
            count, first, last).sanitized()
    } catch (_: Throwable) { null }

    private fun stringList(value: Any?): List<String> =
        (value as? List<*>)?.mapNotNull { it as? String } ?: emptyList()

    fun encodeLines(entries: List<JournalEntry>): String = entries.joinToString("\n") { encode(it) }

    fun decodeLines(text: String): List<JournalEntry> =
        text.split('\n').mapNotNull { line -> if (line.isBlank()) null else decode(line) }
}

/** The journal ring: 200 records, 256 KB and 14 days. Old records are dropped first. */
class JournalRing(
    val maxEntries: Int = 200,
    val maxBytes: Int = 256 * 1024,
    val maxAgeMs: Long = 14L * 24 * 60 * 60 * 1000,
    val mergeWindowMs: Long = 60_000L,
) {
    /** Drops records older than [maxAgeMs], merges a repeat close in time, then applies count and byte limits. */
    fun add(current: List<JournalEntry>, raw: JournalEntry, now: Long = raw.time): List<JournalEntry> {
        val entry = raw.sanitized()
        val fresh = pruneAge(current, now).toMutableList()
        if (entry.time < now - maxAgeMs) return trim(fresh)
        if (entry.count > 0) {
            val last = fresh.lastOrNull()
            if (last != null && sameError(last, entry) && entry.time - last.time in 0..mergeWindowMs &&
                last.count < 1_000_000) {
                val merged = last.copy(
                    time = maxOf(last.time, entry.time),
                    count = (last.count + entry.count).coerceAtMost(1_000_000),
                    lastTime = maxOf(last.lastTime, entry.lastTime),
                )
                fresh[fresh.lastIndex] = merged
            } else {
                fresh.add(entry)
            }
        }
        return trim(fresh)
    }

    fun pruneAge(entries: List<JournalEntry>, now: Long): List<JournalEntry> =
        entries.filter { it.time >= now - maxAgeMs }.sortedBy { it.time }

    fun trim(entries: List<JournalEntry>): List<JournalEntry> {
        var list = if (entries.size > maxEntries) entries.takeLast(maxEntries) else entries
        while (list.size > 1 && bytesOf(list) > maxBytes) list = list.drop(1)
        return list
    }

    fun bytesOf(entries: List<JournalEntry>): Int =
        entries.sumOf { JournalCodec.encode(it).toByteArray(Charsets.UTF_8).size + 1 }

    private fun sameError(a: JournalEntry, b: JournalEntry): Boolean =
        a.kind == b.kind && a.screen == b.screen && a.exception == b.exception && a.causes == b.causes &&
            a.frames == b.frames
}

/** Groups identical errors for sending: one wire entry with a counter. */
object ReportPayloads {
    const val MAX_BYTES = 32 * 1024
    const val MAX_DESCRIPTION = 2000
    const val MAX_CONTACT = 200
    const val MAX_ENTRIES = 200
    const val MAX_GROUPS = 15

    data class Built(val json: String, val included: List<JournalEntry>) {
        val bytes: Int get() = json.toByteArray(Charsets.UTF_8).size
    }

    private data class Group(val entries: MutableList<JournalEntry>, var latest: JournalEntry)

    private fun group(entries: List<JournalEntry>): List<Group> {
        val map = LinkedHashMap<String, Group>()
        for (raw in entries.takeLast(MAX_ENTRIES)) {
            val e = raw.sanitized()
            val key = signatureOf(e) + "|" + e.appVersion + "|" + e.buildNumber + "|" + e.deviceModel +
                "|" + e.androidVersion + "|" + e.appLanguage
            val g = map[key]
            if (g == null) {
                map[key] = Group(mutableListOf(e), e)
            } else {
                g.entries.add(e)
                if (e.time >= g.latest.time) g.latest = e
            }
        }
        return map.values.toList().takeLast(MAX_GROUPS)  // the server takes no more at once; the rest goes next time
    }

    private fun wireMap(g: Group): Map<String, Any?> {
        val e = g.latest
        val count = g.entries.sumOf { it.count.toLong() }.coerceAtMost(1_000_000L).toInt()
        val first = g.entries.minOf { minOf(it.firstTime, it.time) }
        val last = g.entries.maxOf { maxOf(it.lastTime, it.time) }
        val map = LinkedHashMap<String, Any?>()
        map["time"] = e.time
        map["kind"] = e.kind.wire
        map["screen"] = e.screen.name
        map["exception"] = e.exception
        map["causes"] = e.causes
        map["frames"] = e.frames
        map["app_version"] = e.appVersion
        map["build"] = e.buildNumber
        map["model"] = e.deviceModel
        map["android"] = e.androidVersion
        map["lang"] = e.appLanguage
        map["count"] = count
        map["first_time"] = first
        map["last_time"] = last
        return map
    }

    private fun base(type: String, message: String?, contact: String?, info: DeviceInfo): LinkedHashMap<String, Any?> {
        val map = LinkedHashMap<String, Any?>()
        map["v"] = 1
        map["type"] = type
        map["app_version"] = info.appVersion.take(40)
        map["build"] = info.buildNumber.coerceAtLeast(0)
        map["model"] = info.model.take(80)
        map["android"] = info.android.take(40)
        map["lang"] = info.language.take(16)
        if (type == "manual") {
            map["message"] = (message ?: "").take(MAX_DESCRIPTION)
            if (!contact.isNullOrBlank()) map["contact"] = contact.trim().take(MAX_CONTACT)
        }
        map["entries"] = emptyList<Any?>()
        return map
    }

    private fun build(type: String, message: String?, contact: String?, entries: List<JournalEntry>, info: DeviceInfo): Built {
        val groups = group(entries)
        val emptyJson = MiniJson.stringify(base(type, message, contact, info))
        val emptyBytes = emptyJson.toByteArray(Charsets.UTF_8).size
        var totalBytes = emptyBytes
        val selected = ArrayList<Group>()
        // Add newest groups first so a full journal still sends the latest problems; keep chronological order in output.
        for (g in groups.asReversed()) {
            if (selected.size >= MAX_ENTRIES) break
            val wireBytes = MiniJson.stringify(wireMap(g)).toByteArray(Charsets.UTF_8).size
            val added = wireBytes + if (selected.isEmpty()) 0 else 1
            if (totalBytes + added <= MAX_BYTES) {
                selected.add(g)
                totalBytes += added
            }
        }
        val chosen = selected.sortedBy { it.latest.time }
        val maps = chosen.map { wireMap(it) }
        val payload = base(type, message, contact, info).also { it["entries"] = maps }
        var json = MiniJson.stringify(payload)
        if (json.toByteArray(Charsets.UTF_8).size > MAX_BYTES) {
            // Only the text of a manual report can stay after the entries were trimmed: cut it to fit.
            val n = base(type, message, contact, info)
            json = MiniJson.stringify(n)
        }
        return Built(json, chosen.flatMap { it.entries })
    }

    fun buildAuto(entries: List<JournalEntry>, info: DeviceInfo): Built =
        build("auto", null, null, entries, info)

    fun buildManual(description: String, contact: String?, attachJournal: Boolean,
        entries: List<JournalEntry>, info: DeviceInfo): Built =
        build("manual", description.take(MAX_DESCRIPTION), contact?.trim()?.take(MAX_CONTACT).orEmpty().ifBlank { null },
            if (attachJournal) entries else emptyList(), info)
}
