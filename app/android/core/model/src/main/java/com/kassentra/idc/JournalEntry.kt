package com.kassentra.idc

/** One action of an AI on a machine, as the server's journal gives it. */
data class JournalEntry(val created: Long, val op: String, val summary: String, val client: String?, val result: String) {
    companion object {
        /** The body of GET /app/v1/journal; broken rows are skipped, texts are cut to sane lengths. */
        fun parse(text: String): List<JournalEntry> {
            val root = runCatching { RepairJson.parse(text) }.getOrNull() as? Map<*, *> ?: return emptyList()
            val list = root["entries"] as? List<*> ?: return emptyList()
            return list.mapNotNull { item ->
                val o = item as? Map<*, *> ?: return@mapNotNull null
                val created = (o["created"] as? Number)?.toLong() ?: return@mapNotNull null
                val op = (o["op"] as? String).orEmpty()
                if (created <= 0 || op.isBlank()) return@mapNotNull null
                JournalEntry(created, op.take(60), (o["summary"] as? String).orEmpty().take(300),
                    (o["client"] as? String)?.takeIf { it.isNotBlank() }?.take(100), ((o["result"] as? String) ?: "unknown").take(40))
            }
        }
    }
}
