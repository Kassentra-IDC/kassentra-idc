package com.kassentra.idc

private val tagPattern = Regex("""^v(\d{1,4})\.(\d{1,4})\.(\d{1,4})$""")

private fun versionNumber(tag: String): Long? = tagPattern.matchEntire(tag)?.destructured?.toList()
    ?.fold(0L) { n, part -> n * 10000 + part.toLong() }

class ReleaseInfo private constructor(val version: String, val size: Long, val body: String) {
    val apk = "KassentraIDC-$version.apk"
    fun newerThan(installed: String): Boolean {
        val current = versionNumber("v$installed") ?: return false
        return requireNotNull(versionNumber("v$version")) > current
    }

    companion object {
        fun parse(tag: String, draft: Boolean, prerelease: Boolean, assets: Map<String, Long>, body: String): ReleaseInfo? {
            if (draft || prerelease || !tagPattern.matches(tag)) return null
            val version = tag.drop(1)
            val size = assets["KassentraIDC-$version.apk"] ?: return null
            return ReleaseInfo(version, size, body)
        }
    }
}

fun releaseNotes(body: String, language: String): String {
    val text = body.replace("\r\n", "\n")
    val header = "<details>\n<summary><b>Русская версия</b></summary>"
    val end = text.indexOf("</details>")
    val selected = when {
        !text.startsWith(header) || end < header.length -> text
        language == "ru" || language == "uk" -> text.substring(header.length, end)
        else -> text.substring(end + "</details>".length)
    }
    return selected.trim().replace("**", "").replace("`", "")
        .replace(Regex("(?m)^#+[ \\t]*"), "").replace(Regex("(?m)^- "), "• ").take(6000)
        .dropLastWhile { it.isHighSurrogate() }
}

fun apkChecksum(sums: String, apk: String): String? {
    val row = Regex("([a-fA-F0-9]{64})  " + Regex.escape(apk))
    return sums.lineSequence().mapNotNull { row.matchEntire(it)?.groupValues?.get(1) }.singleOrNull()?.lowercase()
}

data class AiCommands(val address: String, val claude: String? = null, val codex: String? = null)

fun aiCommands(origin: String, cloud: Boolean): AiCommands {
    val address = "$origin/mcp"
    if (!Regex("""^https://[A-Za-z0-9.-]+(:\d{1,5})?$""").matches(origin)) return AiCommands(address)
    val name = if (cloud) "kassentra-idc-cloud" else "kassentra-idc"
    return AiCommands(address, "claude mcp add --transport http $name $address", "codex mcp add $name --url $address")
}
