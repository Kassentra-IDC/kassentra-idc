package com.kassentra.idc

import java.security.MessageDigest

data class DeviceRules(val readonly: Boolean = false, val deny: List<String> = emptyList(),
    val folders: List<String> = emptyList(), val workspaceOnly: Boolean = false,
    val filesHome: Boolean = false, val readonlyScreen: Boolean = false) {
    val any get() = readonly || workspaceOnly || deny.isNotEmpty() || folders.isNotEmpty() || readonlyScreen
    fun widenedBy(next: DeviceRules) = readonly && !next.readonly || workspaceOnly && !next.workspaceOnly ||
        !filesHome && next.filesHome || !readonlyScreen && next.readonlyScreen ||
        !next.deny.containsAll(deny) || folders.isNotEmpty() && (next.folders.isEmpty() || !folders.containsAll(next.folders))
}

fun ownerId(der: ByteArray) = MessageDigest.getInstance("SHA-256").digest(der).take(8)
    .joinToString("") { "%02x".format(it) }
fun ownerCode(id: String) = id.chunked(4).joinToString(" ")

class Permit internal constructor(private val origin: String, private val device: String, val epoch: Long,
    val until: Long, val scope: String, val phoneUntil: Long, val limits: String, private val issued: Long) {
    fun text() = listOf("kassentra-idc-permit-v1", origin, device, epoch, until, scope, phoneUntil, limits, issued)
        .joinToString("\n")
    fun wire(key: String, signature: String) = mapOf<String, Any>("key" to key, "until" to until,
        "scope" to scope, "phone_until" to phoneUntil, "limits" to limits, "issued" to issued, "sig" to signature)
}

fun permit(origin: String, device: String, now: Long, minutes: Int, rules: DeviceRules,
    epoch: Long? = null, currentEnd: Long? = null, phone: Boolean = false, phoneOnly: Boolean = false,
    phoneUntil: Long = 0, readOnly: Boolean = false, issued: Long = now): Permit {
    require(phoneUntil >= 0 && now > 0 && device.isNotBlank() && (origin + device).none { it == '\n' || it == '\r' })
    val until = currentEnd ?: Math.addExact(now, minutes * 60000L)
    require(until > now && (epoch == null || epoch in 1..until))
    val scope = when {
        readOnly -> "workspace-read"
        phoneOnly -> "phone-session"
        phone -> "terminal-session-android"
        else -> "terminal-session"
    }
    val limits = listOf(readOnly || rules.readonly, rules.workspaceOnly, rules.filesHome, rules.readonlyScreen)
        .joinToString("") { if (it) "1" else "0" }
    return Permit(origin.lowercase().trimEnd('/'), device, epoch ?: until, until, scope,
        if (!readOnly && (phone || phoneOnly)) minOf(phoneUntil, until) else 0, limits, issued)
}

fun trustedNow(server: Long, phone: Long) =
    if (server > 0 && server - phone in -300_000L..300_000L) server else phone

fun nextIssued(now: Long, saved: Long, reported: Long?): Long? {
    val last = maxOf(saved, reported ?: 0L)
    if (last < now) return now
    return if (last - now < 240_000L && last < Long.MAX_VALUE) last + 1 else null
}

/** Never sign further than the longest access: 12 hours, 30 days for reading only (and ten minutes for the clocks). */
fun endAllowed(until: Long, phone: Long, readOnly: Boolean) =
    until - phone <= (if (readOnly) 30L * 24 else 12L) * 3_600_000L + 600_000L

/** The limits this phone has set itself win over looser ones told by the server. */
fun DeviceRules.withOwn(own: DeviceRules?) = if (own == null) this else copy(readonly = readonly || own.readonly,
    workspaceOnly = workspaceOnly || own.workspaceOnly, filesHome = filesHome && own.filesHome,
    readonlyScreen = readonlyScreen && own.readonlyScreen)

/** What this phone signed last for an open access; a longer time does not add rights to it. */
data class Signed(val epoch: Long, val scope: String, val phoneUntil: Long) {
    fun text() = "$epoch|$scope|$phoneUntil"
    companion object {
        fun parse(s: String?): Signed? {
            val p = s?.split('|') ?: return null
            if (p.size != 3) return null
            return Signed(p[0].toLongOrNull() ?: return null, p[1], p[2].toLongOrNull() ?: return null)
        }
    }
}
