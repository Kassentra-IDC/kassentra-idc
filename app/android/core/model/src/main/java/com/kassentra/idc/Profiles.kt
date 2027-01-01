package com.kassentra.idc

/** A machine the user connects to. Any Unicode name; routes are tried LAN first, then Tailscale. */
data class Device(
    val id: String, val name: String, val user: String, val port: Int,
    val lanHost: String, val tailscaleHost: String, val os: String, val color: Long, val hostPin: String?,
    val keyId: String? = null
)

/** A project folder on a device (workspace anchor for files, tasks and terminal tabs). */
data class Project(val id: String, val deviceId: String, val name: String, val remotePath: String)

/** Persisted UI settings. [lang] is a language code or "system" (as the phone is set up). */
data class AppSettings(
    val theme: String = "Neon", val monoSize: Int = 14, val lang: String = "system",
    val tasksFirst: Boolean = false, val activeDevice: String? = null, val uiScale: Float = 1f,
    /** The machine of the master server chosen by the owner (null = find the first with the command). */
    val repairServer: String? = null,
)

fun importedOrigin(raw: String): String? {
    val u = runCatching { java.net.URI(raw).parseServerAuthority() }.getOrNull() ?: return null
    if (!u.scheme.equals("https", true) || u.host.isNullOrBlank() || u.rawUserInfo != null ||
        u.rawPath !in listOf("", "/") || u.rawQuery != null || u.rawFragment != null ||
        u.rawAuthority.endsWith(':') || u.port != -1 && u.port !in 1..65535) return null
    return "https://" + u.rawAuthority.lowercase()
}

fun Device.sameEndpoint(other: Device) = port == other.port && lanHost == other.lanHost &&
    tailscaleHost == other.tailscaleHost && user == other.user
