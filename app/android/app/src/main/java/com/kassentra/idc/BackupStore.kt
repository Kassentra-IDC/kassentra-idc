package com.kassentra.idc

import android.content.Context
import java.io.File
import org.json.JSONArray
import org.json.JSONObject

/** What the settings backup keeps from the master: non-secret server addresses, so the owner can link them again. */
object BackupStore {
    data class RestoreNotice(val missingKeys: List<RestoreDevice>, val serversToRelink: List<String>) {
        val any: Boolean get() = missingKeys.isNotEmpty() || serversToRelink.isNotEmpty()
    }

    private fun file(c: Context) = File(c.filesDir, "backup_servers.json")

    @Synchronized fun saveServers(c: Context, links: List<IdcLink>) {
        if (links.isEmpty()) { runCatching { file(c).delete() }; return }
        val arr = JSONArray()
        links.forEach { link -> arr.put(JSONObject().put("origin", link.origin).put("name", link.name ?: "")) }
        runCatching { file(c).writeText(arr.toString()) }
    }

    fun backupServers(c: Context): List<Pair<String, String>> = runCatching {
        val arr = JSONArray(file(c).readText())
        (0 until arr.length()).map { i -> arr.getJSONObject(i).let { it.optString("origin") to it.optString("name") } }
    }.getOrDefault(emptyList()).mapNotNull { (raw, name) -> importedOrigin(raw)?.let { it to name } }

    /** After a restore the settings and the machine list are back, but the keys and the server tokens are not. */
    fun notice(c: Context, devices: List<Device>): RestoreNotice {
        val available = KeyVault.list(c).map { it.id }.toSet()
        val restored = devices.map { RestoreDevice(it.id, it.name, it.keyId, !it.hostPin.isNullOrBlank()) }
        // Restored profiles have neither the old pin nor a key reference.
        val imported = KassentraData.restoredMachines(c)
        val missing = RestoreRules.missingKeyDevices(restored, available) +
            restored.filter { !it.paired && it.id in imported }
        val origins = backupServers(c).map { it.first }
        val linked = Idc.links(c).map { it.origin }.toSet()
        val relink = RestoreRules.serversToRelink(origins, linked)
        return RestoreNotice(missing, relink)
    }
}
