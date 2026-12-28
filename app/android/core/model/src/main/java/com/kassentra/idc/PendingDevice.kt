package com.kassentra.idc

import org.json.JSONObject

data class PendingDevice(val id: String, val code: String, val expires: Long) {
    val key get() = "$id:$code:$expires"
}

fun parsePendingDevices(state: JSONObject): List<PendingDevice> {
    val rows = state.optJSONArray("pending_devices") ?: return emptyList()
    return (0 until rows.length()).map { i ->
        val row = rows.getJSONObject(i)
        PendingDevice(row.getString("device_id"), row.getString("short_code"), row.getLong("expires"))
    }
}

fun shouldNotifyPairing(pending: List<PendingDevice>, seen: Set<String>) = pending.any { it.key !in seen }
