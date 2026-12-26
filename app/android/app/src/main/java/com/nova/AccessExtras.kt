package com.nova

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import com.nova.core.design.R
import java.time.Instant
import kotlinx.coroutines.flow.first

/** C325: the owner's access schedules, kept on this phone (one line per schedule). */
object ScheduleStore {
    private fun sp(c: Context) = c.getSharedPreferences("idc_schedule", Context.MODE_PRIVATE)
    fun all(c: Context): List<AccessSchedule> =
        sp(c).getString("list", "").orEmpty().lines().mapNotNull { AccessSchedule.decode(it) }
    fun of(c: Context, origin: String, device: String) = all(c).firstOrNull { it.origin == origin && it.device == device }
    fun put(c: Context, s: AccessSchedule) = save(c, all(c).filterNot { it.origin == s.origin && it.device == s.device } + s)
    fun remove(c: Context, origin: String, device: String) = save(c, all(c).filterNot { it.origin == origin && it.device == device })
    private fun save(c: Context, list: List<AccessSchedule>) = sp(c).edit().putString("list", list.joinToString("\n") { it.encode() }).apply()
    /** A window is opened once: if the owner closes the access inside it, the app does not open it again. */
    fun opened(c: Context, key: String) = sp(c).getBoolean("opened:$key", false)
    fun markOpened(c: Context, key: String) {
        val e = sp(c).edit().putBoolean("opened:$key", true)
        // Old marks are dropped so the file stays small.
        sp(c).all.keys.filter { it.startsWith("opened:") }.sorted().dropLast(200).forEach { e.remove(it) }
        e.apply()
    }
}

/** Opens access by schedule and tells the owner what the AI did when an access ends. Called by the watch service. */
object AccessAutomation {
    private const val CH = "idc_summary"
    private val seen = HashMap<String, Long>()  // device key -> time the access was first seen open

    private fun channel(c: Context) {
        c.getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CH, str(R.string.idc_summary_channel), NotificationManager.IMPORTANCE_DEFAULT))
    }

    suspend fun onState(c: Context, l: IdcLink, st: IdcState) {
        val now = st.serverNow.takeIf { it > 0 } ?: System.currentTimeMillis()
        if (!st.stopped) for (s in ScheduleStore.all(c).filter { it.origin == l.origin }) {
            val d = st.devices.firstOrNull { it.id == s.device } ?: continue
            if (d.shiftUntil != null) continue
            val (start, _) = s.window(Instant.ofEpochMilli(now)) ?: continue
            val key = s.device + ":" + start
            if (ScheduleStore.opened(c, key)) continue
            val minutes = s.minutesToOpen(Instant.ofEpochMilli(now)) ?: continue
            runCatching { if (s.readonly) Idc.openReadonly(l, d.id, minutes) else Idc.openShift(l, d.id, minutes, false) }
                .onSuccess { ScheduleStore.markOpened(c, key) }
        }
        for (d in st.devices) {
            val key = l.origin + "|" + d.id
            if (d.shiftUntil != null) { seen.putIfAbsent(key, now); continue }
            val since = seen.remove(key) ?: continue
            summarize(c, l, d, since)
        }
    }

    private suspend fun summarize(c: Context, l: IdcLink, d: IdcDevice, since: Long) {
        val rows = runCatching { Idc.journal(l, d.id) }.getOrNull()?.filter { it.created >= since - 60_000 } ?: return
        if (rows.isEmpty()) return
        val commands = rows.count { it.op in setOf("idc_run", "idc_batch", "idc_shell_exec", "idc_adb_shell") }
        val changed = rows.filter { it.op in setOf("idc_write_file", "idc_edit_file", "idc_edit_lines", "idc_move", "idc_restore") }
        val backups = rows.count { BackupRestore.idIn(it.result) != null }
        val text = str(R.string.idc_summary_text, rows.size, commands, changed.size, backups)
        channel(c)
        val open = PendingIntent.getActivity(c, 7, Intent(c, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val n = Notification.Builder(c, CH).setSmallIcon(android.R.drawable.ic_menu_info_details)
            .setContentTitle(str(R.string.idc_summary_title, d.label)).setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text)).setContentIntent(open).setAutoCancel(true).build()
        runCatching { c.getSystemService(NotificationManager::class.java).notify(("sum" + d.id).hashCode(), n) }
    }
}

/** C326: every 30 minutes the watch service checks the owner's Linux computers over SSH (no AI involved). */
object MachineAlertCheck {
    private const val CH = "idc_alerts"
    private fun sp(c: Context) = c.getSharedPreferences("idc_alerts", Context.MODE_PRIVATE)
    fun enabled(c: Context) = sp(c).getBoolean("on", true)
    fun set(c: Context, on: Boolean) = sp(c).edit().putBoolean("on", on).apply()

    suspend fun round(c: Context) {
        if (!enabled(c)) return
        val devices = runCatching { NovaData.devices(c).first() }.getOrDefault(emptyList())
        for (d in devices.filter { !it.os.contains("windows", ignoreCase = true) }) {
            val out = runCatching { ShellChannel.run(c, d.id, MachineAlerts.SCRIPT, max = 8192, timeoutSec = 15) }.getOrNull() ?: continue
            for (a in MachineAlerts.alerts(MachineAlerts.parse(out))) notifyOnce(c, d, a)
        }
    }

    private fun notifyOnce(c: Context, d: Device, a: MachineAlerts.Alert) {
        val key = d.id + "|" + a.kind
        val now = System.currentTimeMillis()
        if (now - sp(c).getLong(key, 0L) < 12 * 3_600_000L) return
        if (AppPrefs.inQuiet(c)) return  // C354 quiet hours: the next round after them tells it
        sp(c).edit().putLong(key, now).apply()
        val text = when {
            a.kind.startsWith("disk:") -> str(R.string.idc_alert_disk, a.detail)
            a.kind == "temp" -> str(R.string.idc_alert_temp, a.detail)
            else -> str(R.string.idc_alert_failed, a.detail)
        }
        val nm = c.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CH, str(R.string.idc_alert_channel), NotificationManager.IMPORTANCE_DEFAULT))
        // A tap opens Diagnostics and repair of this computer; one request code per alert keeps their targets apart.
        val tap = Intent(c, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            .putExtra("open", "diag").putExtra("device", d.id)
        val open = PendingIntent.getActivity(c, key.hashCode(), tap, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val n = Notification.Builder(c, CH).setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(d.name).setContentText(text).setStyle(Notification.BigTextStyle().bigText(text))
            .setContentIntent(open).setAutoCancel(true).build()
        runCatching { nm.notify(key.hashCode(), n) }
    }
}
