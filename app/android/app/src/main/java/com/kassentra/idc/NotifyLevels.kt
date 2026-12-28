package com.kassentra.idc

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.media.AudioAttributes
import android.media.RingtoneManager
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.provider.Settings
import com.kassentra.idc.core.design.R

/**
 * C402: three notification levels. Urgent pops up over any app with sound and vibration;
 * Important is a normal notification; Quiet makes no sound. Android fixes a channel's sound and
 * vibration once it exists, so a change makes a new channel id (versioned) and drops the old one.
 */
object NotifyLevels {
    enum class Level(val key: String, val importance: Int, val defSound: String, val defVibrate: Boolean, val title: Int) {
        Urgent("urgent", NotificationManager.IMPORTANCE_HIGH, "raw:snd_signal", true, R.string.notif_level_urgent),
        Important("important", NotificationManager.IMPORTANCE_DEFAULT, "raw:snd_marimba", true, R.string.notif_level_important),
        Quiet("quiet", NotificationManager.IMPORTANCE_LOW, NONE, false, R.string.notif_level_quiet),
    }
    const val NONE = "none"
    /** Our own sounds (synthesized for the app), in menu order. */
    val SOUNDS = listOf(
        "snd_signal" to R.string.notif_sound_signal, "snd_voskhod" to R.string.notif_sound_voskhod,
        "snd_marimba" to R.string.notif_sound_marimba, "snd_steklo" to R.string.notif_sound_steklo,
        "snd_puzyr" to R.string.notif_sound_puzyr, "snd_kosmos" to R.string.notif_sound_kosmos,
    )
    private val LEGACY = listOf("idc_requests", "idc_summary", "idc_alerts")
    private val VIBE_URGENT = longArrayOf(0, 300, 150, 300, 150, 500)
    private val VIBE_NORMAL = longArrayOf(0, 200, 120, 200)

    private fun sp(c: Context) = c.getSharedPreferences("notify", Context.MODE_PRIVATE)
    private fun nm(c: Context) = c.getSystemService(NotificationManager::class.java)

    fun sound(c: Context, l: Level): String = sp(c).getString("sound_${l.key}", l.defSound) ?: l.defSound
    fun vibrate(c: Context, l: Level): Boolean = sp(c).getBoolean("vibrate_${l.key}", l.defVibrate)
    /** Urgent cannot be turned off: without it an AI waits for an answer that never comes. */
    fun enabled(c: Context, l: Level): Boolean = l == Level.Urgent || sp(c).getBoolean("on_${l.key}", true)
    /** Master switch: off means the app posts no notifications at all. */
    fun allOn(c: Context): Boolean = sp(c).getBoolean("all", true)
    fun setAllOn(c: Context, on: Boolean) { sp(c).edit().putBoolean("all", on).apply()
        if (!on) runCatching { nm(c).activeNotifications.filter { it.id != 7001 }.forEach { n -> nm(c).cancel(n.tag, n.id) } } }
    /** Ring an unanswered urgent notification again; the owner can turn it off. */
    fun repeat(c: Context): Boolean = sp(c).getBoolean("repeat", true)
    fun setRepeat(c: Context, on: Boolean) { sp(c).edit().putBoolean("repeat", on).apply() }
    fun setEnabled(c: Context, l: Level, on: Boolean) { if (l != Level.Urgent) sp(c).edit().putBoolean("on_${l.key}", on).apply() }

    private fun id(c: Context, l: Level) = "idc_${l.key}_v${sp(c).getInt("ver_${l.key}", 1)}"

    fun uri(c: Context, s: String): Uri? = when {
        s.startsWith("raw:") -> Uri.parse("android.resource://${c.packageName}/raw/${s.removePrefix("raw:")}")
        s.startsWith("uri:") -> Uri.parse(s.removePrefix("uri:"))
        else -> null
    }

    @Synchronized fun ensure(c: Context) {
        val nm = nm(c)
        val keep = Level.entries.map { id(c, it) }.toSet()
        nm.notificationChannels.map { it.id }
            .filter { it in LEGACY || (Level.entries.any { l -> it.startsWith("idc_${l.key}_v") } && it !in keep) }
            .forEach { runCatching { nm.deleteNotificationChannel(it) } }
        for (l in Level.entries) {
            val ch = NotificationChannel(id(c, l), str(l.title), l.importance)
            ch.description = str(when (l) { Level.Urgent -> R.string.notif_level_urgent_note; Level.Important -> R.string.notif_level_important_note; Level.Quiet -> R.string.notif_level_quiet_note })
            val u = uri(c, sound(c, l))
            if (u == null) ch.setSound(null, null)
            else ch.setSound(u, AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_NOTIFICATION)
                .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION).build())
            val v = vibrate(c, l)
            ch.enableVibration(v)
            if (v) ch.vibrationPattern = if (l == Level.Urgent) VIBE_URGENT else VIBE_NORMAL
            ch.lockscreenVisibility = Notification.VISIBILITY_PRIVATE
            if (l == Level.Urgent) ch.enableLights(true)
            nm.createNotificationChannel(ch)
        }
    }

    /** Channel id to post on, or null when the owner turned this level off. */
    fun channel(c: Context, l: Level): String? { ensure(c); return if (allOn(c) && enabled(c, l)) id(c, l) else null }

    fun set(c: Context, l: Level, sound: String = sound(c, l), vibrate: Boolean = vibrate(c, l)) {
        val p = sp(c)
        p.edit().putString("sound_${l.key}", sound).putBoolean("vibrate_${l.key}", vibrate)
            .putInt("ver_${l.key}", p.getInt("ver_${l.key}", 1) + 1).apply()
        ensure(c)
    }

    fun preview(c: Context, s: String) { uri(c, s)?.let { u -> runCatching { RingtoneManager.getRingtone(c, u)?.play() } } }

    /** The sound picker of the phone (its own sounds and files the owner added). */
    fun pickerIntent(c: Context, l: Level): Intent = Intent(RingtoneManager.ACTION_RINGTONE_PICKER)
        .putExtra(RingtoneManager.EXTRA_RINGTONE_TYPE, RingtoneManager.TYPE_NOTIFICATION)
        .putExtra(RingtoneManager.EXTRA_RINGTONE_SHOW_SILENT, false)
        .putExtra(RingtoneManager.EXTRA_RINGTONE_SHOW_DEFAULT, true)
        .putExtra(RingtoneManager.EXTRA_RINGTONE_EXISTING_URI, uri(c, sound(c, l)))

    /** Urgent notification not answered: alert again at 30 and 60 s while it is still shown and not expired. */
    fun remind(c: Context, nid: Int, n: Notification, until: Long) {
        if (!repeat(c)) return
        val app = c.applicationContext
        val h = Handler(Looper.getMainLooper())
        for (delay in listOf(30_000L, 60_000L)) h.postDelayed({
            val nm = nm(app)
            if (repeat(app) && System.currentTimeMillis() < until - 3_000 && nm.activeNotifications.any { it.id == nid })
                runCatching { nm.notify(nid, n) }
        }, delay)
    }

    // ---- Readiness: what stops urgent notifications from popping up
    fun notificationsOff(c: Context) = !nm(c).areNotificationsEnabled()
    fun urgentLowered(c: Context): Boolean {
        ensure(c)
        return (nm(c).getNotificationChannel(id(c, Level.Urgent))?.importance ?: NotificationManager.IMPORTANCE_HIGH) < NotificationManager.IMPORTANCE_HIGH
    }
    fun batteryLimited(c: Context) = !c.getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(c.packageName)
    fun xiaomi(): Boolean = listOf(Build.MANUFACTURER, Build.BRAND).any { it.lowercase() in setOf("xiaomi", "redmi", "poco") }

    fun appSettings(c: Context) = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, c.packageName)
    fun channelSettings(c: Context, l: Level): Intent { ensure(c)
        return Intent(Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, c.packageName)
            .putExtra(Settings.EXTRA_CHANNEL_ID, id(c, l)) }
    fun batterySettings() = Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
    fun autostart() = Intent().setComponent(ComponentName("com.miui.securitycenter", "com.miui.permcenter.autostart.AutoStartManagementActivity"))

    fun open(c: Context, i: Intent, fallback: Intent? = null) {
        val ok = runCatching { c.startActivity(i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }.isSuccess
        if (!ok && fallback != null) runCatching { c.startActivity(fallback.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
    }

    /** A test urgent notification in 5 s, so the owner can switch to another app and see it pop up. */
    fun test(c: Context) {
        val app = c.applicationContext
        Handler(Looper.getMainLooper()).postDelayed({
            val ch = channel(app, Level.Urgent) ?: return@postDelayed
            val text = str(R.string.notif_test_text)
            runCatching { nm(app).notify(7999, Notification.Builder(app, ch).setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setContentTitle(str(R.string.notif_test_title)).setContentText(text)
                .setStyle(Notification.BigTextStyle().bigText(text)).setAutoCancel(true)
                .setTimeoutAfter(60_000).build()) }
        }, 5_000)
    }
}
