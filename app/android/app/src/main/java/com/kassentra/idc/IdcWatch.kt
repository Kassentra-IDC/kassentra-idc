package com.kassentra.idc

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import com.kassentra.idc.core.design.R

/** Notification tap -> open the AI access screen. */
/** Audit C336: "Allow" from a notification needs an unlocked phone (Android 12+); "Deny" stays one tap. */
internal fun Notification.Action.Builder.unlocked(): Notification.Action.Builder =
    if (android.os.Build.VERSION.SDK_INT >= 31) setAuthenticationRequired(true) else this

object IdcNav {
    var open by mutableStateOf(false)
    var openReports by mutableStateOf(false)
    var openDiag by mutableStateOf<MachineProblem?>(null)
}

/** Owner's switch for AI request notifications (kept on the phone). */
object IdcWatch {
    // Deliver full snapshots to the visible app without retaining them in the service.
    val snapshots = kotlinx.coroutines.flow.MutableSharedFlow<Pair<IdcLink, IdcState>>(extraBufferCapacity = 8)
    private fun sp(c: Context) = c.getSharedPreferences("idc", Context.MODE_PRIVATE)
    fun enabled(c: Context) = sp(c).getBoolean("watch", false)
    fun set(c: Context, on: Boolean) { sp(c).edit().putBoolean("watch", on).apply(); if (on) start(c) else stop(c) }
    fun start(c: Context) {
        if (suppressed(c)) return
        // The owner left the app on purpose: the service waits for the next start.
        val watchAi = enabled(c) && Idc.links(c).isNotEmpty()
        val watchAuthor = ReportsConfig.configured && AuthorKey.has(c)
        if (!watchAi && !watchAuthor) return
        runCatching { c.startForegroundService(Intent(c, IdcWatchService::class.java)) }
    }
    fun stop(c: Context) { c.stopService(Intent(c, IdcWatchService::class.java)) }

    /**
     * The owner leaves the app: the service stops with its notification and does not start itself before the next
     * start of the app. The switch "Notify about AI requests" keeps its state.
     */
    fun suppress(c: Context) { sp(c).edit().putBoolean("suppressed", true).apply(); stop(c) }

    /** Is the service held back because the owner left the app? */
    fun suppressed(c: Context): Boolean = sp(c).getBoolean("suppressed", false)

    /** The app is started again: the service may watch the requests once more. */
    fun resume(c: Context) { sp(c).edit().putBoolean("suppressed", false).apply() }
}

private object IdcNotify {
    const val ONGOING = 7001
    private const val WATCH = "idc_watch"
    private fun urgent(c: Context): String? = NotifyLevels.channel(c, NotifyLevels.Level.Urgent)
    private fun important(c: Context): String? = NotifyLevels.channel(c, NotifyLevels.Level.Important)
    private fun nm(c: Context) = c.getSystemService(NotificationManager::class.java)
    private val shown = java.util.concurrent.ConcurrentHashMap<String, Int>()

    fun channels(c: Context) {
        nm(c).createNotificationChannel(NotificationChannel(WATCH, str(R.string.idc_channel_watching), NotificationManager.IMPORTANCE_MIN))
        NotifyLevels.ensure(c)
    }
    private fun open(c: Context): PendingIntent = PendingIntent.getActivity(c, 1,
        NavigationIdentity.mark(c, Intent(c, MainActivity::class.java)).putExtra("open", "idc").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    private fun openReports(c: Context): PendingIntent = PendingIntent.getActivity(c, 2,
        NavigationIdentity.mark(c, Intent(c, MainActivity::class.java)).putExtra("open", "reports").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)

    fun authorReports(c: Context, count: Int) {
        channels(c)
        val text = str(R.string.report_author_notification_text, count)
        val ch = important(c) ?: return
        nm(c).notify(7400, Notification.Builder(c, ch).setSmallIcon(android.R.drawable.ic_dialog_info)
            .setContentTitle(str(R.string.report_author_notification_title)).setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setVisibility(Notification.VISIBILITY_PRIVATE).setContentIntent(openReports(c))
            .setAutoCancel(true).build())
    }

    fun leftovers(c: Context, tag: String, label: String) {
        channels(c)
        val text = str(R.string.c430_left, label)
        nm(c).notify(tag, 2, Notification.Builder(c, important(c) ?: return)
            .setSmallIcon(android.R.drawable.ic_dialog_info).setContentTitle(str(R.string.idc_app_title))
            .setContentText(text).setStyle(Notification.BigTextStyle().bigText(text))
            .setOnlyAlertOnce(true).setContentIntent(open(c)).setAutoCancel(true).build())
    }

    fun servicesUpdated(c: Context, title: String, text: String) {
        channels(c)
        val ch = important(c) ?: return
        nm(c).notify(7500, Notification.Builder(c, ch).setSmallIcon(android.R.drawable.ic_dialog_info)
            .setContentTitle(title).setContentText(text).setContentIntent(open(c)).setAutoCancel(true).build())
    }

    fun ongoing(c: Context): Notification = Notification.Builder(c, WATCH)
        .setSmallIcon(android.R.drawable.ic_lock_lock)
        .setContentTitle(str(R.string.idc_app_title))
        .setContentText(str(R.string.idc_notif_waiting_requests))
        .setContentIntent(open(c)).setOngoing(true).build()

    // Stable tag replaces the summary per server. Persist only active keys across service restarts.
    fun pairing(c: Context, origin: String, pending: List<PendingDevice>, now: Long) {
        val tag = "pair:$origin"
        val prefs = c.getSharedPreferences("idc", Context.MODE_PRIVATE)
        val previous = prefs.getStringSet(tag, emptySet()).orEmpty()
        val current = pending.mapTo(mutableSetOf()) { it.key }
        if (previous == current) return
        if (current.isEmpty()) {
            nm(c).cancel(tag, 1)
            prefs.edit().remove(tag).apply()
            return
        }
        val title = strPlural(R.plurals.idc_notif_new_computers, pending.size, pending.size)
        val alert = shouldNotifyPairing(pending, previous)
        if (alert || nm(c).activeNotifications.any { it.tag == tag }) {
            nm(c).notify(tag, 1, Notification.Builder(c, urgent(c) ?: return).setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setContentTitle(title).setContentText(origin).setOnlyAlertOnce(!alert)
                .setVisibility(Notification.VISIBILITY_PRIVATE).setContentIntent(open(c))
                .setTimeoutAfter((pending.maxOf { it.expires } - now).coerceAtLeast(1L))
                .setAutoCancel(true).build())
        }
        prefs.edit().putStringSet(tag, current).apply()
    }

    /** One notification per AI request; on the lock screen only a neutral line is shown. */
    fun request(c: Context, origin: String, r: IdcRequest) {
        val id = 7100 + (r.id.hashCode() and 0xffff)
        val text = if (r.phone) str(R.string.idc_notif_requests_access_phone, r.client, r.device, r.hours)
            else str(R.string.idc_notif_requests_access, r.client, r.device, r.hours)
        val public = Notification.Builder(c, urgent(c) ?: return).setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(str(R.string.idc_notif_request_title)).build()
        val n = Notification.Builder(c, urgent(c) ?: return).setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(str(R.string.idc_notif_request_title)).setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setVisibility(Notification.VISIBILITY_PRIVATE).setPublicVersion(public)
            .setContentIntent(open(c)).setAutoCancel(true).build()
        nm(c).notify(id, n)
        NotifyLevels.remind(c, id, n, System.currentTimeMillis() + 120_000L)
        shown["$origin|${r.id}"] = id
    }
    /** A3: a risky AI action; Allow/Deny right from the notification (the owner has 2 minutes). */
    fun confirm(c: Context, origin: String, x: IdcConfirm) {
        val id = 7300 + (x.id.hashCode() and 0xffff)
        val detail = visibleText(x.detail)
        val client = visibleText(x.client)
        val text = if (x.device.isNotEmpty()) str(R.string.idc_notif_wants_to_run_on, client, visibleText(x.device), detail)
            else str(R.string.idc_notif_wants_to_run, client, detail)
        fun act(allow: Boolean) = PendingIntent.getBroadcast(c, id * 2 + if (allow) 1 else 0,
            Intent(c, IdcActionReceiver::class.java).putExtra("origin", origin).putExtra("id", x.id).putExtra("allow", allow).putExtra("nid", id),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val public = Notification.Builder(c, urgent(c) ?: return).setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(str(R.string.idc_notif_confirm_public_title)).build()
        val n = Notification.Builder(c, urgent(c) ?: return).setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(str(R.string.idc_notif_confirm_title)).setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setVisibility(Notification.VISIBILITY_PRIVATE).setPublicVersion(public)
            .setTimeoutAfter(maxOf(5_000L, x.expires - System.currentTimeMillis()))
            .addAction(Notification.Action.Builder(null, str(R.string.common_action_deny), act(false)).build())
            // With the fingerprint check on, "Allow" happens in the app (the check needs the screen).
            // C425: then the second button opens the request, so "Deny" is never the only choice.
            .apply {
                addAction(if (!needsReview(x.detail) && !BiometricGate.enabled(c)) Notification.Action.Builder(null, str(R.string.common_action_allow), act(true)).unlocked().build()
                    else Notification.Action.Builder(null, str(R.string.idc_hero_review), open(c)).build())
            }
            .setContentIntent(open(c)).setAutoCancel(true).build()
        nm(c).notify(id, n)
        NotifyLevels.remind(c, id, n, x.expires)
        shown["$origin|${x.id}"] = id
    }
    fun extension(c: Context, origin: String, key: String, text: String, left: Long, device: IdcDevice? = null, review: IdcExtension? = null) {
        val id = ("$origin|$key".hashCode() and 0x3fffffff) + 100000
        fun action(allow: Boolean): PendingIntent {
            val intent = Intent(c, IdcActionReceiver::class.java)
                .setData(android.net.Uri.Builder().scheme("idc").authority("extension")
                    .appendPath(origin).appendPath(key).appendPath(allow.toString()).build())
                .putExtra("origin", origin).putExtra("id", key).putExtra("nid", id)
                .putExtra("expectedMinutes", review?.minutes ?: 0)
                .putExtra("expectedTarget", review?.let { it.deviceId.ifEmpty { it.device } })
                .putExtra("kind", if (device == null) "extension" else "reminder")
                .putExtra("device", device?.id).putExtra("epoch", device?.epoch ?: 0L).putExtra("allow", allow)
            return PendingIntent.getBroadcast(c, id, intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        }
        val title = if (device == null) str(R.string.idc_notif_extension_title) else str(R.string.idc_notif_shift_ending_title)
        val notification = Notification.Builder(c, urgent(c) ?: return).setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle(title).setContentText(text).setStyle(Notification.BigTextStyle().bigText(text))
            .setVisibility(Notification.VISIBILITY_SECRET).setContentIntent(open(c)).setAutoCancel(true)
            .setTimeoutAfter(left.coerceAtLeast(1L)).setOnlyAlertOnce(true)
        if (device == null) notification.addAction(Notification.Action.Builder(null, str(R.string.common_action_no), action(false)).build())
        val yes = if (device == null) str(R.string.common_action_extend) else str(R.string.idc_notif_extend_hours, 1)
        notification.addAction(Notification.Action.Builder(null, yes, action(true)).unlocked().build())
        nm(c).notify(id, notification.build())
        shown["$origin|$key"] = id
    }
    fun cancel(c: Context, nid: Int) = nm(c).cancel(nid)
    /** Requests decided or expired elsewhere: remove their notifications. */
    @Synchronized fun keepOnly(c: Context, origin: String, ids: Set<String>) {
        shown.keys.filter { it.startsWith("$origin|") && it.substringAfter('|') !in ids }.forEach { nm(c).cancel(shown.remove(it)!!) }
    }
}

/**
 * The language of the interface. The service runs in the background, so it reads the stored choice itself and
 * applies it before any text is built: the notifications speak the same language as the screen.
 */
private suspend fun applyLanguage(c: Context) {
    val settings = withTimeoutOrNull(2_000) { KassentraData.settings(c).first() }
    // Without the stored value the language in force is kept: the service must not switch the app over.
    settings?.lang?.let { L10n.apply(c, it) }
}

/** Foreground service: long-polls the owner's server (up to 25 s per call) and notifies new AI access requests. */
class IdcWatchService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val loops = HashMap<String, Job>()
    private var authorJob: Job? = null
    private var alertJob: Job? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // The notification text follows the language of the interface, so the choice is read first.
        scope.launch {
            applyLanguage(this@IdcWatchService)
            IdcNotify.channels(this@IdcWatchService)
            val n = IdcNotify.ongoing(this@IdcWatchService)
            if (Build.VERSION.SDK_INT >= 34) startForeground(IdcNotify.ONGOING, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            else startForeground(IdcNotify.ONGOING, n)
        }
        syncLoops()
        return START_STICKY
    }

    /** One loop per connected server and the author's reports loop; started again when links change. */
    private fun syncLoops() = synchronized(loops) {
        val now = Idc.links(this).map { it.origin }.toSet()
        val watchAi = IdcWatch.enabled(this) && now.isNotEmpty()
        loops.keys.filter { it !in now || !watchAi }.forEach { loops.remove(it)?.cancel() }
        if (watchAi) now.filter { it !in loops }.forEach { o -> loops[o] = scope.launch { watch(o) } }
        val watchAuthor = ReportsConfig.configured && AuthorKey.has(this)
        if (watchAuthor && authorJob?.isActive != true) authorJob = scope.launch { authorLoop() }
        if (!watchAuthor) { authorJob?.cancel(); authorJob = null }
        if (watchAi && alertJob?.isActive != true) alertJob = scope.launch { while (isActive) { runCatching { MachineAlertCheck.round(this@IdcWatchService) }; delay(30L * 60L * 1000L) } }
        if (!watchAi) { alertJob?.cancel(); alertJob = null }
        if (!watchAi && !watchAuthor) stopSelf()
    }

    /** Checks for new user reports every 30 minutes and notifies the author when there are some. */
    private suspend fun authorLoop() {
        var first = true
        while (scope.isActive) {
            try {
                val key = AuthorKey.read(this)
                if (key == null || !ReportsConfig.configured) return
                val groups = withContext(Dispatchers.IO) { ReportClient.authorGroups(key) }
                val latest = groups.maxOfOrNull { it.lastSeen } ?: 0L
                val p = getSharedPreferences("error_reports", Context.MODE_PRIVATE)
                val seen = p.getLong("author_seen", -1L)
                if (seen < 0L) {
                    p.edit().putLong("author_seen", latest).apply()
                } else if (latest > seen) {
                    val count = groups.count { it.lastSeen > seen }.coerceAtLeast(1)
                    IdcNotify.authorReports(this, count)
                    p.edit().putLong("author_seen", latest).apply()
                }
            } catch (_: Throwable) {
                // An unreachable server is tried again on the next round; nothing is written to logs.
            }
            first = false
            delay(30L * 60L * 1000L)
        }
    }

    private suspend fun watch(origin: String) {
        var seen = ""
        val notified = HashSet<String>()
        var backoff = 30_000L
        while (scope.isActive) {
            val l = Idc.links(this).firstOrNull { it.origin == origin } ?: return
            if (!IdcWatch.enabled(this)) return
            applyLanguage(this)
            try {
                val start = android.os.SystemClock.elapsedRealtime()
                val st = Idc.stateWait(l, seen)
                IdcWatch.snapshots.tryEmit(l to st)
                runCatching { AccessAutomation.onState(this, l, st) }
                val immediate = seen == st.pendingHash && android.os.SystemClock.elapsedRealtime() - start < 20_000
                backoff = 30_000L
                seen = st.pendingHash
                val ids = st.requests.map { it.id }.toMutableSet()
                ids.addAll(st.confirms.map { it.id })
                val now = st.serverNow.takeIf { it > 0 } ?: System.currentTimeMillis()
                IdcNotify.pairing(this, origin, st.pendingDevices, now)
                st.extensions.forEach { x ->
                    ids.add(x.id)
                    if (x.id !in notified) {
                        val text = str(R.string.idc_notif_extension_text, x.client, x.device, x.minutes, x.reason)
                        IdcNotify.extension(this, origin, x.id, text, x.expires - now, review = x)
                        notified += x.id
                    }
                }
                st.devices.forEach { d ->
                    d.leftovers.forEach { report ->
                        val tag = "leftovers:$origin:${d.id}:${report.epoch}"
                        ids.add(tag)
                        if (notified.add(tag)) IdcNotify.leftovers(this, tag, d.label)
                    }
                    val end = d.shiftUntil ?: return@forEach
                    if (d.epoch != null && end - now in 1L..600_000L) {
                        val key = "end:" + d.id + ":" + d.epoch + ":" + end
                        ids.add(key)
                        if (key !in notified) {
                            val time = L10n.time(end)
                            IdcNotify.extension(this, origin, key, str(R.string.idc_notif_shift_ending_text, d.label, time), end - now, d)
                            notified += key
                        }
                    }
                }
                st.requests.filter { it.id !in notified }.forEach { IdcNotify.request(this, origin, it); notified += it.id }
                st.confirms.filter { it.id !in notified }.forEach { IdcNotify.confirm(this, origin, it); notified += it.id }
                notified.retainAll(ids)
                IdcNotify.keepOnly(this, origin, ids)
                // Immediate hosts and older servers must not spin on unchanged state.
                delay(if (immediate || seen.isEmpty()) 30_000L else 250L)
            } catch (e: IdcError) {
                if (e.code == 401) return  // this server revoked the app; others keep running
                seen = ""
                delay(backoff)
                backoff = (backoff * 2).coerceAtMost(120_000L)
            } catch (e: Exception) {
                seen = ""
                delay(backoff)
                backoff = (backoff * 2).coerceAtMost(120_000L)
            }
        }
    }

    override fun onDestroy() { scope.cancel(); super.onDestroy() }
}

/** After a phone restart or an app update the watch starts again by itself (if the owner enabled it). */
class IdcBootReceiver : BroadcastReceiver() {
    override fun onReceive(c: Context, i: Intent) {
        if (i.action == Intent.ACTION_BOOT_COMPLETED || i.action == Intent.ACTION_MY_PACKAGE_REPLACED) {
            if (!IdcWatch.suppressed(c)) IdcWatch.start(c)
        }
    }
}

/** Allow/Deny tapped on a confirmation notification: answer the server in the background and clear the notification. */
class IdcActionReceiver : android.content.BroadcastReceiver() {
    override fun onReceive(c: Context, i: Intent) {
        val l = Idc.links(c).firstOrNull { it.origin == i.getStringExtra("origin") } ?: return
        val id = i.getStringExtra("id") ?: return
        val done = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val allow = i.getBooleanExtra("allow", false)
                runCatching {
                    when (i.getStringExtra("kind")) {
                        "reminder" -> Idc.extend(l, requireNotNull(i.getStringExtra("device")), i.getLongExtra("epoch", 0L), 60)
                        "extension" -> Idc.extension(l, id, allow, i.getIntExtra("expectedMinutes", 0),
                            i.getStringExtra("expectedTarget").orEmpty())
                        else -> Idc.confirm(l, id, allow)
                    }
                }.onSuccess { IdcNotify.cancel(c, i.getIntExtra("nid", 0)) }
            }
            finally { done.finish() }
        }
    }
}

/** C377: "the services are updated" after "Update the service everywhere", also when the app is in the background. */
internal fun notifyServicesUpdated(c: Context, title: String, text: String) = runCatching { IdcNotify.servicesUpdated(c, title, text) }
