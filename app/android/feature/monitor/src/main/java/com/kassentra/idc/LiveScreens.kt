package com.kassentra.idc

import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.mutableStateOf
import kotlinx.coroutines.launch
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameMillis
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipRect
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.kassentra.idc.core.design.R
import kotlin.math.roundToInt

/** Size of a file or a memory block; the units stay technical (B, KiB, MiB, …). */
fun bytes(v: Long): String {
    val u = listOf("B", "KiB", "MiB", "GiB", "TiB"); var x = v.toDouble(); var i = 0
    while (x >= 1024 && i < u.lastIndex) { x /= 1024; i++ }
    val locale = L10n.current().locale
    val number = if (i == 0) v.toString() else String.format(locale, if (x < 10) "%.1f" else "%.0f", x)
    return str(R.string.mach_size_value, number, u[i])
}

/** How long something runs, in the language of the interface. */
fun duration(sec: Long): String {
    val d = sec / 86400; val h = sec % 86400 / 3600; val m = sec % 3600 / 60
    return when {
        d > 0 -> str(R.string.mach_duration_days_hours, d, h)
        h > 0 -> str(R.string.mach_duration_hours_minutes, h, m)
        else -> str(R.string.mach_duration_minutes, m)
    }
}

/** Old call shape for the screens that still pass the language flag; the text now follows the interface. */
fun duration(sec: Long, ru: Boolean): String = duration(sec)

/** Numbers are shown with the decimal separator of the chosen language. */
@Composable
private fun fmt(value: Float, decimals: Int = 1): String =
    String.format(LocalAppLanguage.current.locale, "%.${decimals}f", value)

private fun tempLabel(n: String) = when (n) { "k10temp", "coretemp" -> "CPU"; "amdgpu", "nouveau" -> "GPU"; "nvme" -> "NVMe"; "acpitz" -> "ACPI"; else -> n }

@Composable
fun Dot(color: Color) = Box(Modifier.size(9.dp).clip(RoundedCornerShape(5.dp)).background(color))

@Composable
fun ConnBanner() {
    val c by SshHub.conn.collectAsState()
    val context = LocalContext.current
    val p = LocalPalette.current
    val scope = rememberCoroutineScope()
    // A refused key comes back in a moment and looks the same: without this a tap on "Retry" seemed to do nothing.
    var trying by remember { mutableStateOf(false) }
    Panel {
        if (trying) Row(verticalAlignment = Alignment.CenterVertically) {
            Dot(p.muted); Spacer(Modifier.width(8.dp)); Txt(tr(R.string.term_state_connecting), 13)
        } else when (val s = c) {
            Conn.Idle -> Caption(tr(R.string.mach_conn_not_started))
            is Conn.Connecting -> Row(verticalAlignment = Alignment.CenterVertically) {
                Dot(p.muted); Spacer(Modifier.width(8.dp)); Txt(tr(R.string.mach_conn_connecting, s.route), 13)
            }
            is Conn.Online -> {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Badge(tr(R.string.common_state_online), p.ok); Spacer(Modifier.width(10.dp)); Ltr { Txt(s.route, 14, bold = true, maxLines = 1) }
                }
                s.note?.let { Txt("↻ " + it, 12, p.info) }
                if (s.firstPin) Caption(tr(R.string.mach_conn_host_key_pinned, s.pin))
            }
            is Conn.NeedsTrust -> {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Dot(LocalPalette.current.warn); Spacer(Modifier.width(8.dp))
                    Txt("⚠ " + tr(R.string.mach_conn_new_server), 13, p.warn, bold = true)
                }
                Ltr { Caption(s.device + " · " + s.route + " · " + s.keyType) }
                Ltr { Txt(s.pin, 12, mono = true) }
                Caption(tr(R.string.mach_conn_verify_command, "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"))
                Tabs {
                    Action(tr(R.string.mach_action_trust), kind = Kind.Primary) { scope.launch { SshHub.trust(context, s.pin) } }
                    Action(tr(R.string.mach_action_distrust)) { SshHub.reject() }
                }
            }
            is Conn.HostChanged -> {
                var confirm by remember { mutableStateOf(false) }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Dot(LocalPalette.current.bad); Spacer(Modifier.width(8.dp))
                    Txt("✗ " + tr(R.string.mach_conn_host_key_changed), 13, p.bad, bold = true)
                }
                Caption(tr(R.string.mach_conn_saved, s.saved))
                Caption(tr(R.string.mach_conn_presented, s.presented, s.keyType))
                Caption(tr(R.string.mach_conn_host_key_changed_warning))
                Tabs {
                    Action(tr(R.string.mach_action_keep_blocked), kind = Kind.Primary) { SshHub.reject() }
                    Action(if (confirm) tr(R.string.mach_action_really_replace_key) else tr(R.string.mach_action_replace_key), kind = Kind.Danger) {
                        if (confirm) scope.launch { SshHub.trust(context, s.presented) } else confirm = true
                    }
                }
            }
            is Conn.Failed -> {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Dot(LocalPalette.current.bad); Spacer(Modifier.width(8.dp)); Txt("✗ " + s.reason, 13, p.bad, bold = true)
                }
                // The flag is stable, the text of the reason changes with the language.
                if (s.publicKey != null && s.appKeyRejected) {
                    Caption(tr(R.string.mach_conn_app_public_key, "~/.ssh/authorized_keys"))
                    Caption(tr(R.string.c433_key_windows, "C:\\ProgramData\\ssh\\administrators_authorized_keys"))
                    s.publicKey?.let { Ltr { Txt(it, 11, mono = true) } }
                }
                Action(tr(R.string.common_action_retry)) {
                    trying = true
                    SshHub.restart(context)
                    scope.launch { kotlinx.coroutines.delay(1_200); trying = false }
                }
            }
        }
    }
}

/** Smoothly animated value: numbers and bars glide to each new sample instead of jumping. */
@Composable
private fun glide(v: Float) = animateFloatAsState(v, tween(900, easing = FastOutSlowInEasing), label = "glide").value

/**
 * Live CPU chart positioned by real sample time: x = now − sampleTime, redrawn every frame, so it
 * scrolls at a constant speed regardless of network jitter. Shown 2.6 s behind real time so the
 * newest sample enters smoothly from the right edge. Window: 2 minutes. Y scale adapts and animates.
 */
@Composable
private fun Spark(values: List<Float>, times: List<Long>) {
    val p = LocalPalette.current
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(Unit) { while (true) withFrameMillis { now = System.currentTimeMillis() } }
    val top = glide(maxOf(10f, ((values.maxOrNull() ?: 0f) / 10f).toInt() * 10f + 10f).coerceAtMost(100f))
    Column(Modifier.fillMaxWidth()) {
    Txt(tr(R.string.mach_scale_to, top.roundToInt()), 11, p.muted, modifier = Modifier.align(Alignment.End))
    Box(Modifier.fillMaxWidth().height(72.dp)) {
        Canvas(Modifier.fillMaxSize()) {
            val h = size.height
            val pad = 9.dp.toPx()          // the live point never touches the frame
            val w = size.width - pad
            for (k in 1..3) drawLine(p.line.copy(alpha = .5f), Offset(0f, h * k / 4f), Offset(size.width, h * k / 4f), 1f)
            if (values.size < 2) return@Canvas
            val window = 120_000f; val lag = 2_600L
            val pts = values.indices.map { i ->
                Offset(w - (now - lag - times[i]) * w / window, pad + (h - 2 * pad) * (1f - (values[i] / top).coerceIn(0f, 1f)))
            }
            val line = Path().apply {
                moveTo(pts[0].x, pts[0].y)
                for (i in 1 until pts.size) {
                    val a = pts[i - 1]; val b = pts[i]; val mx = (a.x + b.x) / 2
                    cubicTo(mx, a.y, mx, b.y, b.x, b.y)
                }
                if (pts.last().x < w) lineTo(w, pts.last().y) // hold the last value if a sample is late
            }
            val endX = maxOf(pts.last().x, w)
            val fill = Path().apply { addPath(line); lineTo(endX, h); lineTo(pts.first().x, h); close() }
            clipRect {
                drawPath(fill, Brush.verticalGradient(listOf(p.accent.copy(alpha = .38f), Color.Transparent)))
                drawPath(line, Brush.horizontalGradient(listOf(p.accent, p.accent2)), style = Stroke(2.2.dp.toPx()))
            }
            val head = (pts.lastOrNull { it.x <= w } ?: pts.last()).let { Offset(it.x.coerceIn(pad, w), it.y.coerceIn(pad, h - pad)) }
            drawCircle(p.surface, 7.dp.toPx(), head)
            drawCircle(p.ok, 5.dp.toPx(), head)
            drawCircle(Color.White.copy(alpha = .9f), 5.dp.toPx(), head, style = Stroke(1.5.dp.toPx()))
        }
    }
    }
}

@Composable
private fun StatRow(label: String, value: String) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
        Txt(label, bold = true, modifier = Modifier.weight(1f).padding(end = 10.dp)); Txt(value, mono = true, maxLines = 1)
    }
}

@Composable
fun LiveMonitor() {
    val m by SshHub.metrics.collectAsState()
    ConnBanner()
    val x = m ?: run { Caption(tr(R.string.mach_waiting_for_data)); return }
    Caption(tr(R.string.mach_metrics_line, x.host, L10n.time(x.at)))
    Panel {
        StatRow("CPU", tr(R.string.mach_percent_value, fmt(glide(x.cpu))))
        Spark(x.cpuHistory, x.cpuTimes)
        // Windows has no load average.
        Caption(trPlural(R.plurals.mach_cores, x.cores) + if (x.load.isBlank()) "" else " · " + tr(R.string.mach_load_average, x.load))
    }
    x.gpus.forEach { g ->
        val stuck = g.busy != null && g.history.size >= 5 && g.history.all { it >= 99.5f } && (g.clockMhz ?: Int.MAX_VALUE) <= 400
        val busy = if (stuck) null else g.busy
        Panel {
            StatRow(tr(R.string.mach_gpu), busy?.let { tr(R.string.mach_percent_value, fmt(glide(it), 0)) } ?: "—")
            Caption(g.name)
            if (busy != null) Spark(g.history, g.times)
            else Caption(if (stuck) tr(R.string.mach_gpu_unreliable) else tr(R.string.mach_gpu_no_load))
            val vt = g.vramTotal; val vUsed = g.vramUsed
            if (vUsed != null && vt != null && vt > 0) {
                val vu = glide(vUsed.toFloat())
                Caption(tr(R.string.mach_vram_usage, bytes(vu.toLong()), bytes(vt)))
                Meter(vu / vt)
            }
            val extra = listOfNotNull(g.tempC?.let { tr(R.string.mach_temp_celsius, fmt(it, 0)) },
                g.powerW?.let { tr(R.string.mach_power_watt, fmt(it, 0)) }, g.clockMhz?.let { tr(R.string.mach_clock_mhz, it) },
                g.fan?.let { tr(R.string.mach_fan, it) })
            if (extra.isNotEmpty()) Caption(extra.joinToString(" · "))
        }
    }
    Panel {
        val used = glide(x.memUsed.toFloat())
        StatRow("RAM", tr(R.string.mach_ram_usage, bytes(used.toLong()), bytes(x.memTotal)))
        Meter(if (x.memTotal > 0) used / x.memTotal else 0f)
        if (x.swapTotal > 0) Caption(tr(R.string.mach_swap_usage, bytes(glide(x.swapUsed.toFloat()).toLong()), bytes(x.swapTotal)))
    }
    Disks(x.disks)
    Panel {
        Txt(tr(R.string.mach_temperatures), bold = true)
        if (x.temps.isEmpty()) Caption(tr(R.string.mach_no_sensors))
        x.temps.forEach { (n, c) ->
            val t = glide(c)
            StatRow(tempLabel(n), tr(R.string.mach_temp_celsius, fmt(t)))
            Meter((t / 100f).coerceIn(0f, 1f))
        }
    }
    Panel {
        StatRow(tr(R.string.mach_network), tr(R.string.mach_network_speed, bytes(glide(x.rxRate.toFloat()).toLong()), bytes(glide(x.txRate.toFloat()).toLong())))
        StatRow(tr(R.string.mach_uptime), duration(x.uptimeSec))
    }
}

@Composable
fun LiveTasks(deviceId: String) {
    AiTasksPanel(deviceId)
    val t by SshHub.tasks.collectAsState()
    val p = LocalPalette.current
    ConnBanner()
    val s = t ?: run { Caption(tr(R.string.mach_waiting_for_data)); return }
    Heading(tr(R.string.mach_tmux_sessions), 19)
    when {
        s.noTmux -> Caption(tr(R.string.mach_tmux_missing))
        s.sessions.isEmpty() -> Caption(tr(R.string.mach_no_sessions))
    }
    s.sessions.forEach { ses ->
        Panel {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Dot(if (ses.attached) LocalPalette.current.ok else p.accent); Spacer(Modifier.width(8.dp)); Txt(ses.name, 16, bold = true)
            }
            Caption(listOfNotNull(
                trPlural(R.plurals.mach_windows, ses.windows), ses.command, duration(ses.ageSec),
                if (ses.attached) tr(R.string.mach_session_attached) else tr(R.string.mach_session_detached)
            ).joinToString(" · "))
            if (ses.tail.isNotEmpty()) Box(Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp)).background(p.console).padding(8.dp)) {
                Ltr { Txt(ses.tail.joinToString("\n"), 12, mono = true) }
            }
        }
    }
    Heading(tr(R.string.mach_top_processes), 19)
    Panel {
        s.procs.forEach { pr ->
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                val cmdMod = Modifier.weight(1f)
                Ltr { Txt(pr.command, 13, mono = true, modifier = cmdMod) }
                Txt(String.format(LocalAppLanguage.current.locale, "%5.1f%%  %4.1f%%", pr.cpu, pr.mem), 13, p.muted, mono = true)
            }
        }
        Caption(tr(R.string.mach_cpu_ram_hint))
    }
}

@Composable
fun LiveDeviceCard(go: (Screen) -> Unit, name: String = "", os: String = "") {
    val m by SshHub.metrics.collectAsState()
    val c by SshHub.conn.collectAsState()
    val p = LocalPalette.current
    val online = c is Conn.Online
    Panel {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Txt(name, 20, display = true, bold = true, maxLines = 1)
                Caption(listOfNotNull(os.ifBlank { null }, (c as? Conn.Online)?.route).joinToString(" · ").ifEmpty { tr(R.string.mach_machine) })
            }
            Badge(when (c) { is Conn.Online -> tr(R.string.common_state_online); is Conn.Connecting -> tr(R.string.mach_state_connecting)
                is Conn.Failed -> tr(R.string.common_state_offline); is Conn.HostChanged -> tr(R.string.mach_state_error); is Conn.NeedsTrust -> tr(R.string.mach_state_verify_key)
                else -> tr(R.string.mach_state_not_connected) },
                when (c) { is Conn.Online -> p.ok; is Conn.Connecting, is Conn.NeedsTrust -> p.warn; is Conn.HostChanged -> p.bad; else -> p.muted })
        }
        val x = m
        if (x != null && online) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Tile("CPU", tr(R.string.mach_percent_value, x.cpu.roundToInt().toString()), x.cpu, x.cpu / 100f, Modifier.weight(1f))
                val ram = if (x.memTotal > 0) x.memUsed * 100f / x.memTotal else 0f
                Tile("RAM", if (x.memTotal > 0) tr(R.string.mach_percent_value, ram.roundToInt().toString()) else "—", ram, ram / 100f, Modifier.weight(1f))
                val t = x.temps.values.maxOrNull()
                Tile(tr(R.string.mach_tile_temp), t?.let { tr(R.string.mach_degrees, it.roundToInt()) } ?: "—", t ?: 0f, ((t ?: 0f) / 100f), Modifier.weight(1f),
                    if ((t ?: 0f) >= 80f) p.bad else if ((t ?: 0f) >= 65f) p.warn else null)
            }
            Caption(tr(R.string.mach_uptime_value, duration(x.uptimeSec)) + if (x.load.isBlank()) "" else " · " + tr(R.string.mach_load_average, x.load))
        } else Caption(tr(R.string.mach_data_after_ssh))
        Action(tr(R.string.mach_machine_details), Modifier.fillMaxWidth(), icon = Glyph.Pulse) { go(Screen.Monitor) }
    }
}

/** Small metric tile: label, big value, thin meter. */
@Composable
private fun Tile(label: String, value: String, order: Float, fraction: Float, modifier: Modifier, color: Color? = null) {
    val p = LocalPalette.current
    Column(modifier.clip(RoundedCornerShape(14.dp)).background(p.raised).padding(horizontal = 12.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Caption(label)
        Rolling(value, order, 22, color ?: p.ink)
        Meter(glide(fraction), color = color)
    }
}

@Composable
fun LiveTaskCard(go: (Screen) -> Unit) {
    val t by SshHub.tasks.collectAsState()
    val p = LocalPalette.current
    Panel {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Txt(tr(R.string.mach_tmux_sessions), 17, display = true, modifier = Modifier.weight(1f))
            t?.let { Caption(it.sessions.size.toString()) }
        }
        val s = t
        when {
            s == null -> Caption(tr(R.string.mach_tasks_appear_after_ssh))
            s.sessions.isEmpty() -> Caption(tr(R.string.mach_tasks_no_sessions))
            else -> s.sessions.take(3).forEach { ses ->
                Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(p.raised).padding(10.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    Dot(if (ses.attached) p.ok else p.accent); Spacer(Modifier.width(10.dp))
                    Column(Modifier.weight(1f)) {
                        Txt(ses.name, 14, bold = true, maxLines = 1)
                        Ltr { Txt(ses.tail.lastOrNull()?.trim().orEmpty().ifEmpty { ses.command }, 12, p.muted, mono = true, maxLines = 1) }
                    }
                    Spacer(Modifier.width(8.dp)); Caption(duration(ses.ageSec))
                }
            }
        }
        Action(tr(R.string.mach_action_all_tasks), Modifier.fillMaxWidth(), icon = Glyph.Tasks) { go(Screen.Tasks) }
    }
}

@Composable
private fun Disks(disks: List<DiskInfo>) {
    val p = LocalPalette.current
    val smartAll by SshHub.smart.collectAsState()
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Heading(tr(R.string.mach_disks), 19); Spacer(Modifier.weight(1f))
        Action(tr(R.string.mach_action_refresh_smart)) { SshHub.requestSmart() }
    }
    Caption(tr(R.string.mach_smart_caption))
    disks.forEach { d ->
        Panel {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Txt(d.model.ifBlank { d.name }, 15, bold = true, modifier = Modifier.weight(1f))
                Txt(bytes(d.size), 13, mono = true)
            }
            val kind = when { d.tran == "nvme" -> "NVMe SSD"; d.rotational -> "HDD"; else -> "SSD/Flash" }
            val bus = when (d.tran) { "usb" -> "USB"; "sata" -> "SATA"; "nvme" -> "PCIe"; "" -> "—"; else -> d.tran.uppercase() }
            Ltr { Caption("/dev/${d.name} · $kind · $bus" + (d.temp?.let { " · " + tr(R.string.mach_temp_celsius, fmt(glide(it), 0)) } ?: "")) }
            StatRow(tr(R.string.mach_disk_read_write),
                tr(R.string.mach_disk_speed, bytes(glide(d.readRate.toFloat()).toLong()), bytes(glide(d.writeRate.toFloat()).toLong())))
            d.parts.filter { it.size > 0 || it.mount.isNotEmpty() }.forEach { pt ->
                val title = listOf(pt.label, pt.fstype, pt.mount.ifEmpty { tr(R.string.mach_not_mounted) }).filter { it.isNotEmpty() }
                Ltr { Txt(pt.name + " · " + title.joinToString(" · "), 13) }
                if (pt.size > 0) {
                    Meter(pt.used.toFloat() / pt.size)
                    Caption(tr(R.string.mach_partition_space, bytes(pt.used), bytes(pt.size), bytes(pt.size - pt.used)))
                }
            }
            // ioerr_cnt counts every rejected command, including SMART/service requests a USB bridge refuses,
            // so it is shown neutrally; only growth during this session is highlighted.
            d.ioErrors?.let { total ->
                val grown = d.ioErrorsSession ?: 0L
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Dot(if (grown > 0) LocalPalette.current.warn else p.muted); Spacer(Modifier.width(8.dp))
                    Caption(tr(R.string.mach_rejected_commands, total, grown))
                }
                if (d.tran == "usb") Caption(tr(R.string.mach_usb_counter_note))
            }
            val sm = smartAll.entries.firstOrNull { d.name == it.key || d.name.startsWith(it.key + "n") }?.value
            when {
                sm == null -> Caption(tr(R.string.mach_smart_waiting))
                sm.error != null -> Caption("SMART: " + sm.error)
                else -> {
                    val ok = sm.passed != false && (sm.reallocated ?: 0) == 0L && (sm.pending ?: 0) == 0L && (sm.uncorrectable ?: 0) == 0L
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Dot(if (sm.passed == false) LocalPalette.current.bad else if (ok) LocalPalette.current.ok else LocalPalette.current.warn)
                        Spacer(Modifier.width(8.dp))
                        Txt((if (sm.passed == false) "✗ " else if (ok) "✓ " else "⚠ ") + "SMART: " + when (sm.passed) { true -> tr(R.string.mach_smart_healthy); false -> tr(R.string.mach_smart_failing); null -> tr(R.string.mach_smart_status_unknown) } +
                            if (sm.standby) " · " + tr(R.string.mach_smart_asleep) else "", 13,
                            if (sm.passed == false) p.bad else if (ok) p.ok else p.warn, bold = true)
                    }
                    val facts = listOfNotNull(
                        sm.temp?.let { tr(R.string.mach_temp_celsius, it.toString()) }, sm.hours?.let { tr(R.string.mach_smart_power_on, duration(it * 3600)) },
                        sm.reallocated?.let { tr(R.string.mach_smart_reallocated, it) }, sm.pending?.let { tr(R.string.mach_smart_pending, it) },
                        sm.uncorrectable?.let { tr(R.string.mach_smart_uncorrectable, it) }, sm.wearPercent?.let { tr(R.string.mach_smart_wear, it) },
                        sm.mediaErrors?.let { tr(R.string.mach_smart_media_errors, it) })
                    if (facts.isNotEmpty()) Caption(facts.joinToString(" · "))
                }
            }
        }
    }
}
