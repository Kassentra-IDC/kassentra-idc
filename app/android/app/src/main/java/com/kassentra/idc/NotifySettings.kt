package com.kassentra.idc

import android.app.Activity
import android.media.RingtoneManager
import android.net.Uri
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import com.kassentra.idc.core.design.R
import com.kassentra.idc.NotifyLevels.Level

/** C402: notification levels, sounds, vibration, and what stops urgent ones from popping up. */
@Composable
fun NotifyLevelsBlock() {
    val c = LocalContext.current
    val p = LocalPalette.current
    var tick by remember { mutableIntStateOf(0) }
    // The owner fixes things in Android settings and comes back: look again every few seconds.
    LaunchedEffect(Unit) { while (true) { delay(2_000); tick++ } }
    val off = remember(tick) { NotifyLevels.notificationsOff(c) }
    val lowered = remember(tick) { !off && NotifyLevels.urgentLowered(c) }
    val battery = remember(tick) { NotifyLevels.batteryLimited(c) }

    var all by remember { mutableStateOf(NotifyLevels.allOn(c) && IdcWatch.enabled(c)) }
    fun turnOn() { all = true; NotifyLevels.setAllOn(c, true); IdcWatch.set(c, true) }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { ok -> if (ok) turnOn() }
    Spacer(Modifier.height(6.dp))
    SwitchRow(tr(R.string.notif_all), if (all) null else tr(R.string.notif_all_note), all) {
        if (all) { all = false; NotifyLevels.setAllOn(c, false); IdcWatch.set(c, false) }
        else if (Build.VERSION.SDK_INT >= 33 && c.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != android.content.pm.PackageManager.PERMISSION_GRANTED)
            ask.launch(android.Manifest.permission.POST_NOTIFICATIONS)
        else turnOn()
    }
    if (!all) return
    Txt(tr(R.string.notif_levels_section), 15, bold = true)
    fun warn(text: Int, fix: () -> Unit): @Composable () -> Unit = {
        Column(Modifier.fillMaxWidth().padding(vertical = 4.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Caption(tr(text), p.bad)
            Action(tr(R.string.notif_fix), onClick = fix)
        }
    }
    if (off) warn(R.string.notif_warn_off) { NotifyLevels.open(c, NotifyLevels.appSettings(c)) }()
    if (lowered) warn(R.string.notif_warn_urgent) { NotifyLevels.open(c, NotifyLevels.channelSettings(c, Level.Urgent)) }()
    if (battery) warn(R.string.notif_warn_battery) { NotifyLevels.open(c, NotifyLevels.batterySettings()) }()
    if (NotifyLevels.xiaomi()) {
        Caption(tr(R.string.notif_warn_xiaomi))
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Action(tr(R.string.notif_system), Modifier.weight(1f)) { NotifyLevels.open(c, NotifyLevels.appSettings(c)) }
            Action(tr(R.string.notif_autostart), Modifier.weight(1f)) { NotifyLevels.open(c, NotifyLevels.autostart(), NotifyLevels.appSettings(c)) }
        }
    }
    for (l in Level.entries) LevelRow(l)
}

@Composable
private fun LevelRow(l: Level) {
    val c = LocalContext.current
    var on by remember { mutableStateOf(NotifyLevels.enabled(c, l)) }
    var sound by remember { mutableStateOf(NotifyLevels.sound(c, l)) }
    var vib by remember { mutableStateOf(NotifyLevels.vibrate(c, l)) }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        val data = r.data
        val u: Uri? = if (data == null) null else if (Build.VERSION.SDK_INT >= 33)
            data.getParcelableExtra(RingtoneManager.EXTRA_RINGTONE_PICKED_URI, Uri::class.java)
            else @Suppress("DEPRECATION") data.getParcelableExtra(RingtoneManager.EXTRA_RINGTONE_PICKED_URI)
        if (r.resultCode == Activity.RESULT_OK && u != null) { sound = "uri:$u"; NotifyLevels.set(c, l, sound = sound); NotifyLevels.preview(c, sound) }
    }
    val note = when (l) {
        Level.Urgent -> tr(R.string.notif_level_urgent_note) + " " + tr(R.string.notif_urgent_always)
        Level.Important -> tr(R.string.notif_level_important_note)
        Level.Quiet -> tr(R.string.notif_level_quiet_note)
    }
    Spacer(Modifier.height(6.dp))
    if (l == Level.Urgent) Column(Modifier.fillMaxWidth().padding(vertical = 8.dp)) { Txt(tr(l.title), 15); Caption(note) }
    else SwitchRow(tr(l.title), note, on) { on = !on; NotifyLevels.setEnabled(c, l, on) }
    if (!on) return
    val ours = NotifyLevels.SOUNDS.map { tr(it.second) }
    val label = when {
        sound == NotifyLevels.NONE -> tr(R.string.notif_sound_none)
        sound.startsWith("raw:") -> NotifyLevels.SOUNDS.indexOfFirst { "raw:" + it.first == sound }.let { if (it >= 0) ours[it] else tr(R.string.notif_sound_phone) }
        else -> runCatching { RingtoneManager.getRingtone(c, NotifyLevels.uri(c, sound))?.getTitle(c) }.getOrNull() ?: tr(R.string.notif_sound_phone)
    }
    val items = ours.mapIndexed { i, s -> DropdownItem(s, sound == "raw:" + NotifyLevels.SOUNDS[i].first) } +
        DropdownItem(tr(R.string.notif_sound_none), sound == NotifyLevels.NONE) +
        DropdownItem(tr(R.string.notif_sound_phone), sound.startsWith("uri:"))
    Dropdown(label, items, { i ->
        when {
            i < ours.size -> { sound = "raw:" + NotifyLevels.SOUNDS[i].first; NotifyLevels.set(c, l, sound = sound); NotifyLevels.preview(c, sound) }
            i == ours.size -> { sound = NotifyLevels.NONE; NotifyLevels.set(c, l, sound = sound) }
            else -> runCatching { pick.launch(NotifyLevels.pickerIntent(c, l)) }
        }
    }, label = tr(R.string.notif_sound))
    SwitchRow(tr(R.string.notif_vibrate), null, vib) { vib = !vib; NotifyLevels.set(c, l, vibrate = vib) }
    if (l == Level.Urgent) {
        var again by remember { mutableStateOf(NotifyLevels.repeat(c)) }
        SwitchRow(tr(R.string.notif_repeat), tr(R.string.notif_repeat_note), again) { again = !again; NotifyLevels.setRepeat(c, again) }
    }
}
