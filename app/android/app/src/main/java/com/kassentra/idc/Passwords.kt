package com.kassentra.idc

import android.app.Activity
import android.app.KeyguardManager
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.view.WindowManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.kassentra.idc.core.design.R
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest

/** One saved secret. [secret] is kept byte-for-byte as entered: no trimming, no case or quote changes. */
data class PwEntry(val id: String, val title: String, val login: String, val secret: String, val note: String, val updated: Long)

/** Local password store (C189): one file sealed with the Android Keystore key, never leaves the phone. */
object PwStore {
    private fun file(c: Context) = File(c.filesDir, "passwords.sealed")
    fun load(c: Context): List<PwEntry> = runCatching {
        val a = JSONArray(String(Vault.open(file(c).readBytes()), Charsets.UTF_8))
        (0 until a.length()).map { a.getJSONObject(it) }.map {
            PwEntry(it.getString("id"), it.getString("title"), it.optString("login"), it.getString("secret"), it.optString("note"), it.optLong("updated"))
        }
    }.getOrDefault(emptyList())
    /** C414: the file is there but cannot be opened: say so and never write over it. */
    fun broken(c: Context): Boolean = file(c).let { it.exists() && runCatching { JSONArray(String(Vault.open(it.readBytes()), Charsets.UTF_8)) }.isFailure }
    fun save(c: Context, list: List<PwEntry>) {
        if (broken(c)) throw IllegalStateException("unreadable")
        val a = JSONArray(); list.forEach { a.put(JSONObject().put("id", it.id).put("title", it.title).put("login", it.login)
            .put("secret", it.secret).put("note", it.note).put("updated", it.updated)) }
        val tmp = File(c.filesDir, "passwords.sealed.tmp")
        tmp.writeBytes(Vault.seal(a.toString().toByteArray(Charsets.UTF_8)))
        if (!tmp.renameTo(file(c))) throw IllegalStateException("storage")
    }
    /** Short check value to compare with the original (same text = same value). */
    fun check(s: String): String = MessageDigest.getInstance("SHA-256").digest(s.toByteArray(Charsets.UTF_8))
        .take(4).joinToString("") { "%02x".format(it) }
    /** What could silently differ from the original: spaces, line breaks, tabs, typographic quotes. */
    fun warnings(s: String): List<String> = buildList {
        if (s.isNotEmpty() && (s.first().isWhitespace() || s.last().isWhitespace())) add(str(R.string.pass_warn_space))
        if ('\n' in s) add(str(R.string.pass_warn_lines))
        if ('\t' in s) add(str(R.string.pass_warn_tab))
        if (s.any { it in "«»“”„‘’" }) add(str(R.string.pass_warn_quotes))
    }

    /** Copies as sensitive (hidden in clipboard previews) and clears it after 45 s if still ours. */
    fun copy(c: Context, label: String, text: String) {
        val cm = c.getSystemService(ClipboardManager::class.java)
        val clip = ClipData.newPlainText(label, text)
        clip.description.extras = PersistableBundle().apply {
            putBoolean(if (Build.VERSION.SDK_INT >= 33) ClipDescription.EXTRA_IS_SENSITIVE else "android.content.extra.IS_SENSITIVE", true)
        }
        cm.setPrimaryClip(clip)
        Handler(Looper.getMainLooper()).postDelayed({
            runCatching { if (cm.primaryClip?.getItemAt(0)?.text?.toString() == text) cm.setPrimaryClip(ClipData.newPlainText("", "")) }
        }, 45_000)
    }
}

/** The screen is locked behind the phone's own screen lock once per app session. */
private object PwLock { var open = false }

@Composable
fun Passwords() {
    val c = LocalContext.current
    val p = LocalPalette.current
    val km = remember { c.getSystemService(KeyguardManager::class.java) }
    var unlocked by remember { mutableStateOf(PwLock.open || !km.isDeviceSecure) }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == Activity.RESULT_OK) { PwLock.open = true; unlocked = true }
    }
    // No screenshots or recents preview while secrets are on screen.
    DisposableEffect(Unit) {
        val w = (c as? Activity)?.window
        w?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        onDispose { w?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE) }
    }
    if (!unlocked) {
        val unlockReason = tr(R.string.pass_unlock_reason)
        Panel(highlight = true) {
            Txt(tr(R.string.pass_locked_title), 18, display = true)
            Caption(tr(R.string.pass_locked_caption))
            Action(tr(R.string.pass_open), Modifier.fillMaxWidth(), kind = Kind.Primary) {
                @Suppress("DEPRECATION")
                km.createConfirmDeviceCredentialIntent("Kassentra IDC", unlockReason)?.let { ask.launch(it) }
                    ?: run { PwLock.open = true; unlocked = true }
            }
        }
        return
    }
    if (!km.isDeviceSecure) Panel { Txt(tr(R.string.pass_no_lock_warning), 14, p.warn) }
    if (remember { PwStore.broken(c) }) { Panel { Txt(tr(R.string.pass_unreadable), 14, p.bad) }; return }
    var list by remember { mutableStateOf(PwStore.load(c)) }
    var editing by remember { mutableStateOf<PwEntry?>(null) }
    var openId by remember { mutableStateOf<String?>(null) }
    // The note keeps the resource and its argument: the text is read here, so it follows the language.
    var note by remember { mutableStateOf<Pair<Int, String?>?>(null) }
    Caption(tr(R.string.pass_intro))
    val e = editing
    if (e != null) PwEditor(e, onCancel = { editing = null }) { saved ->
        list = (list.filter { it.id != saved.id } + saved).sortedBy { it.title.lowercase() }
        PwStore.save(c, list); editing = null; note = R.string.pass_saved to saved.title
    } else Action(tr(R.string.pass_add), Modifier.fillMaxWidth(), kind = Kind.Primary, icon = Glyph.Plus) {
        editing = PwEntry(java.util.UUID.randomUUID().toString(), "", "", "", "", 0)
    }
    note?.let { (id, arg) -> Caption(if (arg == null) tr(id) else tr(id, arg), p.ok) }
    if (list.isEmpty() && e == null) Caption(tr(R.string.pass_empty))
    list.forEach { x ->
        key(x.id) {
            var shown by remember { mutableStateOf(false) }
            var confirm by remember { mutableStateOf(false) }
            Panel(highlight = openId == x.id) {
                Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).clickable(role = Role.Button) { openId = if (openId == x.id) null else x.id },
                    verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.size(36.dp).clip(RoundedCornerShape(10.dp)).background(p.accentSoft), contentAlignment = Alignment.Center) { Icon(Glyph.Key, p.accent, 18.dp) }
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Txt(x.title, 16, bold = true, maxLines = 1)
                        if (x.login.isBlank()) Caption(tr(R.string.pass_login_fallback, x.secret.length, PwStore.check(x.secret)))
                        else Ltr { Caption(x.login) }
                    }
                }
                if (openId == x.id) {
                    if (x.login.isNotBlank()) Row(verticalAlignment = Alignment.CenterVertically) {
                        val loginMod = Modifier.weight(1f)
                        Ltr { Txt(x.login, 14, mono = true, modifier = loginMod) }; Action(tr(R.string.common_action_copy)) { PwStore.copy(c, "login", x.login); note = R.string.pass_login_copied to null }
                    }
                    Box(Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).background(p.console).horizontalScroll(rememberScrollState()).padding(10.dp)) {
                        Ltr { Txt(if (shown) x.secret.replace("\n", "⏎\n") else "•".repeat(minOf(x.secret.length, 24)), 13, mono = true) }
                    }
                    Caption(PwStore.warnings(x.secret).let { w ->
                        if (w.isEmpty()) tr(R.string.pass_length_check, x.secret.length, PwStore.check(x.secret))
                        else tr(R.string.pass_length_check_with, x.secret.length, PwStore.check(x.secret), w.joinToString(", "))
                    })
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Action(if (shown) tr(R.string.pass_hide) else tr(R.string.pass_show), Modifier.weight(1f)) { shown = !shown }
                        Action(tr(R.string.common_action_copy), Modifier.weight(1f), kind = Kind.Primary) { PwStore.copy(c, x.title, x.secret); note = R.string.pass_copied_clears to null }
                    }
                    if (x.note.isNotBlank()) Caption(x.note)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Action(tr(R.string.common_action_edit), Modifier.weight(1f)) { editing = x }
                        Action(if (confirm) tr(R.string.common_action_really_delete) else tr(R.string.common_action_delete), Modifier.weight(1f), kind = Kind.Danger) {
                            if (!confirm) { confirm = true; return@Action }
                            list = list.filter { it.id != x.id }; PwStore.save(c, list); note = R.string.pass_deleted to x.title
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun PwEditor(start: PwEntry, onCancel: () -> Unit, onSave: (PwEntry) -> Unit) {
    val c = LocalContext.current
    val p = LocalPalette.current
    var title by remember { mutableStateOf(start.title) }
    var login by remember { mutableStateOf(start.login) }
    var secret by remember { mutableStateOf(start.secret) }
    var note by remember { mutableStateOf(start.note) }
    var shown by remember { mutableStateOf(start.secret.isEmpty()) }
    Panel(highlight = true) {
        Txt(if (start.title.isEmpty()) tr(R.string.pass_editor_new) else tr(R.string.pass_editor_edit), 18, display = true)
        Field(title, { title = it.take(60) }, tr(R.string.pass_field_title), singleLine = true, hint = tr(R.string.pass_field_title_hint))
        Field(login, { login = it }, tr(R.string.pass_field_login), singleLine = true, hint = tr(R.string.pass_field_login_hint), ltr = true)
        Caption(tr(R.string.pass_field_secret))
        // Raw field: no autocorrect, no capitalisation, no suggestions — the text is stored exactly as typed or pasted.
        Ltr {
            BasicTextField(secret, { secret = it },
                Modifier.fillMaxWidth().heightIn(min = 56.dp).clip(RoundedCornerShape(8.dp)).background(p.console).padding(10.dp),
                textStyle = TextStyle(color = p.ink, fontSize = 14.sp, fontFamily = MonoFamily, textDirection = androidx.compose.ui.text.style.TextDirection.Ltr),
                cursorBrush = SolidColor(p.accent),
                visualTransformation = if (shown) androidx.compose.ui.text.input.VisualTransformation.None
                    else androidx.compose.ui.text.input.PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false, keyboardType = KeyboardType.Password))
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Action(tr(R.string.pass_paste), Modifier.weight(1f)) {
                c.getSystemService(ClipboardManager::class.java).primaryClip?.getItemAt(0)?.coerceToText(c)?.toString()?.let { secret = it }
            }
            Action(if (shown) tr(R.string.pass_hide) else tr(R.string.pass_show), Modifier.weight(1f)) { shown = !shown }
        }
        Caption(PwStore.warnings(secret).let { w ->
            if (w.isEmpty()) tr(R.string.pass_length_check, secret.length, PwStore.check(secret))
            else tr(R.string.pass_length_check_with, secret.length, PwStore.check(secret), w.joinToString(", "))
        })
        Field(note, { note = it }, tr(R.string.pass_field_note), singleLine = false, hint = tr(R.string.pass_field_note_hint))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Action(tr(R.string.common_action_cancel), Modifier.weight(1f)) { onCancel() }
            Action(tr(R.string.common_action_save), Modifier.weight(1f), kind = Kind.Primary, enabled = title.isNotBlank() && secret.isNotEmpty()) {
                onSave(start.copy(title = title.trim(), login = login, secret = secret, note = note, updated = System.currentTimeMillis()))
            }
        }
        Caption(tr(R.string.pass_check_note), p.muted)
    }
}
