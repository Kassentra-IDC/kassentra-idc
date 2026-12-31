package com.kassentra.idc

import android.content.Intent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.platform.LocalContext
import com.kassentra.idc.core.design.R
import kotlinx.coroutines.launch

/** SSH keys: create Ed25519, import OpenSSH/PEM (file or paste, optional passphrase), share public part, delete. */
@Composable
fun Keys() {
    val context = LocalContext.current
    var keys by remember { mutableStateOf(KeyVault.list(context).ifEmpty { listOf(KeyVault.ensureDefault(context)) }) }
    var newName by rememberSaveable { mutableStateOf("") }
    var importOpen by rememberSaveable { mutableStateOf(false) }
    var importName by rememberSaveable { mutableStateOf("") }
    var importText by rememberSaveable { mutableStateOf("") }
    var importPass by remember { mutableStateOf("") }
    var importedName by remember { mutableStateOf<String?>(null) }
    var importError by remember { mutableStateOf<String?>(null) }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            importText = context.contentResolver.openInputStream(uri)?.use { it.readBytes().take(65_536).toByteArray().toString(Charsets.UTF_8) }.orEmpty()
            if (importName.isBlank()) importName = uri.lastPathSegment?.substringAfterLast('/')?.take(40).orEmpty()
            importOpen = true
        }
    }
    Caption(tr(R.string.mach_key_private_caption))
    Panel {
        Heading(tr(R.string.mach_key_new_heading), 17)
        Field(newName, { newName = it }, tr(R.string.mach_key_name_label), singleLine = true, hint = tr(R.string.mach_key_name_hint))
        Action(tr(R.string.mach_action_create_key), kind = Kind.Primary, enabled = newName.isNotBlank()) {
            fun create() {
                runCatching { KeyVault.generate(context, newName) }
                    .onSuccess { keys = KeyVault.list(context); newName = "" }
                    .onFailure { android.widget.Toast.makeText(context, str(R.string.c430_failed), android.widget.Toast.LENGTH_LONG).show() }
            }
            if (KeyVault.protectedKeys(context)) BiometricGate.authenticate(context, str(R.string.c430_vault)) { create() }
            else create()
        }
    }
    Panel {
        Heading(tr(R.string.mach_key_import_heading), 17)
        Caption(tr(R.string.mach_key_import_caption))
        Tabs {
            Action(tr(R.string.mach_action_pick_file)) { pick.launch(arrayOf("*/*")) }
            Action(if (importOpen) tr(R.string.mach_action_hide) else tr(R.string.mach_action_paste_text)) { importOpen = !importOpen }
        }
        if (importOpen) {
            Field(importName, { importName = it }, tr(R.string.mach_key_imported_name_label), singleLine = true, hint = tr(R.string.mach_key_imported_name_hint))
            Field(importText, { importText = it }, tr(R.string.mach_key_private_label), singleLine = false, mono = true, hint = tr(R.string.mach_key_private_hint, "-----BEGIN … PRIVATE KEY-----"), ltr = true)
            Field(importPass, { importPass = it }, tr(R.string.mach_key_passphrase_label), singleLine = true, secret = true, hint = tr(R.string.mach_key_passphrase_hint), ltr = true)
            Action(tr(R.string.mach_action_import_key), kind = Kind.Primary, enabled = importName.isNotBlank() && importText.contains("PRIVATE KEY")) {
                fun importKey() {
                    val result = runCatching { KeyVault.import(context, importName, importText, importPass) }
                    val imported = result.getOrNull()
                    if (imported != null) {
                        keys = KeyVault.list(context)
                        importedName = imported.name
                        importError = null
                        importText = ""; importPass = ""; importName = ""; importOpen = false
                    } else {
                        val error = result.exceptionOrNull()
                        importedName = null
                        importError = error?.message ?: error?.javaClass?.simpleName.orEmpty()
                    }
                }
                if (KeyVault.protectedKeys(context)) BiometricGate.authenticate(context, str(R.string.c430_vault)) { importKey() }
                else importKey()
            }
        }
        val message = importedName?.let { tr(R.string.mach_imported_ok, it) } ?: importError?.let { tr(R.string.mach_import_failed, it) }
        message?.let { Caption(it) }
    }
    keys.forEach { k ->
        key(k.id) {
            var confirm by remember { mutableStateOf(false) }
            Panel {
                Txt(if (k.id == KeyVault.DEFAULT_ID) tr(R.string.mach_key_app_name) else k.name, 16, bold = true)
                Ltr { Caption(k.type + " · " + k.fingerprint) }
                Caption((listOf(L10n.dateTime(k.createdAt)) + listOfNotNull(
                    if (k.imported) tr(R.string.mach_key_imported_flag) else null,
                    if (k.hasPassphrase) tr(R.string.mach_key_passphrase_flag) else null)).joinToString(" · "))
                Ltr { Txt(k.publicLine, 11, mono = true) }
                Tabs {
                    Action(tr(R.string.mach_action_share_public)) {
                        context.startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain")
                            .putExtra(Intent.EXTRA_TEXT, k.publicLine), null))
                    }
                    if (k.id != KeyVault.DEFAULT_ID) Action(if (confirm) tr(R.string.common_action_really_delete) else tr(R.string.common_action_delete), kind = Kind.Danger) {
                        if (confirm) { KeyVault.delete(context, k.id); keys = KeyVault.list(context) } else confirm = true
                    }
                }
            }
        }
    }
}

/** On the device card: which key logs in, and the trusted host key with a guarded reset. */
@Composable
fun DeviceSecurity(id: String) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val devices by KassentraData.devices(context).collectAsState(initial = emptyList())
    val d = devices.firstOrNull { it.id == id } ?: return
    val keys = remember(d.keyId) { KeyVault.list(context).ifEmpty { listOf(KeyVault.ensureDefault(context)) } }
    var confirm by remember(d.hostPin) { mutableStateOf(false) }
    Caption(tr(R.string.mach_login_key))
    Tabs {
        keys.forEach { k ->
            Action(if (k.id == KeyVault.DEFAULT_ID) tr(R.string.mach_key_app_name) else k.name, selected = (d.keyId ?: KeyVault.DEFAULT_ID) == k.id) {
                scope.launch { KassentraData.setKey(context, id, k.id); SshHub.restartIfTarget(context, id) }
            }
        }
    }
    val pin = d.hostPin
    if (pin != null) Caption(tr(R.string.mach_host_key_line, pin))
    else Caption(tr(R.string.mach_host_key_line, tr(R.string.mach_host_key_unconfirmed)))
    if (d.hostPin != null) Action(if (confirm) tr(R.string.mach_action_really_reset_trust) else tr(R.string.mach_action_reset_trust), kind = Kind.Danger) {
        if (confirm) scope.launch { KassentraData.setHostPin(context, id, null); SshHub.restartIfTarget(context, id) } else confirm = true
    }
}
