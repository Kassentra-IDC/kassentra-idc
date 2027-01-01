package com.kassentra.idc

import android.content.Context
import net.schmizz.sshj.SSHClient
import net.schmizz.sshj.common.Buffer
import net.schmizz.sshj.common.KeyType
import net.schmizz.sshj.userauth.password.PasswordUtils
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.security.Security
import java.util.Base64
import java.util.UUID

data class SshKeyInfo(val id: String, val name: String, val publicLine: String, val fingerprint: String,
    val createdAt: Long, val imported: Boolean, val hasPassphrase: Boolean) {
    val type: String get() = publicLine.substringBefore(' ')
}

/**
 * Named SSH keys. Private parts (and import passphrases) are sealed by [Vault] (Android Keystore AES-GCM)
 * in files/keys/<id>.sealed; the index holds only public data. The original app key migrates in as "app-default".
 */
object KeyVault {
    const val DEFAULT_ID = "app-default"

    /** Android ships a stripped "BC" without X25519/Ed25519; SSHJ looks providers up by name. */
    // Swapping the provider briefly leaves "BC" unregistered; a TLS call running at that moment fails
    // with NoSuchAlgorithmException. Done once at app start (MainActivity) and serialized here.
    @Synchronized
    fun ensureBouncyCastle() {
        if (Security.getProvider("BC") is BouncyCastleProvider) return
        Security.removeProvider("BC"); Security.addProvider(BouncyCastleProvider())
    }

    private fun dir(c: Context) = File(c.filesDir, "keys").apply { mkdirs() }
    private fun index(c: Context) = File(dir(c), "index.json")

    private fun migration(c: Context) = KeyMigration(dir(c))
    fun protectedKeys(c: Context) = migration(c).enabled
    @Synchronized fun protect(c: Context, on: Boolean) {
        ensureDefault(c)
        val data = migration(c)
        data.switch(on, { Vault.seal(it, on) }, { Vault.open(it, on) }, { Vault.open(it, !on) })
        tidy(c)
    }

    private fun tidy(c: Context) {
        val data = migration(c)
        data.tidy()
        if (data.enabled && File(data.active, "$DEFAULT_ID.sealed").exists()) File(c.filesDir, "app_key.sealed").delete()
    }

    fun fingerprint(publicLine: String): String {
        val blob = Base64.getDecoder().decode(publicLine.trim().split(Regex("\\s+"))[1])
        return "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(blob))
    }

    @Synchronized fun list(c: Context): List<SshKeyInfo> {
        migrateLegacy(c)
        tidy(c)
        val a = runCatching { JSONArray(index(c).readText()) }.getOrElse { JSONArray() }
        return (0 until a.length()).map { i -> a.getJSONObject(i).let { o ->
            // The note at the end of an old key carried the first name of the app; the key itself stays the same.
            SshKeyInfo(o.getString("id"), o.getString("name"), o.getString("pub").replace(Regex(" nova-terminal-pro@android$"), " kassentra-idc@android"), o.getString("fp"),
                o.getLong("created"), o.optBoolean("imported"), o.optBoolean("pass"))
        } }
    }

    private fun writeIndex(c: Context, keys: List<SshKeyInfo>) {
        val a = JSONArray()
        keys.forEach { k -> a.put(JSONObject().put("id", k.id).put("name", k.name).put("pub", k.publicLine).put("fp", k.fingerprint)
            .put("created", k.createdAt).put("imported", k.imported).put("pass", k.hasPassphrase)) }
        val next = File(dir(c), "index.tmp")
        next.outputStream().use { it.write(a.toString().toByteArray()); it.fd.sync() }
        check(next.renameTo(index(c)))
    }

    @Synchronized private fun migrateLegacy(c: Context) {
        if (index(c).exists()) return
        val old = File(c.filesDir, "app_key.sealed"); val pub = File(c.filesDir, "app_key.pub")
        val keys = mutableListOf<SshKeyInfo>()
        if (old.exists() && pub.exists()) {
            val target = File(migration(c).active, "$DEFAULT_ID.sealed")
            if (!target.exists()) {
                check(!protectedKeys(c))
                val copy = File(dir(c), "legacy.tmp")
                copy.outputStream().use { it.write(old.readBytes()); it.fd.sync() }
                check(copy.readBytes().contentEquals(old.readBytes()))
                check(copy.renameTo(target))
            }
            val line = pub.readText().trim()
            keys += SshKeyInfo(DEFAULT_ID, "Ключ приложения", line, fingerprint(line), old.lastModified(), false, false)
        }
        writeIndex(c, keys)
    }

    @Synchronized fun ensureDefault(c: Context): SshKeyInfo =
        list(c).firstOrNull { it.id == DEFAULT_ID } ?: generate(c, "Ключ приложения", DEFAULT_ID)

    @Synchronized fun generate(c: Context, name: String, id: String = UUID.randomUUID().toString()): SshKeyInfo {
        val (pem, line) = AppKey.newEd25519()
        File(migration(c).active, "$id.sealed").writeBytes(Vault.seal(pem.toByteArray(), protectedKeys(c)))
        val k = SshKeyInfo(id, name.trim(), line, fingerprint(line), System.currentTimeMillis(), false, false)
        writeIndex(c, list(c) + k); return k
    }

    /** Restores PEM line breaks lost in copy/paste (messengers often turn them into spaces). */
    fun normalizePem(raw: String): String {
        val text = raw.replace("\r", "").trim()
        val m = Regex("(-----BEGIN [A-Z0-9 ]+-----)(.*?)(-----END [A-Z0-9 ]+-----)", RegexOption.DOT_MATCHES_ALL).find(text) ?: return text + "\n"
        val (begin, body, end) = m.destructured
        if (body.contains(':')) return text + "\n"  // legacy PEM headers (Proc-Type/DEK-Info): keep verbatim
        return begin + "\n" + body.filter { !it.isWhitespace() }.chunked(70).joinToString("\n") + "\n" + end + "\n"
    }

    /** Validates an OpenSSH/PEM private key (optionally passphrase-protected) and stores it sealed. */
    @Synchronized fun import(c: Context, name: String, pem: String, passphrase: String?): SshKeyInfo {
        ensureBouncyCastle()
        val pass = passphrase?.takeIf { it.isNotEmpty() }
        val pemText = normalizePem(pem)
        val provider = SSHClient().loadKeys(pemText, null as String?, pass?.let { PasswordUtils.createOneOff(it.toCharArray()) })
        val pk = provider.public
        val type = KeyType.fromKey(pk).toString()
        val line = type + " " + Base64.getEncoder().encodeToString(Buffer.PlainBuffer().putPublicKey(pk).compactData) + " " + name.trim()
        val id = UUID.randomUUID().toString()
        File(migration(c).active, "$id.sealed").writeBytes(Vault.seal(pemText.toByteArray(), protectedKeys(c)))
        if (pass != null) File(migration(c).active, "$id.pass").writeBytes(Vault.seal(pass.toByteArray(), protectedKeys(c)))
        val k = SshKeyInfo(id, name.trim(), line, fingerprint(line), System.currentTimeMillis(), true, pass != null)
        writeIndex(c, list(c) + k); return k
    }

    @Volatile var onLocked: (suspend () -> Boolean)? = null

    suspend fun privatePem(c: Context, id: String): String = try {
        readPem(c, id)
    } catch (locked: android.security.keystore.UserNotAuthenticatedException) {
        if (onLocked?.invoke() != true) throw locked
        readPem(c, id)
    }

    @Synchronized private fun readPem(c: Context, id: String): String = String(Vault.open(File(migration(c).active, "$id.sealed").readBytes(), protectedKeys(c)), Charsets.UTF_8)
    @Synchronized fun passphrase(c: Context, id: String): String? =
        File(migration(c).active, "$id.pass").takeIf { it.exists() }?.let { String(Vault.open(it.readBytes(), protectedKeys(c)), Charsets.UTF_8) }

    @Synchronized fun delete(c: Context, id: String) {
        require(id != DEFAULT_ID) { "default key cannot be deleted" }
        File(migration(c).active, "$id.sealed").delete(); File(migration(c).active, "$id.pass").delete()
        writeIndex(c, list(c).filter { it.id != id })
    }
}
