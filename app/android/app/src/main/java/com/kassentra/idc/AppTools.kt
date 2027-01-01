package com.kassentra.idc

import android.app.Activity
import android.app.ActivityManager
import android.app.KeyguardManager
import android.content.Context
import android.content.ContextWrapper
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.net.Uri
import android.os.Build
import android.os.CancellationSignal
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import com.kassentra.idc.core.design.R

/**
 * C354: the owner's own app settings that live on this phone only: app lock, quiet hours, motion.
 */
object AppPrefs {
    private fun sp(c: Context) = c.getSharedPreferences("app_prefs", Context.MODE_PRIVATE)
    fun lockOn(c: Context) = sp(c).getBoolean("lock", false)
    fun setLock(c: Context, on: Boolean) = sp(c).edit().putBoolean("lock", on).apply()
    /** Minutes away before the app asks again; -1 = once after every unlock of the phone (and on a new start). */
    fun lockMinutes(c: Context) = sp(c).getInt("lock_min", 5)
    fun setLockMinutes(c: Context, m: Int) = sp(c).edit().putInt("lock_min", m).apply()
    fun quietOn(c: Context) = sp(c).getBoolean("quiet", false)
    fun setQuiet(c: Context, on: Boolean) = sp(c).edit().putBoolean("quiet", on).apply()
    /** Quiet hours as minutes of the day, from and to (may pass midnight). */
    fun quietFrom(c: Context) = sp(c).getInt("quiet_from", 23 * 60)
    fun quietTo(c: Context) = sp(c).getInt("quiet_to", 8 * 60)
    fun setQuietHours(c: Context, from: Int, to: Int) = sp(c).edit().putInt("quiet_from", from).putInt("quiet_to", to).apply()
    fun inQuiet(c: Context, now: java.util.Calendar = java.util.Calendar.getInstance()): Boolean {
        if (!quietOn(c)) return false
        val m = now.get(java.util.Calendar.HOUR_OF_DAY) * 60 + now.get(java.util.Calendar.MINUTE)
        val f = quietFrom(c); val t = quietTo(c)
        return if (f <= t) m in f until t else m >= f || m < t
    }
    fun motion(c: Context) = sp(c).getInt("motion", 0)
    fun setMotion(c: Context, mode: Int) { sp(c).edit().putInt("motion", mode).apply(); MotionPref.mode = mode }
}

/** The app lock: asked on start and after [AppPrefs.lockMinutes] in the background. */
object AppLock {
    var locked by mutableStateOf(false)
    private var stoppedAt = 0L
    private var unlockedOnce = false
    /** While the system check is on screen (its PIN page stops this activity), start and stop are not counted. */
    private var prompting = false

    fun deviceSecure(c: Context) = c.getSystemService(KeyguardManager::class.java)?.isDeviceSecure == true

    private const val GRACE_MS = 30_000L

    /** A turn of the screen restarts the activity: that is not leaving the app and must not lock it. */
    private var turning = false

    fun onStart(c: Context) {
        if (turning) { turning = false; return }
        if (prompting) return
        if (!AppPrefs.lockOn(c) || !deviceSecure(c)) { locked = false; return }
        val away = System.currentTimeMillis() - stoppedAt
        // C360: a glance at the recent apps or a quick answer in another app does not lock: at least 30 seconds away.
        val minutes = AppPrefs.lockMinutes(c)
        val again = if (minutes < 0) screenWentOff else away >= maxOf(minutes * 60_000L, GRACE_MS)
        if (!unlockedOnce || again) locked = true
    }
    fun onStop(changingConfigurations: Boolean = false) {
        if (changingConfigurations) { turning = true; return }
        if (!prompting) stoppedAt = System.currentTimeMillis()
    }

    /** C363: the phone's screen went off since the last check: "once per unlock" asks again. */
    @Volatile var screenWentOff = false
    private var watching = false
    fun watchScreen(c: Context) {
        if (watching) return
        watching = true
        val r = object : android.content.BroadcastReceiver() {
            override fun onReceive(x: Context, i: android.content.Intent) { screenWentOff = true }
        }
        c.applicationContext.registerReceiver(r, android.content.IntentFilter(android.content.Intent.ACTION_SCREEN_OFF))
    }

    private fun open() { screenWentOff = false; prompting = false; unlockedOnce = true; stoppedAt = System.currentTimeMillis(); locked = false }

    private fun Context.activity(): Activity? {
        var x: Context? = this
        while (x is ContextWrapper) { if (x is Activity) return x; x = x.baseContext }
        return null
    }

    fun prompt(c: Context) {
        val a = c.activity() ?: return
        val b = BiometricPrompt.Builder(a).setTitle(str(R.string.lock_title)).setSubtitle(str(R.string.lock_subtitle))
        if (Build.VERSION.SDK_INT >= 30) {
            b.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL)
        } else {
            @Suppress("DEPRECATION") b.setDeviceCredentialAllowed(true)
        }
        if (prompting) return
        prompting = true
        try {
            b.build().authenticate(CancellationSignal(), a.mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult?) { open() }
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                    prompting = false
                    // No way to check on this phone (no screen lock, no sensor): the lock must never shut the owner out.
                    if (errorCode == BiometricPrompt.BIOMETRIC_ERROR_HW_NOT_PRESENT || errorCode == BiometricPrompt.BIOMETRIC_ERROR_NO_DEVICE_CREDENTIAL) open()
                }
            })
        } catch (e: Exception) {
            // C357: the check could not start at all (it was the missing USE_BIOMETRIC permission): let the owner in.
            android.util.Log.w("BiometricCheck", e)
            open()
        }
    }
}

/** The lock screen: the logo and one button; the system check opens by itself. */
@Composable
fun LockScreen() {
    val c = androidx.compose.ui.platform.LocalContext.current
    val p = LocalPalette.current
    LaunchedEffect(Unit) { AppLock.prompt(c) }
    Column(Modifier.fillMaxSize().background(p.base).windowInsetsPadding(WindowInsets.systemBars).padding(32.dp),
        verticalArrangement = Arrangement.Center, horizontalAlignment = Alignment.CenterHorizontally) {
        Box(if (p.dark) Modifier else Modifier.clip(androidx.compose.foundation.shape.RoundedCornerShape(16.dp))
            .background(androidx.compose.ui.graphics.Color(0xff0b1726)).padding(horizontal = 14.dp, vertical = 12.dp)) {
            Image(painterResource(com.kassentra.idc.app.R.drawable.brand_mark), null, Modifier.height(if (p.dark) 56.dp else 40.dp))
        }
        Spacer(Modifier.height(20.dp))
        Txt(tr(R.string.lock_locked), 20, display = true, bold = true)
        Spacer(Modifier.height(8.dp))
        Caption(tr(R.string.lock_subtitle))
        Spacer(Modifier.height(28.dp))
        Action(tr(R.string.lock_unlock), Modifier.fillMaxWidth(), kind = Kind.Primary) { AppLock.prompt(c) }
    }
}

/**
 * Move to a new phone: one file sealed with the owner's password (PBKDF2-SHA256 + AES-256-GCM).
 * It holds the computer profiles, the connected servers and the settings. SSH keys never leave the phone.
 */
object Transfer {
    private const val MAGIC = "KIDC1"
    private const val ROUNDS = 210_000

    private fun key(password: CharArray, salt: ByteArray): SecretKeySpec {
        val f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        val k = f.generateSecret(PBEKeySpec(password, salt, ROUNDS, 256)).encoded
        return SecretKeySpec(k, "AES")
    }

    suspend fun export(c: Context, uri: Uri, password: CharArray): Int = withContext(Dispatchers.IO) {
        val profiles = KassentraData.exportProfiles(c)
        val servers = JSONArray()
        Idc.links(c).forEach { l -> servers.put(JSONObject().put("origin", l.origin).put("token", l.token).also { o -> l.name?.let { o.put("name", it) } }) }
        val body = JSONObject().put("v", 1).put("profiles", profiles).put("servers", servers).toString().toByteArray()
        val rnd = SecureRandom(); val salt = ByteArray(16).also(rnd::nextBytes); val iv = ByteArray(12).also(rnd::nextBytes)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key(password, salt), GCMParameterSpec(128, iv)) }
        val sealed = cipher.doFinal(body)
        c.contentResolver.openOutputStream(uri, "wt")!!.use { it.write(MAGIC.toByteArray()); it.write(salt); it.write(iv); it.write(sealed) }
        JSONObject(profiles).optJSONArray("machines")?.length() ?: 0
    }

    /** Returns how many computers and servers came back; throws on a wrong password or a broken file. */
    suspend fun import(c: Context, uri: Uri, password: CharArray): Pair<Int, Int> = withContext(Dispatchers.IO) {
        val all = c.contentResolver.openInputStream(uri)!!.use { it.readBytes() }
        require(all.size > 5 + 16 + 12 && String(all, 0, 5) == MAGIC) { "format" }
        val salt = all.copyOfRange(5, 21); val iv = all.copyOfRange(21, 33)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, key(password, salt), GCMParameterSpec(128, iv)) }
        val j = JSONObject(String(cipher.doFinal(all, 33, all.size - 33), Charsets.UTF_8))
        val profiles = j.getString("profiles")
        val arr = j.optJSONArray("servers") ?: JSONArray()
        val links = (0 until arr.length()).map { arr.getJSONObject(it) }
            .map { IdcLink(requireNotNull(importedOrigin(it.getString("origin"))), it.getString("token"), it.optString("name").ifBlank { null }) }
        KassentraData.restoreProfiles(c, profiles)
        Idc.restore(c, links)
        (JSONObject(profiles).optJSONArray("machines")?.length() ?: 0) to links.size
    }
}

/** Erases everything this app keeps on the phone and closes it (the system does both). */
fun wipeAppData(c: Context) {
    c.getSystemService(ActivityManager::class.java)?.clearApplicationUserData()
}

@androidx.compose.runtime.Composable
fun LockShell() {
    val c = androidx.compose.ui.platform.LocalContext.current
    val stored by KassentraData.settings(c).collectAsState(initial = null)
    val s = stored ?: AppSettings()
    val lang = L10n.resolve(c, s.lang)
    CompositionLocalProvider(LocalAppLanguage provides lang,
        LocalPalette provides palette(themeOf(s.theme), androidx.compose.foundation.isSystemInDarkTheme()),
        androidx.compose.ui.platform.LocalLayoutDirection provides if (lang.rtl) androidx.compose.ui.unit.LayoutDirection.Rtl else androidx.compose.ui.unit.LayoutDirection.Ltr) {
        LockScreen()
    }
}
