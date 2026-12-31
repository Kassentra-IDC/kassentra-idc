package com.kassentra.idc

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import com.kassentra.idc.core.design.R

/**
 * C326: the owner's fingerprint (or screen lock) before allowing a dangerous AI action.
 * Framework BiometricPrompt only, no extra library. Off unless the owner turns it on.
 */
object BiometricGate {
    private fun sp(c: Context) = c.getSharedPreferences("idc", Context.MODE_PRIVATE)
    fun enabled(c: Context) = sp(c).getBoolean("biometric_confirm", false)
    fun set(c: Context, on: Boolean) = sp(c).edit().putBoolean("biometric_confirm", on).apply()

    private fun Context.activity(): Activity? {
        var x: Context? = this
        while (x is ContextWrapper) { if (x is Activity) return x; x = x.baseContext }
        return null
    }

    /** Runs [ok] after a successful check, or at once when the check is off. A failed or cancelled check does nothing. */
    fun check(c: Context, title: String, ok: () -> Unit) {
        if (!enabled(c)) { ok(); return }
        authenticate(c, title, ok = ok)
    }

    fun authenticate(c: Context, title: String, cancelled: () -> Unit = {}, ok: () -> Unit) {
        val a = c.activity() ?: return cancelled()
        val b = BiometricPrompt.Builder(a).setTitle(title)
        if (title == str(R.string.idc_bio_title)) b.setSubtitle(str(R.string.idc_bio_subtitle))
        if (Build.VERSION.SDK_INT >= 30) {
            b.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL)
        } else {
            @Suppress("DEPRECATION") b.setDeviceCredentialAllowed(true)
        }
        try {
            b.build().authenticate(CancellationSignal(), a.mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) = cancelled()
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult?) { ok() }
            })
        } catch (e: Exception) { cancelled() }
    }
}
