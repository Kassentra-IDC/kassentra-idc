package com.kassentra.idc

import android.content.Intent
import android.net.Uri
import android.os.BadParcelableException
import android.os.Bundle
import android.os.Parcelable
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import com.kassentra.idc.reports.ReportScreen

class MainActivity : ComponentActivity() {
    private var appVisible by mutableStateOf(false)
    private var shared by mutableStateOf<ImportPreview?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        KeyVault.ensureBouncyCastle()  // before any network call, see KeyVault
        super.onCreate(savedInstanceState)
        L10n.attach(this)  // notifications and services resolve their text without Compose
        IdcWatch.resume(this)  // the app is started: the service may watch the requests again
        shared = preview(intent)
        val openExtra = navigate(intent)
        val transparent = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
        enableEdgeToEdge(statusBarStyle = transparent, navigationBarStyle = transparent)
        // Splash only on a cold start by hand: not after rotation/recreation, a notification tap or a share.
        val splash = savedInstanceState == null && openExtra != "idc" && openExtra != "files" && openExtra != "diag" && shared == null
        if (splash) ErrorReports.setScreen(ReportScreen.Splash)
        setContent {
            var showSplash by rememberSaveable { mutableStateOf(splash) }
            if (showSplash) IdcSplash { showSplash = false }
            else if (AppLock.locked) LockShell()
            else KassentraApp(shared, appVisible)
        }
    }

    override fun onStart() { super.onStart(); if (android.os.Build.VERSION.SDK_INT >= 33) setRecentsScreenshotEnabled(!AppPrefs.lockOn(this)); AppLock.watchScreen(this); AppLock.onStart(this); appVisible = true; SshHub.start(this); SshHub.syncSamplers(this); IdcWatch.start(this); AppUpdate.open(applicationContext) }
    override fun onDestroy() { if (isFinishing) TermSessions.closeAll(); super.onDestroy() }
    override fun onStop() { AppLock.onStop(isChangingConfigurations); appVisible = false; SshHub.stop(); SshHub.syncSamplers(this, running = false); super.onStop() }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        navigate(intent)
        shared = preview(intent)
    }

    private fun navigate(source: Intent?): String? {
        if (source == null || !NavigationIdentity.accepts(this, source)) return null
        val target = source.getStringExtra("open")
        when (target) {
            "idc" -> IdcNav.open = true
            "reports" -> IdcNav.openReports = true
            "files" -> FilesOpenExtras.read(source)?.let { FilesNav.open = it }
            "diag" -> IdcNav.openDiag = MachineProblem(
                source.getStringExtra("device") ?: return null,
                source.getStringExtra("computer") ?: return null,
                source.getLongExtra("when", 0L),
                source.getStringExtra("problem") ?: return null,
            )
        }
        source.removeExtra("internal_navigation")
        return target
    }

    private fun preview(intent: Intent): ImportPreview? = try {
        countShareItems(intent)
    } catch (_: BadParcelableException) {
        null
    }

    @Suppress("DEPRECATION")
    private fun countShareItems(intent: Intent): ImportPreview? {
        val streamCount = when (intent.action) {
            Intent.ACTION_SEND -> if (intent.getParcelableExtra<Parcelable>(Intent.EXTRA_STREAM) is Uri) 1 else 0
            Intent.ACTION_SEND_MULTIPLE -> intent.getParcelableArrayListExtra<Parcelable>(Intent.EXTRA_STREAM)
                ?.count { it is Uri } ?: 0
            else -> return null
        }
        val count = maxOf(streamCount, intent.clipData?.itemCount ?: 0,
            if (intent.hasExtra(Intent.EXTRA_TEXT)) 1 else 0)
        return ImportPreview(count, fromSharesheet = true)
    }
}
