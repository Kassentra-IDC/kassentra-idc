package com.kassentra.idc

import android.app.Application

/** Starts the journal before any screen, so a crash in the very first window is recorded too. */
class IdcApp : Application() {
    override fun onCreate() {
        super.onCreate()
        TermStore.migrate(this)
        // First of all, before anything here or in a service can open a connection: swapping the provider while a TLS
        // call runs breaks every secure connection of the process (NoSuchAlgorithmException) until the app is restarted.
        KeyVault.ensureBouncyCastle()
        L10n.attach(this)
        ErrorReports.init(this)
        ReportSender.onLaunch(this)
    }
}
