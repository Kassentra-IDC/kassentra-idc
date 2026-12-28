package com.kassentra.idc

import android.app.backup.BackupAgentHelper
import android.app.backup.FullBackupDataOutput
import java.io.File
import kotlinx.coroutines.runBlocking

/** Only this projection and BackupStore's server list are eligible for full backup. */
class ProfileBackupAgent : BackupAgentHelper() {
    private val snapshot get() = File(filesDir, "backup_profiles.json")

    override fun onFullBackup(data: FullBackupDataOutput) {
        try {
            snapshot.writeText(runBlocking { KassentraData.exportProfiles(this@ProfileBackupAgent) })
            super.onFullBackup(data)
        } finally {
            snapshot.delete()
        }
    }

    override fun onRestoreFinished() {
        super.onRestoreFinished()
        if (!snapshot.isFile) return
        try {
            runBlocking { KassentraData.restoreProfiles(this@ProfileBackupAgent, snapshot.readText()) }
        } finally {
            snapshot.delete()
        }
    }
}
