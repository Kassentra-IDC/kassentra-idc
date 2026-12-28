package com.kassentra.idc

import android.content.Context
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.widget.Toast
import com.kassentra.idc.core.design.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** C326: quick settings tiles — STOP for all AI, and one hour of access for the current computer. */
private val tileScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

private suspend fun say(c: Context, text: String) = withContext(Dispatchers.Main) {
    Toast.makeText(c, text, Toast.LENGTH_LONG).show()
}

class StopAiTile : TileService() {
    override fun onStartListening() {
        qsTile?.apply { label = str(R.string.idc_tile_stop); state = Tile.STATE_INACTIVE; updateTile() }
    }
    override fun onClick() {
        val c = applicationContext
        tileScope.launch {
            val (servers, tasks) = stopAll(c)
            say(c, str(R.string.idc_tile_stop_done, servers, tasks))
        }
    }
}

class AccessHourTile : TileService() {
    override fun onStartListening() {
        qsTile?.apply { label = str(R.string.idc_tile_access); state = Tile.STATE_INACTIVE; updateTile() }
    }
    override fun onClick() {
        // Audit C336: on a locked phone the tile first asks to unlock, so a stranger cannot open access.
        if (isLocked) unlockAndRun { open() } else open()
    }
    private fun open() {
        val c = applicationContext
        tileScope.launch {
            // The computer chosen in the app (by its SSH name), else the first computer on the first server.
            val active = runCatching { KassentraData.settings(c).first().activeDevice }.getOrNull()
            val name = runCatching { KassentraData.devices(c).first() }.getOrDefault(emptyList()).firstOrNull { it.id == active }?.name
            var done: String? = null
            for (l in Idc.links(c)) {
                val st = runCatching { Idc.state(l) }.getOrNull() ?: continue
                val d = st.devices.firstOrNull { name != null && machineNameKey(it.label) == machineNameKey(name) }
                    ?: st.devices.firstOrNull() ?: continue
                done = if (d.shiftUntil != null) str(R.string.idc_tile_access_already, d.label)
                else runCatching { Idc.openShift(l, d.id, 60, OpenWhat.Computer); str(R.string.idc_tile_access_done, d.label) }
                    .getOrElse { str(R.string.idc_tile_access_failed, it.message ?: "") }
                break
            }
            say(c, done ?: str(R.string.idc_tile_access_none))
        }
    }
}
