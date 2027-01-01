package com.kassentra.idc

import android.content.Context
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import androidx.room.Room
import kotlinx.coroutines.flow.first
import org.json.JSONArray
import org.json.JSONObject
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.onStart
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

private val Context.settingsStore by preferencesDataStore("settings")


/** v2: each device can use its own SSH key (null = app default key). */
val MIGRATION_1_2 = object : androidx.room.migration.Migration(1, 2) {
    override fun migrate(db: androidx.sqlite.db.SupportSQLiteDatabase) { db.execSQL("ALTER TABLE devices ADD COLUMN keyId TEXT") }
}

/** Single entry point for persisted profiles (Room) and settings (DataStore). */
object KassentraData {
    @Volatile private var db: KassentraDb? = null
    private val seeded = AtomicBoolean(false)
    private val cache = ConcurrentHashMap<String, Device>()
    private val THEME = stringPreferencesKey("theme"); private val MONO = intPreferencesKey("mono_size")
    private val EN = booleanPreferencesKey("english"); private val TASKS = booleanPreferencesKey("tasks_first")
    private val LANG = stringPreferencesKey("lang")
    private val ACTIVE = stringPreferencesKey("active_device")
    private val SCALE = androidx.datastore.preferences.core.floatPreferencesKey("ui_scale")
    private val REPAIR_SERVER = stringPreferencesKey("repair_server")

    private fun db(c: Context): KassentraDb = db ?: synchronized(this) {
        db ?: Room.databaseBuilder(c.applicationContext, KassentraDb::class.java, "nova.db").addMigrations(MIGRATION_1_2).build().also { db = it }
    }

    /** First run: no example or author profiles are created. */
    private suspend fun seed(c: Context) {
        if (!seeded.compareAndSet(false, true)) return
        val flags = c.getSharedPreferences("nova_data", Context.MODE_PRIVATE)
        if (flags.getBoolean("seeded", false)) return  // seed only on first run: a deleted device must not come back
        flags.edit().putBoolean("seeded", true).apply()
        // C372: nothing is seeded: every owner adds their own computers; the author's machine appears for no one else.
    }

    fun devices(c: Context): Flow<List<Device>> = db(c).devices().observe().onStart { seed(c) }
        .map { rows -> rows.map { it.toModel() }.also { list -> cache.clear(); list.forEach { cache[it.id] = it } } }

    fun describe(id: String): String? = cache[id]?.let { d ->
        listOfNotNull(d.os.ifBlank { null }, d.lanHost.ifBlank { null }?.let { "LAN $it" },
            d.tailscaleHost.ifBlank { null }?.let { "Tailscale $it" }).joinToString(" · ").ifBlank { null }
    }

    /** Create (id == null) or rename a device; returns its id. */
    suspend fun saveDevice(c: Context, id: String?, name: String): String {
        val dao = db(c).devices()
        if (id != null) { dao.get(id)?.let { dao.upsert(it.copy(name = name)) }; return id }
        val e = DeviceEntity(UUID.randomUUID().toString(), name, "", 22, "", "", "", 0xff8b5cf6, null, dao.count(), System.currentTimeMillis())
        dao.upsert(e); return e.id
    }

    suspend fun device(c: Context, id: String): Device? = db(c).devices().get(id)?.toModel()
    suspend fun setHostPin(c: Context, id: String, pin: String?) { db(c).devices().get(id)?.let { db(c).devices().upsert(it.copy(hostPin = pin)) } }
    suspend fun setOs(c: Context, id: String, os: String) { db(c).devices().get(id)?.let { db(c).devices().upsert(it.copy(os = os)) } }
    suspend fun setKey(c: Context, id: String, keyId: String?) { db(c).devices().get(id)?.let { db(c).devices().upsert(it.copy(keyId = keyId)) } }

    /** Create (empty id) or update all fields. Host pin is reset when an existing address or the port changes. */
    suspend fun saveDeviceFull(c: Context, d: Device): String {
        val dao = db(c).devices()
        val old = d.id.takeIf { it.isNotEmpty() }?.let { dao.get(it) }
        val id = old?.id ?: UUID.randomUUID().toString()
        val moved = old != null && (old.port != d.port ||
            (old.lanHost.isNotBlank() && old.lanHost != d.lanHost.trim()) ||
            (old.tailscaleHost.isNotBlank() && old.tailscaleHost != d.tailscaleHost.trim()))
        dao.upsert(DeviceEntity(id, d.name.trim(), d.user.trim(), d.port, d.lanHost.trim(), d.tailscaleHost.trim(), d.os.trim(),
            d.color, if (moved) null else old?.hostPin, old?.sortOrder ?: dao.count(), old?.createdAt ?: System.currentTimeMillis(),
            old?.keyId ?: d.keyId))
        return id
    }
    suspend fun deleteDevice(c: Context, id: String) = db(c).devices().delete(id)

    fun projects(c: Context, deviceId: String): Flow<List<Project>> = db(c).projects().observe(deviceId).map { r -> r.map { it.toModel() } }
    suspend fun saveProject(c: Context, p: Project) =
        db(c).projects().upsert(ProjectEntity(p.id, p.deviceId, p.name, p.remotePath, System.currentTimeMillis()))

    fun settings(c: Context): Flow<AppSettings> = c.settingsStore.data.map { p ->
        AppSettings(p[THEME] ?: "Kassentra", p[MONO] ?: 14, langOf(p), p[TASKS] ?: false, p[ACTIVE], p[SCALE] ?: 1f, p[REPAIR_SERVER])
    }

    /**
     * The chosen language. The old "english" switch is carried over with its effective value: the app was
     * Russian until the switch was turned on, so an install without the key keeps Russian and only an
     * explicit "en" is English. "system" is what the user picks in the settings.
     */
    private fun langOf(p: androidx.datastore.preferences.core.Preferences): String =
        p[LANG] ?: if (p[EN] == true) "en" else "ru"

    suspend fun update(c: Context, change: (AppSettings) -> AppSettings) {
        c.settingsStore.edit { p ->
            val n = change(AppSettings(p[THEME] ?: "Kassentra", p[MONO] ?: 14, langOf(p), p[TASKS] ?: false, p[ACTIVE], p[SCALE] ?: 1f, p[REPAIR_SERVER]))
            p[THEME] = n.theme; p[MONO] = n.monoSize; p[LANG] = n.lang; p[TASKS] = n.tasksFirst; p[SCALE] = n.uiScale
            n.activeDevice?.let { p[ACTIVE] = it }
            n.repairServer?.let { p[REPAIR_SERVER] = it }
        }
    }

    fun restoredMachines(c: Context): Set<String> =
        c.getSharedPreferences("nova_data", Context.MODE_PRIVATE)
            .getStringSet("restored_machines", emptySet()).orEmpty()

    suspend fun exportProfiles(c: Context): String {
        val settings = settings(c).first()
        val machines = JSONArray()
        db(c).devices().observe().first().forEach { d ->
            machines.put(JSONObject().put("id", d.id).put("name", d.name).put("user", d.user)
                .put("port", d.port).put("lan", d.lanHost).put("tailscale", d.tailscaleHost)
                .put("os", d.os).put("color", d.color))
        }
        return JSONObject().put("lang", settings.lang).put("theme", settings.theme)
            .put("scale", settings.uiScale.toDouble()).put("machines", machines).toString()
    }

    suspend fun restoreProfiles(c: Context, json: String) {
        val data = JSONObject(json)
        val machines = data.getJSONArray("machines")
        val dao = db(c).devices()
        val restored = restoredMachines(c).toMutableSet()
        val present = dao.observe().first().map { it.toModel() }
        repeat(machines.length()) { i ->
            val d = machines.getJSONObject(i)
            val profile = DeviceEntity(d.getString("id"), d.getString("name"), d.getString("user"),
                d.getInt("port"), d.getString("lan"), d.getString("tailscale"), d.getString("os"),
                d.getLong("color"), null, i, System.currentTimeMillis())
            val old = dao.get(profile.id)
            // Imported once already: the same file again adds nothing.
            if (present.any { it.sameEndpoint(profile.toModel()) && (it.id == profile.id || it.name == profile.name) }) return@repeat
            val row = if (old == null) profile else profile.copy(id = UUID.randomUUID().toString())
            check(dao.insertProfile(row) != -1L)
            restored.add(row.id)
        }
        c.getSharedPreferences("nova_data", Context.MODE_PRIVATE).edit()
            .putBoolean("seeded", true).putStringSet("restored_machines", restored).apply()
        update(c) { it.copy(lang = data.getString("lang"), theme = data.getString("theme"),
            uiScale = data.getDouble("scale").toFloat()) }
    }
}
