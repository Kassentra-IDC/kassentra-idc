package com.kassentra.idc

import androidx.room.*
import kotlinx.coroutines.flow.Flow

@Entity(tableName = "devices")
data class DeviceEntity(
    @PrimaryKey val id: String, val name: String, val user: String, val port: Int,
    val lanHost: String, val tailscaleHost: String, val os: String, val color: Long,
    val hostPin: String?, val sortOrder: Int, val createdAt: Long, val keyId: String? = null
) {
    fun toModel() = Device(id, name, user, port, lanHost, tailscaleHost, os, color, hostPin, keyId)
}

@Entity(
    tableName = "projects",
    foreignKeys = [ForeignKey(entity = DeviceEntity::class, parentColumns = ["id"], childColumns = ["deviceId"], onDelete = ForeignKey.CASCADE)],
    indices = [Index("deviceId")]
)
data class ProjectEntity(@PrimaryKey val id: String, val deviceId: String, val name: String, val remotePath: String, val createdAt: Long) {
    fun toModel() = Project(id, deviceId, name, remotePath)
}

@Dao
interface DeviceDao {
    @Query("SELECT * FROM devices ORDER BY sortOrder, createdAt") fun observe(): Flow<List<DeviceEntity>>
    @Query("SELECT * FROM devices WHERE id = :id") suspend fun get(id: String): DeviceEntity?
    @Query("SELECT COUNT(*) FROM devices") suspend fun count(): Int
    @Insert(onConflict = OnConflictStrategy.IGNORE) suspend fun insertProfile(d: DeviceEntity): Long
    @Upsert suspend fun upsert(d: DeviceEntity)
    @Query("DELETE FROM devices WHERE id = :id") suspend fun delete(id: String)
}

@Dao
interface ProjectDao {
    @Query("SELECT * FROM projects WHERE deviceId = :deviceId ORDER BY name") fun observe(deviceId: String): Flow<List<ProjectEntity>>
    @Upsert suspend fun upsert(p: ProjectEntity)
    @Query("DELETE FROM projects WHERE id = :id") suspend fun delete(id: String)
}

@Database(entities = [DeviceEntity::class, ProjectEntity::class], version = 2, exportSchema = true)
abstract class KassentraDb : RoomDatabase() {
    abstract fun devices(): DeviceDao
    abstract fun projects(): ProjectDao
}
