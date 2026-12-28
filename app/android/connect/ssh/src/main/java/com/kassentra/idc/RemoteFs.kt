package com.kassentra.idc

import android.content.Context
import com.kassentra.idc.core.design.R
import com.kassentra.idc.reports.ErrorCapture
import com.kassentra.idc.reports.ReportKind
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import net.schmizz.sshj.SSHClient
import net.schmizz.sshj.sftp.FileMode
import net.schmizz.sshj.sftp.OpenMode
import net.schmizz.sshj.sftp.SFTPClient
import java.io.InputStream
import java.io.OutputStream
import java.util.EnumSet

/** One entry of a remote directory. [mtime] in seconds since the epoch. */
data class RFile(val name: String, val path: String, val dir: Boolean, val link: Boolean, val size: Long, val mtime: Long, val perms: Int)

/** Text read for editing, with the state it was read in (for the conflict check on save). */
class RText(val path: String, val text: String, val size: Long, val mtime: Long)

/** Full description of one remote item for the Properties dialog. Times are milliseconds since the epoch. */
data class RInfo(
    val name: String,
    val path: String,
    val dir: Boolean,
    val link: Boolean,
    val size: Long,
    val mtime: Long,
    val atime: Long,
    val perms: Int,
    val owner: String,
    val group: String,
    val linkTarget: String?,
)

class RemoteError(message: String) : Exception(message)
/** The file changed on the machine after it was opened: saving would overwrite someone else's change. */
class RemoteConflict(val size: Long, val mtime: Long) : Exception("conflict")

/**
 * Files on a machine over SFTP (A2). Same SSH connection rules as the terminal: pinned host key, the chosen key.
 * One connection per machine is kept for a minute of inactivity. Saves never overwrite blindly:
 * the file is written next to the original and moved over it only if it has not changed since it was opened.
 */
object RemoteFs {
    const val EDIT_LIMIT = 5 * 1024 * 1024
    private class Conn(val client: SSHClient, val sftp: SFTPClient) { @Volatile var used = System.currentTimeMillis() }
    private val conns = java.util.concurrent.ConcurrentHashMap<String, Conn>()
    private val lock = Mutex()

    private suspend fun <T> with(context: Context, deviceId: String, block: (Conn) -> T): T = withContext(Dispatchers.IO) {
        lock.withLock {
            conns.entries.filter { System.currentTimeMillis() - it.value.used > 60_000 || !it.value.client.isConnected }
                .forEach { (k, v) -> runCatching { v.sftp.close() }; runCatching { v.client.disconnect() }; conns.remove(k) }
            var c = conns[deviceId]
            if (c == null) {
                val (client, _) = ShellChannel.connect(context, deviceId, ReportKind.Files)
                client.connection.keepAlive.keepAliveInterval = 15
                c = Conn(client, client.newSFTPClient()).also { conns[deviceId] = it }
            }
            c.used = System.currentTimeMillis()
            try { block(c) } catch (e: java.io.IOException) {
                ErrorCapture.caught(ReportKind.Files, e)
                // A dropped connection is reopened once; a real file error (no such file, permission) is reported.
                if (c.client.isConnected) throw RemoteError(reason(e))
                conns.remove(deviceId)
                val (client, _) = ShellChannel.connect(context, deviceId, ReportKind.Files)
                val n = Conn(client, client.newSFTPClient()).also { conns[deviceId] = it }
                try { block(n) } catch (e2: java.io.IOException) {
                    ErrorCapture.caught(ReportKind.Files, e2)
                    throw RemoteError(reason(e2))
                }
            }
        }
    }

    /** User-facing text for any error of a file operation. */
    fun explain(e: Throwable): String = when (e) { is RemoteError, is ShellError -> e.message ?: str(R.string.common_state_error); else -> SshHub.reason(e) }

    private fun reason(e: Exception): String {
        val m = e.message.orEmpty()
        // The texts of the server are matched as they come; the answer to the owner is a resource.
        return when {
            "No such file" in m -> str(R.string.file_error_no_such_file)
            "Permission denied" in m -> str(R.string.file_error_permission_denied)
            "Failure" in m -> str(R.string.file_error_machine_refused)
            else -> m.ifBlank { e.javaClass.simpleName }
        }
    }

    private fun entry(path: String, name: String, a: net.schmizz.sshj.sftp.FileAttributes, c: Conn): RFile {
        val link = a.type == FileMode.Type.SYMLINK
        val dir = a.type == FileMode.Type.DIRECTORY || (link && runCatching { c.sftp.stat(path).type == FileMode.Type.DIRECTORY }.getOrDefault(false))
        return RFile(name, path, dir, link, a.size, a.mtime, a.mode.permissionsMask)
    }

    suspend fun home(context: Context, deviceId: String): String = with(context, deviceId) { it.sftp.canonicalize(".") }

    /** Closes every connection of the files: the app goes away and the machines are left alone. */
    fun closeAll() {
        val open = conns.values.toList()
        conns.clear()
        // Closing talks to the network, which Android forbids on the main thread.
        kotlin.concurrent.thread { open.forEach { runCatching { it.sftp.close() }; runCatching { it.client.disconnect() } } }
    }

    /**
     * A binary file is told by its content: a zero byte, or many control signs that no text has.
     * The name of the file means nothing: a code file may have no extension at all.
     */
    private fun looksBinary(bytes: ByteArray): Boolean {
        if (bytes.any { it == 0.toByte() }) return true
        var odd = 0
        for (b in bytes) {
            val v = b.toInt() and 0xff
            if (v < 0x09 || (v > 0x0d && v < 0x20) || v == 0x7f) odd++
        }
        return bytes.isNotEmpty() && odd * 20 > bytes.size
    }

    /** Folder listing: folders first, then files, by name. */
    suspend fun list(context: Context, deviceId: String, path: String): List<RFile> = with(context, deviceId) { c ->
        c.sftp.ls(path).filter { it.name != "." && it.name != ".." }
            .map { entry(it.path, it.name, it.attributes, c) }
            .sortedWith(compareBy<RFile>({ !it.dir }, { it.name.lowercase() }))
    }

    /** Text for the editor: up to [EDIT_LIMIT] bytes, UTF-8; a binary file is refused. */
    suspend fun readText(context: Context, deviceId: String, path: String): RText = with(context, deviceId) { c ->
        val a = c.sftp.stat(path)
        if (a.type == FileMode.Type.DIRECTORY) throw RemoteError(str(R.string.file_error_is_folder))
        if (a.size > EDIT_LIMIT) throw RemoteError(str(R.string.file_error_too_big, formatSize(a.size)))
        val bytes = c.sftp.open(path, EnumSet.of(OpenMode.READ)).use { f -> f.RemoteFileInputStream(0).use { it.readBytes() } }
        // A binary file is told by its content, not by its name.
        if (looksBinary(bytes)) throw RemoteError(str(R.string.file_error_not_text))
        val text = Charsets.UTF_8.newDecoder().runCatching { decode(java.nio.ByteBuffer.wrap(bytes)).toString() }
            .getOrElse { throw RemoteError(str(R.string.file_error_not_utf8)) }
        RText(path, text, a.size, a.mtime)
    }

    /**
     * Saves [text] over [base].path only if the file still has the size and time it had when opened
     * ([force] skips that check after the owner chose "overwrite"). Written to a temporary file in the same folder
     * with the original permissions, then moved over the original in one step.
     */
    suspend fun saveText(context: Context, deviceId: String, base: RText, text: String, force: Boolean = false): RText = with(context, deviceId) { c ->
        val now = runCatching { c.sftp.stat(base.path) }.getOrNull()
        if (!force && now != null && (now.size != base.size || now.mtime != base.mtime)) throw RemoteConflict(now.size, now.mtime)
        val dir = base.path.substringBeforeLast('/', ".")
        val tmp = "$dir/.${base.path.substringAfterLast('/')}.kidc-${System.currentTimeMillis()}"
        val bytes = text.toByteArray(Charsets.UTF_8)
        c.sftp.open(tmp, EnumSet.of(OpenMode.WRITE, OpenMode.CREAT, OpenMode.EXCL)).use { f -> f.RemoteFileOutputStream(0).use { it.write(bytes) } }
        try {
            now?.let { c.sftp.chmod(tmp, it.mode.permissionsMask) }
            exec(c.client, "mv -f -- ${q(tmp)} ${q(base.path)}")
        } catch (e: Exception) { runCatching { c.sftp.rm(tmp) }; throw e }
        val after = c.sftp.stat(base.path)
        RText(base.path, text, after.size, after.mtime)
    }

    /** Streams a remote file to [out] (download to the phone); [progress] gets bytes copied. */
    suspend fun download(context: Context, deviceId: String, path: String, out: OutputStream, progress: (Long) -> Unit = {}) =
        with(context, deviceId) { c ->
            c.sftp.open(path, EnumSet.of(OpenMode.READ)).use { f -> f.RemoteFileInputStream(0).use { copy(it, out, progress) } }
        }

    /** Uploads [input] as [name] into [dir]; never replaces an existing file (a free name is chosen: name (2).ext). */
    suspend fun upload(context: Context, deviceId: String, dir: String, name: String, input: InputStream, progress: (Long) -> Unit = {}): String =
        with(context, deviceId) { c ->
            val clean = name.replace('/', '_').ifBlank { "file" }
            var target = "$dir/$clean"; var n = 2
            while (runCatching { c.sftp.lstat(target) }.isSuccess) {
                target = "$dir/${numbered(clean, n)}"; n++
            }
            var created = false
            try {
                val f = c.sftp.open(target, EnumSet.of(OpenMode.WRITE, OpenMode.CREAT, OpenMode.EXCL))
                created = true
                f.use { file -> file.RemoteFileOutputStream(0).use { copy(input, it, progress) } }
            } catch (e: Throwable) {
                // A stopped or broken upload must not leave a half-written file on the computer.
                // Only a file this call created itself is removed.
                if (created) runCatching { c.sftp.rm(target) }
                throw e
            }
            target
        }

    suspend fun mkdir(context: Context, deviceId: String, path: String) = with(context, deviceId) { it.sftp.mkdir(path) }

    /** Creates a folder in [parent] with a free name: "photos", then "photos (2)". Returns the full path. */
    suspend fun mkdirFree(context: Context, deviceId: String, parent: String, name: String): String = with(context, deviceId) { c ->
        val clean = name.replace('/', '_').ifBlank { "folder" }
        var free = clean; var n = 2
        fun child(nm: String) = if (parent.endsWith('/')) parent + nm else "$parent/$nm"
        while (runCatching { c.sftp.lstat(child(free)) }.isSuccess) { free = numbered(clean, n); n++ }
        c.sftp.mkdir(child(free))
        child(free)
    }

    /** Owner, group, dates, permissions and link target of one remote item. The link itself is described, not followed. */
    suspend fun info(context: Context, deviceId: String, path: String): RInfo = with(context, deviceId) { c ->
        val a = c.sftp.lstat(path)
        val link = a.type == FileMode.Type.SYMLINK
        val dir = a.type == FileMode.Type.DIRECTORY || (link && runCatching { c.sftp.stat(path).type == FileMode.Type.DIRECTORY }.getOrDefault(false))
        val target = if (link) runCatching { c.sftp.readlink(path) }.getOrNull() else null
        RInfo(
            name = path.substringAfterLast('/').ifEmpty { path },
            path = path,
            dir = dir,
            link = link,
            size = a.size,
            mtime = a.mtime * 1000,
            atime = a.atime * 1000,
            perms = a.mode.permissionsMask,
            owner = resolveId(c.client, "passwd", a.uid),
            group = resolveId(c.client, "group", a.gid),
            linkTarget = target,
        )
    }

    private fun resolveId(client: SSHClient, db: String, id: Int): String {
        if (id < 0) return id.toString()
        val found = runCatching {
            client.startSession().use { s ->
                val cmd = s.exec("getent $db $id | cut -d: -f1")
                val out = cmd.inputStream.use { String(it.readBytes(), Charsets.UTF_8).trim() }
                cmd.join(3, java.util.concurrent.TimeUnit.SECONDS)
                out
            }
        }.getOrNull()
        return found?.takeIf { it.isNotBlank() && '\n' !in it } ?: id.toString()
    }

    private fun numbered(name: String, n: Int): String {
        val dot = name.lastIndexOf('.').takeIf { it > 0 } ?: name.length
        return name.substring(0, dot) + " (" + n + ")" + name.substring(dot)
    }

    /** Rename inside the same folder; refuses to replace an existing name. */
    /** C400: permission bits (rwx for owner, group, others) of a file this app just created; other bits stay as they are. */
    suspend fun chmod(context: Context, deviceId: String, path: String, perms: Int) = with(context, deviceId) { c ->
        c.sftp.chmod(path, perms and 0x1ff)
    }

    suspend fun rename(context: Context, deviceId: String, from: String, to: String) = with(context, deviceId) { c ->
        if (runCatching { c.sftp.lstat(to) }.isSuccess) throw RemoteError(str(R.string.file_error_name_exists))
        c.sftp.rename(from, to)
    }

    /** Deletes a file or an EMPTY folder (no recursive deletion from the phone). */
    suspend fun delete(context: Context, deviceId: String, f: RFile) = with(context, deviceId) { c ->
        if (f.dir && !f.link) {
            if (c.sftp.ls(f.path).any { it.name != "." && it.name != ".." }) throw RemoteError(str(R.string.file_error_folder_not_empty))
            c.sftp.rmdir(f.path)
        } else c.sftp.rm(f.path)
    }

    private fun copy(i: InputStream, o: OutputStream, progress: (Long) -> Unit) {
        val buf = ByteArray(64 * 1024); var total = 0L
        while (true) { val n = i.read(buf); if (n < 0) break; o.write(buf, 0, n); total += n; progress(total) }
        o.flush()
    }

    private fun q(s: String) = "'" + s.replace("'", "'\\''") + "'"

    private fun exec(client: SSHClient, cmd: String) {
        client.startSession().use { s ->
            val c = s.exec(cmd)
            val err = c.errorStream.use { String(it.readBytes(), Charsets.UTF_8) }
            c.join(20, java.util.concurrent.TimeUnit.SECONDS)
            if ((c.exitStatus ?: 1) != 0) throw RemoteError(err.trim().ifBlank { str(R.string.file_error_save_failed) })
        }
    }
}
