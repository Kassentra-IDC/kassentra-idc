package com.kassentra.idc

import android.content.Context
import com.kassentra.idc.core.design.R
import kotlinx.coroutines.CancellationException

/** Failure of the master engine: [code] is translated by the app, [message] is the English text of the engine. */
class RepairFailure(val code: String, message: String) : Exception(message)

/** Calls of the master engine on the server machine through the existing SSH channel (ShellChannel). */
object RepairEngine {
    private const val BIN = "\$HOME/.local/bin/kassentra-repair"
    private const val NOT_INSTALLED = "{\"ok\":false,\"error\":{\"code\":\"not_installed\",\"message\":\"kassentra-repair is not installed\"}}"

    private fun q(s: String) = "'" + s.replace("'", "'\\''") + "'"

    /** The command is started only when the binary exists; otherwise the engine-style JSON error comes back. */
    private fun script(args: List<String>): String =
        "if [ -x \"" + BIN + "\" ]; then exec \"" + BIN + "\" " + args.joinToString(" ") { q(it) } +
            "; else printf '%s\\n' " + q(NOT_INSTALLED) + "; fi"

    private const val PYTHON_OLD_JSON = "{\"ok\":false,\"error\":{\"code\":\"python_old\",\"message\":\"Python 3.11 or newer is required\"}}"
    private const val NO_SPACE_JSON = "{\"ok\":false,\"error\":{\"code\":\"no_space\",\"message\":\"Not enough free space\"}}"
    private const val INSTALL_FAILED_JSON = "{\"ok\":false,\"error\":{\"code\":\"install_failed\",\"message\":\"Installation failed\"}}"

    /** Installs the bundled archive into the home folder of the server without sudo and prints the version JSON. */
    private fun installScript(): String = listOf(
        "if ! command -v python3 >/dev/null 2>&1 || ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' >/dev/null 2>&1; then",
        "  printf '%s\\n' " + q(PYTHON_OLD_JSON),
        "  exit 0",
        "fi",
        "avail=\$(df -Pk \"\$HOME\" 2>/dev/null | awk 'NR==2 {print \$4}')",
        "if [ -n \"\$avail\" ] && [ \"\$avail\" -lt 2048 ] 2>/dev/null; then",
        "  printf '%s\\n' " + q(NO_SPACE_JSON),
        "  exit 0",
        "fi",
        "d=\"\$HOME/.cache/kassentra-repair-src\"",
        "log=\"\$HOME/.cache/kassentra-repair-install.log\"",
        "mkdir -p \"\$HOME/.cache\" 2>/dev/null || true",
        "rm -rf \"\$d\" \"\$log\" 2>/dev/null || true",
        "fail() {",
        "  if grep -qiE 'no space left|disk quota|not enough space' \"\$log\" 2>/dev/null; then",
        "    printf '%s\\n' " + q(NO_SPACE_JSON),
        "  else",
        "    printf '%s\\n' " + q(INSTALL_FAILED_JSON),
        "  fi",
        "  rm -rf \"\$d\" \"\$log\" 2>/dev/null || true",
        "  exit 0",
        "}",
        "mkdir -p \"\$d\" 2>\"\$log\" || fail",
        "base64 -d | tar xzf - -C \"\$d\" 2>>\"\$log\" || fail",
        "sh \"\$d/repair/install.sh\" >>\"\$log\" 2>&1 || fail",
        "if [ ! -x \"\$HOME/.local/bin/kassentra-repair\" ]; then",
        "  printf '%s\\n' 'no launcher' >>\"\$log\"",
        "  fail",
        "fi",
        "\"\$HOME/.local/bin/kassentra-repair\" version",
        "rc=\$?",
        "rm -rf \"\$d\" \"\$log\" 2>/dev/null || true",
        "exit \$rc",
    ).joinToString("\n")

    /** Version of the engine inside this APK (assets/repair_version.txt). */
    fun bundledVersion(context: Context): String =
        runCatching { context.assets.open("repair_version.txt").bufferedReader().use { it.readText().trim() } }
            .getOrNull().orEmpty()

    /** The packed engine inside this APK (assets/repair.tar.gz). */
    fun bundledArchive(context: Context): ByteArray =
        context.assets.open("repair.tar.gz").use { it.readBytes() }

    /** Installs the bundled engine on [serverId] into the home folder (no sudo) and returns the reported version. */
    suspend fun install(context: Context, serverId: String, archive: ByteArray, timeoutSec: Long = 120): MasterVersion {
        val input = java.util.Base64.getEncoder().encodeToString(archive).toByteArray(Charsets.US_ASCII)
        val out = try {
            ShellChannel.run(context, serverId, installScript(), max = 256 * 1024, input = input, timeoutSec = timeoutSec)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            throw RepairFailure("offline", e.message.orEmpty())
        }
        return when (val answer = RepairInstallRules.parseVersionAnswer(out)) {
            is EngineAnswer.Ok<*> -> answer.data as MasterVersion
            is EngineAnswer.Fail -> throw RepairFailure(answer.error.code, answer.error.message)
        }
    }

    private suspend fun callRaw(context: Context, serverId: String, args: List<String>, rawInput: ByteArray? = null,
                                timeoutSec: Long = 20): Any? {
        val out = try {
            ShellChannel.run(context, serverId, script(args), max = 1024 * 1024, input = rawInput, timeoutSec = timeoutSec)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            val msg = e.message.orEmpty()
            val code = if (msg.contains("No such file", true) || msg.contains("not found", true)) "not_installed" else "offline"
            throw RepairFailure(code, msg)
        }
        return when (val answer = RepairProtocol.parseEnvelope(out)) {
            is EngineAnswer.Ok<*> -> answer.data
            is EngineAnswer.Fail -> throw RepairFailure(answer.error.code, answer.error.message)
        }
    }

    private suspend fun call(context: Context, serverId: String, args: List<String>, input: Any? = null,
                             timeoutSec: Long = 20): Any? =
        callRaw(context, serverId, args, input?.let { RepairJson.stringify(it).toByteArray(Charsets.UTF_8) }, timeoutSec)

    suspend fun version(context: Context, serverId: String): MasterVersion =
        RepairParser.version(call(context, serverId, listOf("version")))

    suspend fun targets(context: Context, serverId: String): List<RepairTarget> =
        RepairParser.targets(call(context, serverId, listOf("targets")))

    /** The target of the engine for a machine of the app: the same id or name if it is known, otherwise it is added. */
    suspend fun targetFor(context: Context, serverId: String, device: Device): String {
        val known = runCatching { targets(context, serverId) }.getOrDefault(emptyList())
        known.firstOrNull { it.id == device.id || it.name.equals(device.name, ignoreCase = true) }?.let { return it.id }
        known.firstOrNull {
            (device.lanHost.isNotBlank() && it.name.equals(device.lanHost, ignoreCase = true)) ||
                (device.tailscaleHost.isNotBlank() && it.name.equals(device.tailscaleHost, ignoreCase = true))
        }?.let { return it.id }
        val kind = RepairRules.targetKind(device.os)
        val added = runCatching {
            call(context, serverId, listOf("targets", "add"), mapOf(
                "id" to device.id, "name" to device.name, "kind" to kind, "reach" to "ssh",
                "host" to device.lanHost.ifBlank { device.tailscaleHost }, "user" to device.user, "port" to device.port,
            ))
        }.getOrNull()
        val addedId = ((added as? Map<*, *>)?.get("id") as? String)?.takeIf { it.isNotBlank() }
        return addedId ?: device.id
    }

    suspend fun quick(context: Context, serverId: String, target: String): List<QuickItem> =
        RepairParser.quick(call(context, serverId, listOf("quick", "--target", target)))

    /** Problems of the catalog, filtered by class, area and level; the texts come in [lang]. */
    suspend fun catalogList(context: Context, serverId: String, cls: String?, area: String?, level: String?, lang: String): List<CatalogProblem> {
        val args = mutableListOf("catalog", "list")
        if (!cls.isNullOrBlank()) { args += "--class"; args += cls }
        if (!area.isNullOrBlank()) { args += "--area"; args += area }
        if (!level.isNullOrBlank()) { args += "--level"; args += level }
        if (lang.isNotBlank()) { args += "--lang"; args += lang }
        return RepairParser.catalog(call(context, serverId, args))
    }

    /** Problems that fit the words of the owner, found by the engine (words or the model). */
    suspend fun catalogSearch(context: Context, serverId: String, text: String, lang: String): List<CatalogProblem> =
        RepairParser.catalog(call(context, serverId, listOf("catalog", "search"), mapOf("text" to text, "lang" to lang)))

    /** The kind of a target of the engine (linux, steamos, windows, android, server). */
    suspend fun targetKind(context: Context, serverId: String, targetId: String): String =
        runCatching { targets(context, serverId).firstOrNull { it.id == targetId }?.kind }.getOrNull().orEmpty()

    /** A new case: a complaint in words, chosen problems of the catalog, hand-picked checks, or all together. */
    suspend fun caseNew(context: Context, serverId: String, target: String, text: String, lang: String,
                        problems: List<String> = emptyList(), checks: List<String> = emptyList()): String {
        val input = mutableMapOf<String, Any>("lang" to lang)
        if (text.isNotBlank()) input["text"] = text
        if (problems.isNotEmpty()) input["problems"] = problems
        if (checks.isNotEmpty()) input["checks"] = checks
        val data = call(context, serverId, listOf("case", "new", "--target", target), input)
        val map = data as? Map<*, *>
        val id = (map?.get("case_id") as? String)?.takeIf { it.isNotBlank() }
            ?: (map?.get("id") as? String)?.takeIf { it.isNotBlank() }
            ?: (data as? String)?.trim()?.takeIf { it.isNotBlank() }
        return id ?: throw RepairFailure("bad_response", "case new returned no case_id")
    }

    suspend fun caseRun(context: Context, serverId: String, caseId: String) {
        call(context, serverId, listOf("case", "run", caseId))
    }

    suspend fun caseStatus(context: Context, serverId: String, caseId: String): CaseStatus =
        RepairParser.caseStatus(call(context, serverId, listOf("case", "status", caseId)), caseId)

    suspend fun casePhoto(context: Context, serverId: String, caseId: String, name: String, mime: String, base64: String, model: String) {
        call(context, serverId, listOf("case", "photo", caseId), mapOf("name" to name, "mime" to mime, "base64" to base64, "model" to model), timeoutSec = 35)
    }

    suspend fun caseConsent(context: Context, serverId: String, caseId: String, steps: List<String>, noRollbackOk: Boolean) {
        call(context, serverId, listOf("case", "consent", caseId), mapOf("steps" to steps, "no_rollback_ok" to noRollbackOk))
    }

    suspend fun caseCancel(context: Context, serverId: String, caseId: String) {
        call(context, serverId, listOf("case", "cancel", caseId))
    }

    suspend fun caseRollback(context: Context, serverId: String, caseId: String) {
        call(context, serverId, listOf("case", "rollback", caseId), timeoutSec = 30)
    }

    suspend fun caseList(context: Context, serverId: String): List<CaseSummary> =
        RepairParser.cases(call(context, serverId, listOf("case", "list")))

    suspend fun caseDelete(context: Context, serverId: String, caseId: String) {
        call(context, serverId, listOf("case", "delete", caseId))
    }

    suspend fun skillsList(context: Context, serverId: String, lang: String = ""): List<SkillInfo> {
        val args = mutableListOf("skills", "list")
        if (lang.isNotBlank()) { args += "--lang"; args += lang }
        return RepairParser.skills(call(context, serverId, args))
    }

    suspend fun skillsDrafts(context: Context, serverId: String): List<SkillInfo> =
        RepairParser.skills(call(context, serverId, listOf("skills", "drafts")))

    suspend fun skillApprove(context: Context, serverId: String, id: String) {
        call(context, serverId, listOf("skills", "approve", id))
    }

    suspend fun skillDisable(context: Context, serverId: String, id: String) {
        call(context, serverId, listOf("skills", "disable", id))
    }

    suspend fun memoryStats(context: Context, serverId: String): MemoryInfo =
        RepairParser.memory(call(context, serverId, listOf("memory", "stats")))

    suspend fun memoryNotes(context: Context, serverId: String): List<ExperienceNote> =
        RepairParser.notes(call(context, serverId, listOf("memory", "notes")))

    suspend fun memoryExport(context: Context, serverId: String): String {
        val data = call(context, serverId, listOf("memory", "export"), timeoutSec = 30)
        val map = data as? Map<*, *>
        return (map?.get("path") as? String)?.takeIf { it.isNotBlank() }
            ?: RepairParser.memory(data).path
            ?: RepairParser.text(data)
    }

    suspend fun memoryImport(context: Context, serverId: String, json: String) {
        callRaw(context, serverId, listOf("memory", "import"), json.toByteArray(Charsets.UTF_8), timeoutSec = 30)
    }

    suspend fun memoryForget(context: Context, serverId: String) {
        call(context, serverId, listOf("memory", "forget"), mapOf("confirm" to "FORGET"))
    }

    suspend fun settingsGet(context: Context, serverId: String): MasterSettings =
        RepairParser.settings(call(context, serverId, listOf("settings", "get")))

    suspend fun settingsSet(context: Context, serverId: String, model: String, dailyLimit: Int, lang: String) {
        call(context, serverId, listOf("settings", "set"), mapOf("model" to model, "daily_limit" to dailyLimit, "lang" to lang))
    }

    /** The first machine with the master command; the chosen server is tried first, then the current machine. */
    data class Lookup(val id: String?, val name: String?, val version: MasterVersion?, val error: String?)

    suspend fun findServer(context: Context, devices: List<Device>, preferred: String?, current: String?): Lookup {
        if (devices.isEmpty()) return Lookup(null, null, null, "not_installed")
        val ordered = LinkedHashSet<String>()
        preferred?.let { ordered += it }
        current?.let { ordered += it }
        devices.forEach { ordered += it.id }
        var lastError: String? = null
        for (id in ordered) {
            val dev = devices.firstOrNull { it.id == id } ?: continue
            try {
                val v = version(context, dev.id)
                return Lookup(dev.id, dev.name, v, null)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                val code = if (e is RepairFailure) RepairErrorCodes.canonical(e.code) else "offline"
                if (code == "not_installed") lastError = "not_installed" else if (lastError == null) lastError = code
            }
        }
        return Lookup(null, null, null, lastError ?: "offline")
    }

    /** The user-facing text of a failure: the engine sends English, the app translates by code. */
    fun errorTextCode(raw: String): String {
        val code = RepairErrorCodes.canonical(raw)
        val res = when (code) {
            "not_installed" -> R.string.mach_master_error_not_installed
            "not_found", "case_not_found", "target_not_found", "skill_not_found", "draft_not_found" -> R.string.mach_master_error_not_found
            "bad_request", "invalid_input", "invalid_request", "bad_arguments" -> R.string.mach_master_error_bad_request
            "policy_denied", "forbidden", "denied" -> R.string.mach_master_error_policy_denied
            "permission_denied", "permission" -> R.string.mach_master_error_permission_denied
            "busy", "already_running", "timeout", "timed_out" -> R.string.mach_master_error_busy
            "invalid_state", "wrong_state", "state_conflict", "not_ready" -> R.string.mach_master_error_invalid_state
            "unsupported", "not_supported", "invalid_problem", "invalid_check", "wrong_platform", "wrong_os" -> R.string.mach_master_error_unsupported
            "photo_too_large", "too_large" -> R.string.mach_master_error_photo_too_large
            "offline", "connection", "ssh", "network" -> R.string.mach_master_error_offline
            "python_old" -> R.string.mach_master_install_error_python_old
            "no_space" -> R.string.mach_master_install_error_no_space
            "internal", "engine_error", "server_error" -> R.string.mach_master_error_internal
            else -> return L10n.str(R.string.mach_master_error_unknown, code)
        }
        return L10n.str(res)
    }

    fun errorText(e: Throwable): String =
        if (e is RepairFailure) errorTextCode(e.code) else L10n.str(R.string.mach_master_error_offline)

    fun errorCode(e: Throwable): String = if (e is RepairFailure) RepairErrorCodes.canonical(e.code) else "offline"
}
