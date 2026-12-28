package com.kassentra.idc

import kotlin.math.roundToInt

/** Error from the master engine: the message is English, the app shows its own text by [code]. */
data class EngineError(val code: String, val message: String)

sealed class EngineAnswer<out T> {
    data class Ok<T>(val data: T) : EngineAnswer<T>()
    data class Fail(val error: EngineError) : EngineAnswer<Nothing>()
}

/** Canonical error codes: separators and letter case never change the meaning. */
object RepairErrorCodes {
    fun canonical(code: String?): String =
        code.orEmpty().trim().lowercase().replace('-', '_').replace(' ', '_').ifBlank { "unknown" }
}

/**
 * The contract of the master engine: one line JSON in stdout.
 * {"ok":true,"data":...} or {"ok":false,"error":{"code":"...","message":"..."}}.
 */
object RepairProtocol {
    private const val BAD_RESPONSE = "bad_response"

    fun parseEnvelope(raw: String): EngineAnswer<Any?> {
        val candidates = raw.trim().lineSequence().map { it.trim() }.filter { it.startsWith("{") }.toList()
        for (line in candidates.asReversed()) {
            val parsed = runCatching { RepairJson.parse(line) }.getOrNull() ?: continue
            val map = parsed as? Map<*, *> ?: continue
            val ok = map["ok"] as? Boolean ?: continue
            if (ok) return EngineAnswer.Ok(map["data"])
            val err = map["error"] as? Map<*, *>
            val code = RepairErrorCodes.canonical(map["code"] as? String ?: err?.get("code") as? String)
            val message = err?.get("message") as? String ?: map["message"] as? String ?: ""
            return EngineAnswer.Fail(EngineError(code, message))
        }
        return EngineAnswer.Fail(EngineError(BAD_RESPONSE, raw.take(200)))
    }
}

/** One line of a quick check card: an available update or a line of the log. Shown on the screen only. */
data class QuickDetail(
    val kind: String,
    val name: String = "",
    val from: String = "",
    val to: String = "",
    val security: Boolean = false,
    val text: String = "",
)

data class QuickItem(
    val area: String = "",
    val status: String = "unknown",
    val titleKey: String = "",
    val titleText: String = "",
    val facts: List<Pair<String, String>> = emptyList(),
    val adviceKey: String = "",
    val adviceText: String = "",
    /** Facts with their engine keys and original JSON types; the app formats them in the chosen language. */
    val rawFacts: List<Pair<String, Any?>> = emptyList(),
    val details: List<QuickDetail> = emptyList(),
    /** A command the owner may copy and run; the app never runs it. */
    val command: String = "",
)

data class ReportEntry(
    val title: String = "",
    val text: String = "",
    val status: String = "",
    val facts: List<Pair<String, String>> = emptyList(),
    val advice: String = "",
)

data class PlanStep(
    val id: String,
    val title: String = "",
    val why: String = "",
    val risk: String = "low",
    val changes: List<String> = emptyList(),
    val rollback: String? = null,
    val needs: List<String> = emptyList(),
)

data class RepairPlan(
    val steps: List<PlanStep> = emptyList(),
    val estimated: String = "",
)

data class PhotoRequest(val what: String = "", val why: String = "")

enum class RepairState(val wire: String) {
    Diagnosing("diagnosing"), NeedPhoto("need_photo"), PlanReady("plan_ready"), WaitingConsent("waiting_consent"),
    Fixing("fixing"), Verifying("verifying"), Done("done"), Failed("failed"), RolledBack("rolled_back"),
    Unknown("");

    companion object {
        fun of(value: String?): RepairState =
            entries.firstOrNull { it.wire == value?.trim()?.lowercase() } ?: Unknown
    }
}

data class CaseStatus(
    val caseId: String = "",
    val state: RepairState = RepairState.Unknown,
    val progress: Int? = null,
    val report: List<ReportEntry> = emptyList(),
    val plan: RepairPlan = RepairPlan(),
    val photoRequest: PhotoRequest? = null,
    val result: String? = null,
)

data class CaseSummary(
    val id: String,
    val title: String = "",
    val state: RepairState = RepairState.Unknown,
    val target: String = "",
    val created: Long? = null,
)

data class RepairTarget(val id: String, val name: String = "", val kind: String = "", val reach: String = "", val online: Boolean? = null)

/** One problem of the catalog: what the owner can pick by class, area and level. */
data class CatalogProblem(
    val id: String,
    val cls: String = "",
    val area: String = "",
    val level: String = "",
    val title: String = "",
    val symptoms: List<String> = emptyList(),
    val checks: List<String> = emptyList(),
    val fixes: List<String> = emptyList(),
    val advice: String = "",
    val photo: Boolean = false,
    val os: List<String> = emptyList(),
)

data class SkillInfo(
    val id: String,
    val name: String = "",
    val description: String = "",
    val kind: String = "",
    val area: String = "",
    val status: String = "",
    val version: String = "",
    val system: String = "",
    val rights: List<String> = emptyList(),
    val disabled: Boolean = false,
    val successes: Long? = null,
    val failures: Long? = null,
    val averageSeconds: String? = null,
)

/** One skill in the statistics of memory: successes, failures and the total time of its runs. */
data class SkillStat(
    val id: String,
    val successes: Long = 0,
    val failures: Long = 0,
    val totalMs: Long = 0,
) {
    val runs: Long get() = successes + failures
    val averageSeconds: Double get() = if (runs > 0) totalMs / 1000.0 / runs else 0.0
}

data class MemoryInfo(
    val facts: List<Pair<String, String>> = emptyList(),
    val path: String? = null,
    val cases: Long? = null,
    val experience: Long? = null,
    val size: Long? = null,
    val stats: List<SkillStat> = emptyList(),
)

data class MasterSettings(val model: String = "", val dailyLimit: Int? = null, val lang: String = "")

data class MasterVersion(val version: String = "", val schema: String = "")

/** Reads the answers of the engine into plain models; unknown fields are ignored, missing fields get defaults. */
object RepairParser {
    private fun obj(v: Any?): Map<*, *>? = v as? Map<*, *>

    private fun str(m: Map<*, *>?, vararg keys: String): String {
        if (m == null) return ""
        for (k in keys) {
            val s = m[k] as? String
            if (!s.isNullOrBlank()) return s
        }
        return ""
    }

    private fun anyStr(v: Any?): String = when (v) {
        null -> ""
        is String -> v
        is Number, is Boolean -> v.toString()
        is Map<*, *> -> v.entries.joinToString("\n") { (k, x) -> RepairRules.humanizeKey(k.toString()) + ": " + anyStr(x) }
        is Iterable<*> -> v.joinToString("\n") { anyStr(it) }
        else -> v.toString()
    }

    private fun facts(v: Any?): List<Pair<String, String>> = when (v) {
        is Map<*, *> -> v.entries.map { (k, x) -> RepairRules.humanizeKey(k.toString()) to anyStr(x) }
        is List<*> -> v.mapNotNull { item ->
            val m = obj(item) ?: return@mapNotNull null
            val key = str(m, "key", "name", "label", "title")
            val value = str(m, "value", "text", "detail")
            if (key.isBlank() && value.isBlank()) null else (key.ifBlank { "—" }) to value
        }
        else -> emptyList()
    }

    /** Facts before they are turned into text: the original key and value keep their JSON type. */
    private fun rawFacts(v: Any?): List<Pair<String, Any?>> = when (v) {
        is Map<*, *> -> v.entries.map { (k, x) -> k.toString() to x }
        is List<*> -> v.mapNotNull { item ->
            val m = obj(item) ?: return@mapNotNull null
            val key = str(m, "key", "name", "label", "title")
            if (key.isBlank()) null else key to (m["value"] ?: m["text"] ?: m["detail"])
        }
        else -> emptyList()
    }

    private fun text(v: Any?, vararg keys: String): String {
        val m = obj(v) ?: return anyStr(v)
        val s = str(m, *keys)
        return s.ifBlank { anyStr(v) }
    }

    private fun strings(v: Any?): List<String> = when (v) {
        is List<*> -> v.mapNotNull { item -> anyStr(item).trim().takeIf { it.isNotBlank() } }
        null -> emptyList()
        else -> anyStr(v).trim().takeIf { it.isNotBlank() }?.let { listOf(it) } ?: emptyList()
    }

    private fun details(v: Any?): List<QuickDetail> = (v as? List<*>).orEmpty().take(60).mapNotNull { item ->
        val m = item as? Map<*, *> ?: return@mapNotNull null
        val d = QuickDetail(str(m, "kind"), str(m, "name").take(160), str(m, "from").take(80), str(m, "to").take(80),
            m["security"] == true, str(m, "text").take(300))
        d.takeIf { it.kind == "update" && it.name.isNotBlank() || it.kind == "log" && it.text.isNotBlank() }
    }

    fun quick(data: Any?): List<QuickItem> {
        val list: List<*> = when (data) {
            is List<*> -> data
            is Map<*, *> -> (data["items"] ?: data["report"] ?: data["checks"]) as? List<*> ?: emptyList<Any?>()
            else -> emptyList<Any?>()
        }
        return list.mapNotNull { raw ->
            when (raw) {
                is String -> if (raw.isBlank()) null else QuickItem(titleText = raw)
                is Map<*, *> -> {
                    val area = str(raw, "area", "id", "name")
                    val titleKey = str(raw, "title_key", "titleKey")
                    val titleText = str(raw, "title", "name_text", "summary")
                    val adviceKey = str(raw, "advice_key", "adviceKey")
                    val adviceText = str(raw, "advice", "recommendation")
                    val status = str(raw, "status").lowercase().let { if (it in setOf("ok", "warn", "bad", "unknown")) it else "unknown" }
                    val facts = facts(raw["facts"])
                    val rawFacts = rawFacts(raw["facts"])
                    if (area.isBlank() && titleKey.isBlank() && titleText.isBlank() && facts.isEmpty()) null
                    else QuickItem(area, status, titleKey, titleText, facts, adviceKey, adviceText, rawFacts,
                        details(raw["details"]), str(raw, "command").take(200))
                }
                else -> null
            }
        }
    }

    private fun reportEntry(raw: Any?): ReportEntry? = when (raw) {
        is String -> if (raw.isBlank()) null else ReportEntry(text = raw)
        is Map<*, *> -> {
            val title = str(raw, "title", "name", "area", "label")
            val text = str(raw, "text", "body", "summary", "message", "description")
            val status = str(raw, "status")
            val facts = facts(raw["facts"])
            val advice = str(raw, "advice", "advice_key", "recommendation")
            val known = listOf(title, text, status, advice).any { it.isNotBlank() } || facts.isNotEmpty()
            if (known) ReportEntry(title, text, status, facts, advice)
            else anyStr(raw).takeIf { it.isNotBlank() }?.let { ReportEntry(text = it) }
        }
        else -> null
    }

    private fun planStep(raw: Any?, index: Int): PlanStep? {
        val m = obj(raw) ?: return null
        val id = anyStr(m["id"] ?: m["step_id"]).ifBlank { (index + 1).toString() }
        val title = str(m, "title", "name", "summary")
        val why = str(m, "why", "reason", "description")
        val risk = str(m, "risk").lowercase().let { if (it in setOf("low", "medium", "high")) it else "low" }
        val changes = when (val c = m["changes"]) {
            is List<*> -> c.map { anyStr(it) }.filter { it.isNotBlank() }
            is String -> if (c.isBlank()) emptyList() else listOf(c)
            null -> emptyList()
            else -> listOf(anyStr(c))
        }
        val rollback = when (val r = m["rollback"]) {
            null -> null
            is Boolean -> if (r) null else null
            is String -> r.takeIf { it.isNotBlank() }
            else -> anyStr(r).takeIf { it.isNotBlank() }
        }
        val needs = when (val n = m["needs"]) {
            is List<*> -> n.map { anyStr(it).lowercase() }.filter { it.isNotBlank() }
            is String -> if (n.isBlank()) emptyList() else listOf(n.lowercase())
            else -> emptyList()
        }
        return PlanStep(id, title, why, risk, changes, rollback, needs)
    }

    private fun plan(v: Any?): RepairPlan {
        val m = obj(v) ?: return RepairPlan()
        val stepsRaw = (m["steps"] as? List<*>) ?: emptyList<Any?>()
        val steps = stepsRaw.mapIndexedNotNull { i, raw -> planStep(raw, i) }
        val estimated = when (val e = m["estimated"]) {
            null -> ""
            is Number -> e.toString()
            else -> anyStr(e)
        }
        return RepairPlan(steps, estimated)
    }

    private fun photoRequest(v: Any?): PhotoRequest? {
        val m = obj(v) ?: return null
        val what = str(m, "what", "title", "subject")
        val why = str(m, "why", "reason", "description")
        return if (what.isBlank() && why.isBlank()) null else PhotoRequest(what, why)
    }

    private fun progress(v: Any?): Int? = when (v) {
        is Number -> v.toDouble().roundToInt()
        is String -> v.trim().removeSuffix("%").toDoubleOrNull()?.roundToInt()
        is Map<*, *> -> progress(v["percent"] ?: v["value"])
        else -> null
    }?.coerceIn(0, 100)

    fun caseStatus(data: Any?, fallbackId: String = ""): CaseStatus {
        val m = obj(data) ?: return CaseStatus(caseId = fallbackId)
        val reportRaw = when (val r = m["report"]) {
            is List<*> -> r
            is String -> listOf(r)
            else -> emptyList<Any?>()
        }
        val result = when (val r = m["result"]) {
            null -> null
            is String -> r.takeIf { it.isNotBlank() }
            else -> anyStr(r).takeIf { it.isNotBlank() }
        }
        return CaseStatus(
            caseId = str(m, "case_id", "id").ifBlank { fallbackId },
            state = RepairState.of(str(m, "state", "status")),
            progress = progress(m["progress"]),
            report = reportRaw.mapNotNull { reportEntry(it) },
            plan = plan(m["plan"]),
            photoRequest = photoRequest(m["photo_request"]),
            result = result,
        )
    }

    private fun caseSummary(raw: Any?): CaseSummary? {
        val m = obj(raw) ?: return null
        val id = str(m, "id", "case_id")
        if (id.isBlank()) return null
        val title = str(m, "title", "problem", "text", "summary", "name").ifBlank { str(obj(m["request"]), "text") }
        val target = when (val t = m["target"] ?: m["target_name"] ?: m["machine"] ?: m["device"]) {
            is Map<*, *> -> str(t, "name", "title", "id")
            else -> anyStr(t)
        }
        val time = when (val c = m["created_at"] ?: m["created"] ?: m["updated_at"]) {
            is Number -> c.toLong().let { if (it in 1..99_999_999_999L) it * 1000 else it }
            is String -> null
            else -> null
        }
        return CaseSummary(id, title, RepairState.of(str(m, "state", "status")), target, time)
    }

    fun cases(data: Any?): List<CaseSummary> {
        val list: List<*> = when (data) {
            is List<*> -> data
            is Map<*, *> -> (data["cases"] ?: data["items"]) as? List<*> ?: emptyList<Any?>()
            else -> emptyList<Any?>()
        }
        return list.mapNotNull { caseSummary(it) }
    }

    fun targets(data: Any?): List<RepairTarget> {
        val list: List<*> = when (data) {
            is List<*> -> data
            is Map<*, *> -> (data["targets"] ?: data["items"]) as? List<*> ?: emptyList<Any?>()
            else -> emptyList<Any?>()
        }
        return list.mapNotNull { raw ->
            val m = obj(raw) ?: return@mapNotNull null
            val id = str(m, "id", "name")
            if (id.isBlank()) null else RepairTarget(id, str(m, "name"), str(m, "kind"), str(m, "reach"),
                (m["online"] as? Boolean) ?: (m["online"] as? String)?.lowercase()?.let { it == "true" })
        }
    }

    private fun longOf(v: Any?): Long? = when (v) {
        is Number -> v.toLong()
        is String -> v.trim().toLongOrNull()
        else -> null
    }

    private fun skill(raw: Any?): SkillInfo? {
        val m = obj(raw) ?: return null
        val id = str(m, "id", "skill_id", "name")
        if (id.isBlank()) return null
        val stats = obj(m["stats"])
        val explicit = str(m, "status", "state")
        val enabledFlag = m["enabled"] as? Boolean
        val approved = m["approved"] as? Boolean
        // The engine sends built-in library skills without a status (only disabled/failures), and a draft from
        // experience with approved=false. Only a draft from "skills drafts" is a draft; a built-in skill is ready.
        val status = explicit.ifBlank {
            when {
                m["disabled"] == true || enabledFlag == false -> "disabled"
                approved == false -> "draft"
                approved == true || enabledFlag == true -> "enabled"
                id.startsWith("draft_") -> "draft"
                else -> "ready"
            }
        }
        val disabled = (m["disabled"] as? Boolean) ?: (enabledFlag == false) || status.lowercase() == "disabled"
        return SkillInfo(
            id = id,
            name = str(m, "name", "title"),
            description = str(m, "description", "desc", "summary"),
            kind = str(m, "kind", "type"),
            area = str(m, "area"),
            status = status,
            version = str(m, "version"),
            system = str(m, "system", "os"),
            rights = strings(m["rights"]),
            disabled = disabled,
            successes = longOf(stats?.get("successes") ?: stats?.get("success") ?: stats?.get("ok") ?: m["successes"] ?: m["success"]),
            failures = longOf(stats?.get("failures") ?: stats?.get("failure") ?: stats?.get("fail") ?: m["failures"] ?: m["fail"]),
            averageSeconds = (stats?.get("average_time") ?: stats?.get("avg_time") ?: stats?.get("average_seconds") ?: stats?.get("avg_sec"))?.let { anyStr(it) }?.takeIf { it.isNotBlank() },
        )
    }

    fun skills(data: Any?): List<SkillInfo> {
        val list: List<*> = when (data) {
            is List<*> -> data
            is Map<*, *> -> (data["skills"] ?: data["items"]) as? List<*> ?: emptyList<Any?>()
            else -> emptyList<Any?>()
        }
        return list.mapNotNull { skill(it) }
    }

    /** Problems of the catalog: [{id, class, area, level, title, symptoms, checks, fixes, photo, os}] */
    fun catalog(data: Any?): List<CatalogProblem> {
        val list: List<*> = when (data) {
            is List<*> -> data
            is Map<*, *> -> (data["problems"] ?: data["items"]) as? List<*> ?: emptyList<Any?>()
            else -> emptyList<Any?>()
        }
        return list.mapNotNull { raw ->
            val m = obj(raw) ?: return@mapNotNull null
            val id = str(m, "id")
            if (id.isBlank()) null else CatalogProblem(
                id = id,
                cls = str(m, "class", "cls"),
                area = str(m, "area"),
                level = str(m, "level"),
                title = str(m, "title"),
                symptoms = strings(m["symptoms"]),
                checks = strings(m["checks"]),
                fixes = strings(m["fixes"]),
                advice = str(m, "advice"),
                photo = (m["photo"] as? Boolean) ?: ((m["photo"] as? String)?.lowercase() == "true"),
                os = strings(m["os"]),
            )
        }
    }

    /** Notes written to finished cases ("memory notes"): what was seen and what helped. */
    fun notes(data: Any?): List<ExperienceNote> = ((data as? List<*>) ?: emptyList<Any?>()).mapNotNull { raw ->
        val o = obj(raw) ?: return@mapNotNull null
        val note = str(o, "note")
        if (note.isBlank()) return@mapNotNull null
        ExperienceNote(id = str(o, "id"), kind = str(o, "kind"), success = o["success"] == true,
            symptoms = strings(o["symptoms"]), note = note.take(600))
    }

    fun memory(data: Any?): MemoryInfo {
        val m = obj(data)
        val path = str(m, "path", "file")
        val facts = if (m == null) emptyList() else m.entries.mapNotNull { (k, v) ->
            val key = k.toString()
            if (key in setOf("path", "file", "ok")) null else RepairRules.humanizeKey(key) to anyStr(v)
        }
        val statsRaw = when (val raw = m?.get("skills") ?: m?.get("stats")) {
            is List<*> -> raw
            else -> emptyList<Any?>()
        }
        val stats = statsRaw.mapNotNull { raw ->
            val o = obj(raw) ?: return@mapNotNull null
            val id = str(o, "id", "skill", "skill_id")
            if (id.isBlank()) return@mapNotNull null
            SkillStat(
                id = id,
                successes = longOf(o["successes"] ?: o["success"] ?: o["ok"]) ?: 0L,
                failures = longOf(o["failures"] ?: o["failure"] ?: o["fail"]) ?: 0L,
                totalMs = longOf(o["total_ms"] ?: o["totalMs"] ?: o["time_ms"]) ?: 0L,
            )
        }
        return MemoryInfo(
            facts = facts,
            path = path.takeIf { it.isNotBlank() },
            cases = longOf(m?.get("cases")),
            experience = longOf(m?.get("experience")),
            size = longOf(m?.get("size") ?: m?.get("bytes") ?: m?.get("memory_bytes")),
            stats = stats,
        )
    }

    fun settings(data: Any?): MasterSettings {
        val m = obj(data) ?: return MasterSettings()
        return MasterSettings(
            model = str(m, "model"),
            dailyLimit = longOf(m["daily_limit"] ?: m["dailyLimit"] ?: m["limit"] ?: m["calls_per_day"])?.toInt(),
            lang = str(m, "lang", "language"),
        )
    }

    fun version(data: Any?): MasterVersion {
        val m = obj(data)
        if (m == null) return MasterVersion(anyStr(data))
        return MasterVersion(str(m, "version").ifBlank { anyStr(data) }, str(m, "schema"))
    }

    /** A text for any simple answer: a path of the exported memory or a short note. */
    fun text(data: Any?): String = anyStr(data)
}

/** Rules of the case flow, consent and photos; pure Kotlin for JVM tests. */
object RepairRules {
    const val MAX_PHOTO_BYTES = 8 * 1024 * 1024
    const val MAX_PHOTO_EDGE = 2048

    fun isRunning(state: RepairState): Boolean = state in setOf(
        RepairState.Diagnosing, RepairState.NeedPhoto, RepairState.Fixing, RepairState.Verifying,
    )

    fun shouldPoll(state: RepairState): Boolean = isRunning(state)

    fun canStop(state: RepairState): Boolean = state in setOf(
        RepairState.Diagnosing, RepairState.NeedPhoto, RepairState.PlanReady, RepairState.WaitingConsent,
        RepairState.Fixing, RepairState.Verifying,
    )

    fun canRollback(state: RepairState): Boolean = state == RepairState.Done || state == RepairState.Failed

    fun canConsent(state: RepairState): Boolean = state == RepairState.PlanReady || state == RepairState.WaitingConsent

    fun hasRollback(step: PlanStep): Boolean = !step.rollback.isNullOrBlank()

    /** A step can be done only when at least one step is chosen and every step without rollback has its own consent. */
    fun consentAllowed(selected: Set<String>, steps: List<PlanStep>, noRollbackOk: Boolean): Boolean {
        if (selected.isEmpty()) return false
        val byId = steps.associateBy { it.id }
        if (selected.any { it !in byId }) return false
        return selected.all { id -> val step = byId.getValue(id); hasRollback(step) || noRollbackOk }
    }

    fun stepsWithoutRollback(steps: List<PlanStep>): List<PlanStep> = steps.filter { !hasRollback(it) }

    fun photoFits(bytes: Int): Boolean = bytes in 1..MAX_PHOTO_BYTES

    /** Size of the scaled picture: the long edge does not exceed [maxEdge], the sides keep their ratio. */
    fun scaledSize(width: Int, height: Int, maxEdge: Int = MAX_PHOTO_EDGE): Pair<Int, Int> {
        if (width <= 0 || height <= 0) return 0 to 0
        val long = maxOf(width, height)
        if (long <= maxEdge) return width to height
        val ratio = maxEdge.toDouble() / long
        return maxOf(1, (width * ratio).roundToInt()) to maxOf(1, (height * ratio).roundToInt())
    }

    /** Classes, areas and levels of the problem catalog. */
    val CATALOG_CLASSES = listOf("pc", "android", "wireless", "peripheral")
    val CATALOG_AREAS = listOf("hardware", "software")
    val CATALOG_LEVELS = listOf("simple", "medium", "complex")

    /** The catalog class suggested by the machine: Android devices get their own class, everything else is a computer. */
    fun catalogClass(os: String): String = if (os.contains("android", ignoreCase = true)) "android" else "pc"

    /** The kind of the engine target by the text of the system: the same rule as for `targets add`. */
    fun targetKind(os: String): String = when {
        os.contains("android", ignoreCase = true) -> "android"
        os.contains("steam", ignoreCase = true) -> "steamos"
        os.contains("win", ignoreCase = true) -> "windows"
        else -> "linux"
    }

    /** The platform of skills for a target kind: servers and SteamOS use the checks of Linux. */
    fun platformKind(kind: String): String = when (kind.trim().lowercase()) {
        "android" -> "android"
        "windows" -> "windows"
        else -> "linux"
    }

    /** Problems that fit the words of the search: every word is found in the title, symptoms or id. */
    fun filterCatalog(items: List<CatalogProblem>, query: String): List<CatalogProblem> {
        val words = query.trim().lowercase().split(Regex("\\s+")).filter { it.isNotBlank() }
        if (words.isEmpty()) return items
        return items.filter { p ->
            val hay = (p.title + " " + p.symptoms.joinToString(" ") + " " + p.id + " " + p.advice).lowercase()
            words.all { it in hay }
        }
    }

    /** Skills that fit the words of the search: every word is found in the name, id, area or description. */
    fun filterSkills(items: List<SkillInfo>, query: String): List<SkillInfo> {
        val words = query.trim().lowercase().split(Regex("\\s+")).filter { it.isNotBlank() }
        if (words.isEmpty()) return items
        return items.filter { s ->
            val hay = (s.name + " " + s.id + " " + s.area + " " + s.description).lowercase()
            words.all { it in hay }
        }
    }

    /** Checks of the chosen problems and the hand-picked ones together, without repeats, in order. */
    fun catalogChecks(problems: List<CatalogProblem>, manual: List<String> = emptyList()): List<String> {
        val out = LinkedHashSet<String>()
        problems.forEach { p -> p.checks.forEach { if (it.isNotBlank()) out += it } }
        manual.forEach { if (it.isNotBlank()) out += it }
        return out.toList()
    }

    /** Checks run on the machine in the background: any chosen check takes time. */
    fun checksTakeTime(checks: List<String>): Boolean = checks.isNotEmpty()

    /** Skills that can be picked by hand: reading skills of the platform that are not disabled. */
    fun manualChecks(skills: List<SkillInfo>, platform: String): List<SkillInfo> =
        skills.filter { s ->
            !s.disabled && s.kind.trim().lowercase() == platform &&
                s.rights.none { it.trim().lowercase() == "change" }
        }.distinctBy { it.id }

    /** Every area the engine can send in a quick report (probes of Linux, Windows and Android). */
    val QUICK_AREAS = listOf(
        "version", "boot", "drivers", "services", "disk", "smart", "space", "memory", "temperature", "load",
        "usb", "gpu", "wifi", "network", "bluetooth", "audio", "updates", "battery", "power", "startup",
        "display", "quarantine", "screen", "ports", "label", "led",
    )

    /** Numbers that only mean something when they are not zero, and doubles of the "boots" line. */
    private val QUIET_FACTS = setOf("no_framebuffer", "unclean_ends", "suspect_hangs", "boots_unknown", "errors")
    private val HIDDEN_FACTS = setOf("boots_checked")

    fun visibleFacts(facts: List<Pair<String, Any?>>): List<Pair<String, Any?>> = facts.filter { (k, v) ->
        k !in HIDDEN_FACTS && !(k in QUIET_FACTS && (v as? Number)?.toDouble() == 0.0)
    }

    /** The one number a closed card shows for its area. */
    fun headlineFact(area: String, facts: List<Pair<String, Any?>>): Pair<String, Any?>? {
        val keys = when (area) {
            "updates" -> listOf("updates")
            "boot" -> listOf("suspect_hangs", "errors")
            "wifi" -> listOf("rssi", "signal_pct")
            "space" -> listOf("used_pct")
            "memory" -> listOf("free_pct")
            "temperature" -> listOf("temp_c", "severity")
            "load" -> listOf("cpu_pct", "load_1m")
            "battery" -> listOf("charge_pct")
            "network" -> listOf("links_up")
            "disk" -> listOf("unhealthy")
            else -> emptyList()
        }
        val shown = visibleFacts(facts)
        return keys.firstNotNullOfOrNull { k -> shown.firstOrNull { it.first == k } }
    }

    /** The known area of a quick report from its area or title_key; null when the engine sent something new. */
    fun quickArea(area: String, titleKey: String): String? {
        for (value in listOf(area, titleKey)) {
            val key = value.trim().lowercase().removePrefix("repair_")
            if (key in QUICK_AREAS) return key
        }
        return null
    }

    data class AdviceKey(val area: String, val status: String)

    /** "repair_boot_ok" -> (boot, ok); null for an unknown or malformed key. */
    fun adviceKeyParts(key: String): AdviceKey? {
        val body = key.trim().lowercase().removePrefix("repair_")
        for (status in listOf("unknown", "warn", "bad", "ok")) {
            val suffix = "_" + status
            if (body.endsWith(suffix)) {
                val area = body.removeSuffix(suffix)
                if (area in QUICK_AREAS) return AdviceKey(area, status)
            }
        }
        return null
    }

    /** Engine key of a fact: "firmware_s", "Firmware s" and "firmware.s" become the same key. */
    fun normalizeFactKey(key: String): String =
        key.trim().lowercase().replace(Regex("[\\s.\\-]+"), "_").trim('_')

    /** A readable name of a skill: the name of the engine or a humanized id when there is none. */
    fun skillName(id: String, name: String): String {
        val clean = name.trim()
        if (clean.isNotBlank() && clean != id) return clean
        return humanizeKey(id.removePrefix("draft_"))
    }

    /** Separators of an engine key become spaces; the first letter is upper case for a title. */
    fun humanizeKey(key: String): String {
        val words = key.trim().replace('_', ' ').replace('.', ' ').replace('-', ' ').split(Regex("\\s+")).filter { it.isNotBlank() }
        if (words.isEmpty()) return ""
        return words.joinToString(" ") { it }.replaceFirstChar { it.uppercaseChar() }
    }
}

/** Install and update rules of the assistant engine: machine choice, version order and the answer of the server. */
object RepairInstallRules {
    /** Machines on which the Python engine runs: Linux, SteamOS and servers, not Windows or Android. */
    fun isServerMachine(os: String): Boolean {
        val s = os.trim().lowercase()
        if (s.isBlank()) return false
        if (listOf("windows", "android", "ios", "ipados", "macos", "mac os", "osx").any { s.contains(it) }) return false
        return listOf(
            "linux", "steam", "server", "сервер", "debian", "ubuntu", "fedora", "arch", "manjaro",
            "mint", "suse", "centos", "rhel", "armbian", "bazzite", "cachyos", "rocky", "alma",
        ).any { s.contains(it) }
    }

    fun serverMachines(devices: List<Device>): List<Device> = devices.filter { isServerMachine(it.os) }

    /** The chosen machine: the first online one, otherwise the first in the list. */
    fun defaultMachine(machines: List<Device>, onlineIds: Set<String> = emptySet()): Device? =
        machines.firstOrNull { it.id in onlineIds } ?: machines.firstOrNull()

    private fun versionParts(version: String): List<Int> =
        Regex("\\d+").findAll(version.trim().removePrefix("v").removePrefix("V"))
            .mapNotNull { it.value.toIntOrNull() }.toList()

    /** Numeric order of dotted versions: 1.0.10 is newer than 1.0.2. Empty parts count as zero. */
    fun compareVersions(a: String, b: String): Int {
        val x = versionParts(a)
        val y = versionParts(b)
        for (i in 0 until maxOf(x.size, y.size)) {
            val left = x.getOrElse(i) { 0 }
            val right = y.getOrElse(i) { 0 }
            if (left != right) return left.compareTo(right)
        }
        return 0
    }

    /** The installed engine is older than the one inside the APK, so the update button is shown. */
    fun needsUpdate(installed: String?, bundled: String?): Boolean {
        if (installed.isNullOrBlank() || bundled.isNullOrBlank()) return false
        return compareVersions(installed, bundled) < 0
    }

    /** Reads the answer of `kassentra-repair version` as the engine envelope and a version. */
    fun parseVersionAnswer(raw: String): EngineAnswer<MasterVersion> =
        when (val envelope = RepairProtocol.parseEnvelope(raw)) {
            is EngineAnswer.Ok<*> -> {
                val version = RepairParser.version(envelope.data)
                if (version.version.isBlank())
                    EngineAnswer.Fail(EngineError("bad_response", raw.trim().take(200)))
                else EngineAnswer.Ok(version)
            }
            is EngineAnswer.Fail -> envelope
        }
}

/** What has to be linked again after the settings and the machine list were restored without the keys. */
data class RestoreDevice(val id: String, val name: String, val keyId: String?, val paired: Boolean)

object RestoreRules {
    const val DEFAULT_KEY_ID = "app-default"

    fun missingKeyDevices(devices: List<RestoreDevice>, availableKeys: Set<String>): List<RestoreDevice> =
        devices.filter { it.paired && (it.keyId ?: DEFAULT_KEY_ID) !in availableKeys }

    fun serversToRelink(backupOrigins: List<String>, linkedOrigins: Set<String>): List<String> =
        backupOrigins.filter { it.isNotBlank() && it !in linkedOrigins }.distinct()
}

/** A short note to a finished case, kept in the assistant's memory on the server. */
data class ExperienceNote(val id: String, val kind: String, val success: Boolean, val symptoms: List<String>, val note: String)
