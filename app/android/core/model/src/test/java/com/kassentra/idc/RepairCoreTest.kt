package com.kassentra.idc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The master protocol, case states, consent rules, photos and restore rules without Android. */
class RepairCoreTest {
    @Test fun envelopeReadsSuccessAndError() {
        val ok = RepairProtocol.parseEnvelope("{\"ok\":true,\"data\":{\"version\":\"1.2\",\"schema\":\"1\"}}\n")
        assertTrue(ok is EngineAnswer.Ok<*>)
        assertEquals("1.2", RepairParser.version((ok as EngineAnswer.Ok<*>).data).version)
        val fail = RepairProtocol.parseEnvelope("{\"ok\":false,\"error\":{\"code\":\"target-not-found\",\"message\":\"No target\"}}")
        assertTrue(fail is EngineAnswer.Fail)
        assertEquals("target_not_found", (fail as EngineAnswer.Fail).error.code)
        assertEquals("No target", fail.error.message)
        val bad = RepairProtocol.parseEnvelope("not json at all")
        assertTrue(bad is EngineAnswer.Fail)
        assertEquals("bad_response", (bad as EngineAnswer.Fail).error.code)
    }

    @Test fun envelopeSkipsNoiseBeforeTheAnswer() {
        val answer = RepairProtocol.parseEnvelope("warning: something\n{\"ok\":true,\"data\":[1,2]}")
        assertTrue(answer is EngineAnswer.Ok)
        assertEquals(listOf(1L, 2L), (answer as EngineAnswer.Ok<*>).data)
    }

    @Test fun quickReportKeepsFactsAndStatus() {
        val items = RepairParser.quick(listOf(
            mapOf("area" to "disk", "status" to "warn", "title_key" to "disk_space",
                "facts" to mapOf("free_gb" to 3, "total_gb" to 100), "advice_key" to "free_space"),
            mapOf("area" to "memory", "status" to "weird"),
            "plain text",
        ))
        assertEquals(3, items.size)
        assertEquals("disk", items[0].area)
        assertEquals("warn", items[0].status)
        assertEquals("disk_space", items[0].titleKey)
        assertEquals(listOf("Free gb" to "3", "Total gb" to "100"), items[0].facts)
        assertEquals(listOf("free_gb" to 3, "total_gb" to 100), items[0].rawFacts)
        assertEquals("unknown", items[1].status)
        assertEquals("plain text", items[2].titleText)
    }

    @Test fun quickReportKeepsUpdatesLogLinesAndTheCommand() {
        val item = RepairParser.quick(listOf(mapOf("area" to "updates", "status" to "warn", "facts" to mapOf("updates" to 2),
            "command" to "sudo apt update", "details" to listOf(
                mapOf("kind" to "update", "name" to "bind9", "from" to "1", "to" to "2", "security" to true),
                mapOf("kind" to "log", "text" to "Dec 12 · app: failed"),
                mapOf("kind" to "update", "name" to ""), mapOf("kind" to "other", "text" to "x"), "text")))).single()
        assertEquals(listOf(QuickDetail("update", "bind9", "1", "2", true), QuickDetail("log", text = "Dec 12 · app: failed")), item.details)
        assertEquals("sudo apt update", item.command)
        // a helper of an older version sends neither
        val old = RepairParser.quick(listOf(mapOf("area" to "updates", "status" to "warn", "facts" to mapOf("updates" to 2)))).single()
        assertTrue(old.details.isEmpty() && old.command.isEmpty())
    }

    @Test fun quickCardShowsOnlyFactsThatMeanSomething() {
        val facts = listOf("boots" to 5, "boots_checked" to 5, "no_framebuffer" to 0, "unclean_ends" to 0.0, "errors" to 0, "uptime_s" to 9)
        assertEquals(listOf("boots", "uptime_s"), RepairRules.visibleFacts(facts).map { it.first })
        assertNull(RepairRules.headlineFact("boot", facts))
        assertEquals("errors" to 12, RepairRules.headlineFact("boot", listOf("suspect_hangs" to 0, "errors" to 12)))
        assertEquals("updates" to 4, RepairRules.headlineFact("updates", listOf("updates" to 4)))
        assertNull(RepairRules.headlineFact("smart", emptyList()))
    }

    @Test fun quickKeysAreParsedForLocalization() {
        assertEquals("boot", RepairRules.quickArea("", "repair_boot"))
        assertEquals("boot", RepairRules.quickArea("boot", "repair_anything"))
        assertNull(RepairRules.quickArea("future", "repair_future"))
        assertEquals(RepairRules.AdviceKey("boot", "ok"), RepairRules.adviceKeyParts("repair_boot_ok"))
        assertEquals(RepairRules.AdviceKey("network", "unknown"), RepairRules.adviceKeyParts("repair_network_unknown"))
        assertNull(RepairRules.adviceKeyParts("repair_future_ok"))
        assertEquals("firmware_s", RepairRules.normalizeFactKey("Firmware s"))
        assertEquals("used_pct", RepairRules.normalizeFactKey("used_pct"))
    }

    @Test fun builtInSkillsAreReadyAndOnlyDraftsAreDrafts() {
        val skills = RepairParser.skills(listOf(
            mapOf("id" to "linux_boot", "kind" to "linux", "area" to "boot", "rights" to listOf("read")),
            mapOf("id" to "linux_wifi", "kind" to "linux", "disabled" to true),
            mapOf("id" to "draft_1", "kind" to "linux", "approved" to false),
            mapOf("id" to "draft_2", "kind" to "linux", "approved" to true),
        ))
        assertEquals(listOf("ready", "disabled", "draft", "enabled"), skills.map { it.status })
        assertFalse(skills[0].disabled)
        assertTrue(skills[1].disabled)
    }

    @Test fun caseStatusReadsPlanStepsReportAndPhotoRequest() {
        val raw = """
            {"state":"waiting_consent","progress":40,
             "report":[{"title":"Disks","text":"One disk is almost full","status":"warn"}],
             "plan":{"estimated":"5 min","steps":[
               {"id":"s1","title":"Clean cache","why":"Free space","risk":"low",
                "changes":["rm cache"],"rollback":"restore from quarantine","needs":["admin"]},
               {"id":"s2","title":"Reset network","risk":"high","rollback":null,"changes":"ip link set"}
             ]},
             "photo_request":{"what":"Blue screen","why":"To read the code"}}
        """.trimIndent()
        val st = RepairParser.caseStatus(RepairJson.parse(raw), "c1")
        assertEquals("c1", st.caseId)
        assertEquals(RepairState.WaitingConsent, st.state)
        assertEquals(40, st.progress)
        assertEquals(1, st.report.size)
        assertEquals("One disk is almost full", st.report[0].text)
        assertEquals("5 min", st.plan.estimated)
        assertEquals(2, st.plan.steps.size)
        assertEquals("s1", st.plan.steps[0].id)
        assertEquals("low", st.plan.steps[0].risk)
        assertEquals(listOf("admin"), st.plan.steps[0].needs)
        assertEquals("restore from quarantine", st.plan.steps[0].rollback)
        assertNull(st.plan.steps[1].rollback)
        assertEquals(listOf("ip link set"), st.plan.steps[1].changes)
        assertEquals("Blue screen", st.photoRequest?.what)
        assertEquals("To read the code", st.photoRequest?.why)
    }

    @Test fun catalogParsesProblemsAndFiltersByWords() {
        val raw = RepairJson.parse("""
            [
              {"id":"pc_psu","class":"pc","area":"hardware","level":"simple","title":"Power loss",
               "symptoms":["turns off","smell"],"checks":["linux_boot","windows_boot"],"fixes":["clean_cache"],
               "advice":"Replace the power unit","photo":true,"os":["linux","windows"]},
              {"id":"pc_wifi","class":"pc","area":"network","level":"medium","title":"Wi-Fi drops",
               "symptoms":["weak signal"],"checks":["linux_boot","linux_wifi"],"fixes":[],"photo":false}
            ]
        """.trimIndent())
        val items = RepairParser.catalog(raw)
        assertEquals(2, items.size)
        assertEquals("pc_psu", items[0].id)
        assertEquals("pc", items[0].cls)
        assertEquals("hardware", items[0].area)
        assertEquals("simple", items[0].level)
        assertEquals("Power loss", items[0].title)
        assertEquals(listOf("turns off", "smell"), items[0].symptoms)
        assertEquals(listOf("linux_boot", "windows_boot"), items[0].checks)
        assertEquals(listOf("clean_cache"), items[0].fixes)
        assertEquals("Replace the power unit", items[0].advice)
        assertTrue(items[0].photo)
        assertEquals(listOf("linux", "windows"), items[0].os)
        assertEquals(listOf("pc_wifi"), RepairRules.filterCatalog(items, "weak signal").map { it.id })
        assertEquals(listOf("pc_psu"), RepairRules.filterCatalog(items, "POWER smell").map { it.id })
        assertEquals(2, RepairRules.filterCatalog(items, "  ").size)
        assertEquals(listOf("linux_boot", "windows_boot", "linux_wifi"), RepairRules.catalogChecks(items))
        assertEquals(listOf("linux_boot", "windows_boot", "manual_check"),
            RepairRules.catalogChecks(listOf(items[0], items[0]), listOf("manual_check", "linux_boot")))
        assertTrue(RepairRules.checksTakeTime(listOf("linux_boot")))
        assertFalse(RepairRules.checksTakeTime(emptyList()))
    }

    @Test fun catalogClassesAndCheckChoicesFollowTheMachine() {
        assertEquals("android", RepairRules.catalogClass("Android 14"))
        assertEquals("pc", RepairRules.catalogClass("Linux 6.12"))
        assertEquals("android", RepairRules.targetKind("Android"))
        assertEquals("steamos", RepairRules.targetKind("SteamOS"))
        assertEquals("windows", RepairRules.targetKind("Windows 11"))
        assertEquals("linux", RepairRules.targetKind("Debian"))
        assertEquals("linux", RepairRules.platformKind("steamos"))
        assertEquals("linux", RepairRules.platformKind("server"))
        assertEquals("android", RepairRules.platformKind("Android"))
        assertEquals("windows", RepairRules.platformKind("windows"))
        val skills = RepairParser.skills(listOf(
            mapOf("id" to "linux_boot", "title" to "Boot time", "kind" to "linux", "area" to "boot",
                "rights" to listOf("read")),
            mapOf("id" to "clean_cache", "title" to "Clean cache", "kind" to "linux", "area" to "space",
                "rights" to listOf("read", "change"), "disabled" to false),
            mapOf("id" to "linux_wifi", "title" to "Wi-Fi signal", "kind" to "linux", "area" to "network",
                "rights" to listOf("read"), "disabled" to true),
            mapOf("id" to "android_boot", "title" to "Boot", "kind" to "android", "rights" to listOf("read")),
        ))
        assertEquals(listOf("linux_boot", "clean_cache", "linux_wifi", "android_boot"), skills.map { it.id })
        assertEquals(listOf("read"), skills[0].rights)
        assertEquals("boot", skills[0].area)
        assertTrue(skills[2].disabled)
        assertFalse(skills[0].disabled)
        assertEquals(listOf("linux_boot"), RepairRules.manualChecks(skills, "linux").map { it.id })
        assertEquals(listOf("android_boot"), RepairRules.manualChecks(skills, "android").map { it.id })
        assertTrue(RepairRules.manualChecks(skills, "windows").isEmpty())
        assertEquals(listOf("linux_boot"),
            RepairRules.filterSkills(RepairRules.manualChecks(skills, "linux"), "boot").map { it.id })
    }

    @Test fun caseResultAndUnknownState() {
        val st = RepairParser.caseStatus(mapOf("state" to "weird", "result" to "All fixed"))
        assertEquals(RepairState.Unknown, st.state)
        assertEquals("All fixed", st.result)
        assertEquals(RepairState.Done, RepairState.of("DONE"))
    }

    @Test fun consentRequiresChosenStepsAndNoRollbackConsent() {
        val safe = PlanStep("a", rollback = "undo a")
        val risky = PlanStep("b", rollback = null)
        val steps = listOf(safe, risky)
        assertFalse(RepairRules.consentAllowed(emptySet(), steps, noRollbackOk = true))
        assertTrue(RepairRules.consentAllowed(setOf("a"), steps, noRollbackOk = false))
        assertFalse(RepairRules.consentAllowed(setOf("b"), steps, noRollbackOk = false))
        assertTrue(RepairRules.consentAllowed(setOf("b"), steps, noRollbackOk = true))
        assertFalse(RepairRules.consentAllowed(setOf("x"), steps, noRollbackOk = true))
    }

    @Test fun statesTheySayWhenToPollAndWhatCanBeStopped() {
        assertTrue(RepairRules.shouldPoll(RepairState.Diagnosing))
        assertTrue(RepairRules.shouldPoll(RepairState.Fixing))
        assertFalse(RepairRules.shouldPoll(RepairState.WaitingConsent))
        assertFalse(RepairRules.shouldPoll(RepairState.Done))
        assertTrue(RepairRules.canStop(RepairState.PlanReady))
        assertFalse(RepairRules.canStop(RepairState.Done))
        assertTrue(RepairRules.canRollback(RepairState.Done))
        assertTrue(RepairRules.canRollback(RepairState.Failed))
        assertFalse(RepairRules.canRollback(RepairState.RolledBack))
        assertTrue(RepairRules.canConsent(RepairState.PlanReady))
        assertTrue(RepairRules.canConsent(RepairState.WaitingConsent))
    }

    @Test fun casesListReadsTheNewestFields() {
        val list = RepairParser.cases(mapOf("cases" to listOf(
            mapOf("id" to "c1", "title" to "Slow PC", "state" to "done", "target_name" to "Home", "created_at" to 1700000000),
            mapOf("case_id" to "c2", "problem" to "No sound", "status" to "fixing"),
            mapOf("nothing" to true),
        )))
        assertEquals(2, list.size)
        assertEquals("c1", list[0].id)
        assertEquals("Slow PC", list[0].title)
        assertEquals(RepairState.Done, list[0].state)
        assertEquals("Home", list[0].target)
        assertEquals(1700000000000L, list[0].created)
        assertEquals("c2", list[1].id)
        assertEquals("No sound", list[1].title)
        assertEquals(RepairState.Fixing, list[1].state)
    }

    @Test fun skillsDraftsMemoryAndSettingsRead() {
        val skills = RepairParser.skills(mapOf("skills" to listOf(
            mapOf("id" to "s1", "name" to "Disk check", "description" to "Reads SMART", "status" to "enabled",
                "version" to "2", "system" to "linux", "stats" to mapOf("successes" to 4, "failures" to 1, "avg_sec" to 2.5)),
            mapOf("id" to "s2", "name" to "Draft skill", "enabled" to false),
        )))
        assertEquals(2, skills.size)
        assertEquals("Disk check", skills[0].name)
        assertEquals(4L, skills[0].successes)
        assertEquals(1L, skills[0].failures)
        assertEquals("2.5", skills[0].averageSeconds)
        assertEquals("disabled", skills[1].status)
        val memory = RepairParser.memory(mapOf(
            "facts" to 12, "cases" to 3, "path" to "/tmp/mexport.json", "size" to 4096,
            "skills" to listOf(mapOf("id" to "linux_disks", "success" to 7, "failures" to 1, "total_ms" to 8000)),
        ))
        assertEquals("/tmp/mexport.json", memory.path)
        assertEquals(listOf("Facts" to "12", "Cases" to "3", "Size" to "4096", "Skills" to "Id: linux_disks\nSuccess: 7\nFailures: 1\nTotal ms: 8000"), memory.facts)
        assertEquals(3L, memory.cases)
        assertEquals(4096L, memory.size)
        assertEquals(1, memory.stats.size)
        assertEquals(SkillStat("linux_disks", 7, 1, 8000), memory.stats[0])
        assertEquals(8L, memory.stats[0].runs)
        assertEquals(1.0, memory.stats[0].averageSeconds, 0.0001)
        assertEquals("Linux disks", RepairRules.skillName("linux_disks", ""))
        assertEquals("Disk check", RepairRules.skillName("s1", "Disk check"))
        val sets = RepairParser.settings(mapOf("model" to "codex", "daily_limit" to 25, "lang" to "ru"))
        assertEquals(MasterSettings("codex", 25, "ru"), sets)
        assertEquals(listOf("t1"), RepairParser.targets(listOf(mapOf("id" to "t1", "name" to "Home", "kind" to "linux", "reach" to "ssh", "online" to true))).map { it.id })
    }

    @Test fun photoRulesLimitCompressionAndBytes() {
        assertTrue(RepairRules.photoFits(1024))
        assertTrue(RepairRules.photoFits(8 * 1024 * 1024))
        assertFalse(RepairRules.photoFits(8 * 1024 * 1024 + 1))
        assertFalse(RepairRules.photoFits(0))
        assertEquals(2048 to 1024, RepairRules.scaledSize(4096, 2048))
        assertEquals(1000 to 500, RepairRules.scaledSize(1000, 500))
        assertEquals(0 to 0, RepairRules.scaledSize(0, 10))
    }

    @Test fun restoreRulesFindMissingKeysAndServers() {
        val devices = listOf(
            RestoreDevice("d1", "Home", "app-default", paired = true),
            RestoreDevice("d2", "Work", "k2", paired = true),
            RestoreDevice("d3", "New", null, paired = false),
        )
        assertEquals(listOf("d1", "d2"), RestoreRules.missingKeyDevices(devices, emptySet()).map { it.id })
        assertEquals(listOf("d2"), RestoreRules.missingKeyDevices(devices, setOf("app-default")).map { it.id })
        assertTrue(RestoreRules.missingKeyDevices(devices, setOf("app-default", "k2")).isEmpty())
        assertEquals(listOf("https://a.example", "https://b.example"),
            RestoreRules.serversToRelink(listOf("https://a.example", "https://b.example", "https://a.example"), setOf("https://c.example")))
        assertTrue(RestoreRules.serversToRelink(listOf("https://a.example"), setOf("https://a.example")).isEmpty())
    }

    @Test fun humanizeKeyAndJsonCodec() {
        assertEquals("Free space", RepairRules.humanizeKey("free_space"))
        assertEquals("Smart status", RepairRules.humanizeKey("smart.status"))
        val value = mapOf("a" to listOf(1L, true, null, "x\ny"))
        assertEquals(value, RepairJson.parse(RepairJson.stringify(value)))
        assertEquals("target_not_found", RepairErrorCodes.canonical(" Target-Not Found "))
        assertEquals("unknown", RepairErrorCodes.canonical(null))
    }

    @Test fun installChoosesLinuxSteamOsAndServersFirstOnline() {
        val linux = Device("d1", "Home", "user", 22, "10.0.0.2", "", "Debian 12", 0, null)
        val steam = Device("d2", "Steam", "deck", 22, "10.0.0.3", "", "SteamOS 3", 0, null)
        val server = Device("d3", "Box", "root", 22, "10.0.0.4", "", "Linux server", 0, null)
        val win = Device("d4", "PC", "user", 22, "10.0.0.5", "", "Windows 11", 0, null)
        val android = Device("d5", "Phone", "u0", 22, "10.0.0.6", "", "Android 14", 0, null)
        val all = listOf(win, linux, android, steam, server)
        assertTrue(RepairInstallRules.isServerMachine("Linux"))
        assertTrue(RepairInstallRules.isServerMachine("SteamOS"))
        assertTrue(RepairInstallRules.isServerMachine("Сервер"))
        assertFalse(RepairInstallRules.isServerMachine("Windows 11"))
        assertFalse(RepairInstallRules.isServerMachine("Android 14"))
        assertFalse(RepairInstallRules.isServerMachine(""))
        val machines = RepairInstallRules.serverMachines(all)
        assertEquals(listOf("d1", "d2", "d3"), machines.map { it.id })
        assertEquals("d1", RepairInstallRules.defaultMachine(machines)?.id)
        assertEquals("d2", RepairInstallRules.defaultMachine(machines, setOf("d2", "d3"))?.id)
        assertEquals("d3", RepairInstallRules.defaultMachine(machines, setOf("d3"))?.id)
        assertNull(RepairInstallRules.defaultMachine(emptyList()))
    }

    @Test fun installComparesVersionsAndFindsUpdate() {
        assertTrue(RepairInstallRules.compareVersions("1.0.10", "1.0.2") > 0)
        assertTrue(RepairInstallRules.compareVersions("1.0.0", "1.0.1") < 0)
        assertTrue(RepairInstallRules.compareVersions("1.0", "1.0.0") == 0)
        assertTrue(RepairInstallRules.compareVersions("2.0.0", "1.9.9") > 0)
        assertTrue(RepairInstallRules.needsUpdate("1.0.0", "1.0.1"))
        assertTrue(RepairInstallRules.needsUpdate("0.9.9", "1.0.0"))
        assertFalse(RepairInstallRules.needsUpdate("1.0.1", "1.0.1"))
        assertFalse(RepairInstallRules.needsUpdate("1.2.0", "1.0.1"))
        assertFalse(RepairInstallRules.needsUpdate(null, "1.0.1"))
        assertFalse(RepairInstallRules.needsUpdate("1.0.0", ""))
    }

    @Test fun installParsesVersionAnswerAndErrors() {
        val ok = RepairInstallRules.parseVersionAnswer("warning\n{\"ok\":true,\"data\":{\"version\":\"1.0.0\",\"schema\":1}}\n")
        assertTrue(ok is EngineAnswer.Ok<*>)
        assertEquals("1.0.0", (ok as EngineAnswer.Ok<*>).data.let { (it as MasterVersion).version })
        val old = RepairInstallRules.parseVersionAnswer(
            "{\"ok\":false,\"error\":{\"code\":\"python_old\",\"message\":\"Python 3.11 or newer is required\"}}")
        assertTrue(old is EngineAnswer.Fail)
        assertEquals("python_old", (old as EngineAnswer.Fail).error.code)
        val space = RepairInstallRules.parseVersionAnswer(
            "{\"ok\":false,\"error\":{\"code\":\"no_space\",\"message\":\"Not enough free space\"}}")
        assertEquals("no_space", (space as EngineAnswer.Fail).error.code)
        val broken = RepairInstallRules.parseVersionAnswer("not json")
        assertTrue(broken is EngineAnswer.Fail)
        assertEquals("bad_response", (broken as EngineAnswer.Fail).error.code)
        val empty = RepairInstallRules.parseVersionAnswer("{\"ok\":true,\"data\":{}}")
        assertTrue(empty is EngineAnswer.Fail)
        assertEquals("bad_response", (empty as EngineAnswer.Fail).error.code)
    }
}
