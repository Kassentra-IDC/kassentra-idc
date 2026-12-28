package com.kassentra.idc

import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element

/** The settings backup rules: settings, machines and server addresses are kept; secrets, journal and caches are not. */
class BackupRulesTest {
    private fun appDir(): File {
        var dir = File(System.getProperty("user.dir")).absoluteFile
        repeat(6) {
            val candidate = File(dir, "src/main/res/xml/backup_rules.xml")
            if (candidate.isFile) return dir
            dir = dir.parentFile ?: return@repeat
        }
        throw IllegalStateException("app module not found from " + System.getProperty("user.dir"))
    }

    private fun childRules(parent: Element, tag: String): List<Pair<String, String>> {
        val out = mutableListOf<Pair<String, String>>()
        val nodes = parent.childNodes
        for (i in 0 until nodes.length) {
            val e = nodes.item(i) as? Element ?: continue
            if (e.tagName == tag) out += e.getAttribute("domain") to e.getAttribute("path")
        }
        return out
    }

    private fun parseRoot(file: File): Element =
        DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(file).documentElement

    private fun sealedNames(app: File): Set<String> {
        val re = Regex("\"([A-Za-z0-9_]+\\.sealed)\"")
        val names = mutableSetOf<String>()
        app.walkTopDown().filter { it.isFile && (it.extension == "kt" || it.extension == "java") }.forEach { f ->
            re.findAll(f.readText()).forEach { names += it.groupValues[1] }
        }
        return names
    }

    @Test fun fileProviderOnlySharesDedicatedCacheDirectories() {
        val root = parseRoot(File(appDir(), "src/main/res/xml/file_paths.xml"))
        val paths = (0 until root.childNodes.length).mapNotNull { root.childNodes.item(it) as? Element }
        assertEquals(setOf("shared/", "repair_photos/"), paths.map { it.getAttribute("path") }.toSet())
        assertTrue(paths.all { it.tagName == "cache-path" })
    }

    @Test fun manifestTurnsBackupOnWithBothRuleFiles() {
        val app = appDir()
        val manifest = File(app, "src/main/AndroidManifest.xml").readText()
        assertTrue(manifest.contains("android:backupAgent=\"com.kassentra.idc.ProfileBackupAgent\""))
        assertTrue(manifest.contains("android:allowBackup=\"true\""))
        assertTrue(manifest.contains("android:fullBackupContent=\"@xml/backup_rules\""))
        assertTrue(manifest.contains("android:dataExtractionRules=\"@xml/data_extraction_rules\""))
        val xml = File(app, "src/main/res/xml")
        assertTrue(File(xml, "backup_rules.xml").isFile)
        assertTrue(File(xml, "data_extraction_rules.xml").isFile)
    }

    @Test fun oldBackupRulesKeepSettingsAndMachinesAndDropSecretsJournalAndCache() {
        val app = appDir()
        val root = parseRoot(File(app, "src/main/res/xml/backup_rules.xml"))
        assertEquals("full-backup-content", root.tagName)
        val includes = childRules(root, "include")
        val excludes = childRules(root, "exclude")
        assertEquals(listOf("file" to "backup_profiles.json", "file" to "backup_servers.json"), includes)
        assertTrue(excludes.contains("sharedpref" to "nova_terminal.xml"))
        assertTrue(excludes.contains("file" to "keys/"))
        assertTrue(excludes.contains("file" to "error_reports/"))
        assertTrue(excludes.contains("sharedpref" to "error_reports.xml"))
        assertTrue(excludes.contains("root" to "cache/"))
        assertTrue(excludes.contains("root" to "code_cache/"))
        assertTrue(excludes.contains("root" to "no_backup/"))
        val sealed = sealedNames(File(app, "src/main/java"))
        assertTrue("sealed files found in the code", sealed.isNotEmpty())
        sealed.forEach { name ->
            assertTrue("$name must be excluded", excludes.contains("file" to name))
        }
        // No include may bring a secret, a journal, a report or a cache back into the backup.
        includes.forEach { (domain, path) ->
            assertFalse("include $domain/$path must not be a secret", path.endsWith(".sealed") || path.startsWith("keys"))
            assertFalse("include $domain/$path must not be a journal or a cache", path.contains("error_reports") || path.contains("cache"))
        }
    }

    @Test fun newRulesHaveTheSameIncludesAndExcludesForCloudAndTransfer() {
        val app = appDir()
        val root = parseRoot(File(app, "src/main/res/xml/data_extraction_rules.xml"))
        assertEquals("data-extraction-rules", root.tagName)
        val cloud = (0 until root.childNodes.length).mapNotNull { root.childNodes.item(it) as? Element }.firstOrNull { it.tagName == "cloud-backup" }
        val transfer = (0 until root.childNodes.length).mapNotNull { root.childNodes.item(it) as? Element }.firstOrNull { it.tagName == "device-transfer" }
        assertTrue(cloud != null && transfer != null)
        val includes = childRules(cloud!!, "include")
        val excludes = childRules(cloud, "exclude")
        assertEquals(includes, childRules(transfer!!, "include"))
        assertEquals(excludes, childRules(transfer, "exclude"))
        assertEquals(listOf("file" to "backup_profiles.json", "file" to "backup_servers.json"), includes)
        assertTrue(excludes.contains("sharedpref" to "nova_terminal.xml"))
        val oldExcludes = childRules(parseRoot(File(app, "src/main/res/xml/backup_rules.xml")), "exclude")
        assertEquals("both rule files exclude the same paths", oldExcludes, excludes)
    }
}
