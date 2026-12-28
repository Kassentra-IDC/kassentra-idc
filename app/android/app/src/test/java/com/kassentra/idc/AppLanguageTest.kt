package com.kassentra.idc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The choice of the language and its resource folder: the codes of the phone and of the settings lead to the same
 * language, and every language has the folders that hold its texts.
 *
 * Hebrew is the reason for the test: Android asks for it by the old code "iw" as well, so both codes must lead to
 * the language and both folders must hold the same texts.
 */
class AppLanguageTest {
    @Test fun hebrewIsFoundByTheNewCodeAndByTheOldOne() {
        assertEquals(AppLanguage.He, AppLanguage.byCode("he"))
        assertEquals(AppLanguage.He, AppLanguage.byCode("iw"))
        assertEquals(AppLanguage.He, AppLanguage.byCode("he-IL"))
        assertEquals(AppLanguage.He, AppLanguage.byCode("iw-IL"))
        assertEquals(AppLanguage.He, AppLanguage.byCode("HE_il"))
    }

    @Test fun everyLanguageIsFoundByItsTag() {
        assertEquals(AppLanguage.En, AppLanguage.byCode("en"))
        assertEquals(AppLanguage.Ru, AppLanguage.byCode("ru-RU"))
        assertEquals(AppLanguage.Uk, AppLanguage.byCode("uk-UA"))
        assertEquals(AppLanguage.Es, AppLanguage.byCode("es"))
        assertEquals(AppLanguage.PtBr, AppLanguage.byCode("pt-BR"))
        assertEquals(AppLanguage.PtBr, AppLanguage.byCode("pt_BR"))
        assertEquals(AppLanguage.De, AppLanguage.byCode("de-DE"))
        assertEquals(AppLanguage.Fr, AppLanguage.byCode("fr"))
        assertEquals(AppLanguage.Ar, AppLanguage.byCode("ar-EG"))
        assertEquals(AppLanguage.ZhHans, AppLanguage.byCode("zh-Hans"))
        assertEquals(AppLanguage.ZhHans, AppLanguage.byCode("zh-Hans-CN"))
    }

    @Test fun anUnknownCodeHasNoLanguage() {
        assertEquals(null, AppLanguage.byCode(null))
        assertEquals(null, AppLanguage.byCode(""))
        assertEquals(null, AppLanguage.byCode("xx"))
    }

    @Test fun everyLanguageHasItsFolderWithAllTheFiles() {
        for (language in AppLanguage.entries) {
            assertTrue("the language ${language.code} has no folder", language.resFolders.isNotEmpty())
            for (folder in language.resFolders) {
                val dir = File(res, folder)
                assertTrue("the folder $folder of ${language.code} is missing", dir.isDirectory)
                for (name in FILES) {
                    assertTrue("the file $name is missing in $folder", File(dir, "$name.xml").isFile)
                }
            }
        }
    }

    @Test fun theFoldersOfHebrewHoldTheSameTexts() {
        val he = File(res, "values-he")
        val iw = File(res, "values-iw")
        assertTrue("the folder values-iw is missing", iw.isDirectory)
        for (name in FILES) {
            val a = File(he, "$name.xml")
            val b = File(iw, "$name.xml")
            assertTrue("the file $name is missing in values-iw", b.isFile)
            assertTrue("the file $name is not the same in values-he and values-iw", a.readBytes().contentEquals(b.readBytes()))
        }
    }

    @Test fun noFolderOfTheResourcesIsLeftOut() {
        val declared = AppLanguage.entries.flatMap { it.resFolders }.toSet()
        val onDisk = res.listFiles().orEmpty()
            .filter { it.isDirectory && File(it, "strings_common.xml").isFile }
            .map { it.name }.toSet()
        assertEquals(declared, onDisk)
    }

    companion object {
        /** The resource file of every language. */
        private val FILES = listOf(
            "strings_common", "strings_files", "strings_help", "strings_idc", "strings_machines",
            "strings_passwords", "strings_prompts", "strings_settings", "strings_tasks", "strings_terminal")

        /** The folder of the resources: the design module holds the texts of the languages. */
        private val res: File by lazy {
            var dir = File(System.getProperty("user.dir"))
            while (dir.parentFile != null) {
                val design = File(dir, "core/design/src/main/res")
                if (design.isDirectory) return@lazy design
                val own = File(dir, "src/main/res")
                if (own.isDirectory && File(own, "values-ru").isDirectory) return@lazy own
                dir = dir.parentFile
            }
            error("the folder of the resources is not found")
        }
    }
}
