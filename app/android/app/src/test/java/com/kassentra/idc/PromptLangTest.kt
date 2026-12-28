package com.kassentra.idc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The languages of the prompts: the switch is only where the owner may choose, the choice is kept when the language
 * of the interface changes, and the search works with the language that is shown.
 */
class PromptLangTest {
    @Test fun theRussianAndTheUkrainianInterfaceMayChooseTheLanguageOfThePrompts() {
        assertEquals(listOf(PromptLanguage.Ru, PromptLanguage.En), promptLanguages(AppLanguage.Ru))
        assertEquals(listOf(PromptLanguage.Ru, PromptLanguage.En), promptLanguages(AppLanguage.Uk))
    }

    @Test fun everyOtherInterfaceShowsTheEnglishPromptsOnly() {
        for (language in AppLanguage.entries) {
            if (language == AppLanguage.Ru || language == AppLanguage.Uk) continue
            assertEquals(language.code, listOf(PromptLanguage.En), promptLanguages(language))
        }
    }

    @Test fun thePromptsAreRussianByDefaultInARussianInterface() {
        assertEquals(PromptLanguage.Ru, defaultPromptLanguage(AppLanguage.Ru))
        assertEquals(PromptLanguage.Ru, defaultPromptLanguage(AppLanguage.Uk))
        assertEquals(PromptLanguage.En, defaultPromptLanguage(AppLanguage.En))
        assertEquals(PromptLanguage.En, defaultPromptLanguage(AppLanguage.He))
    }

    @Test fun aSavedChoiceSurvivesAnotherLanguageOfTheInterface() {
        val russian = promptLanguages(AppLanguage.Ru)
        // The owner chose Russian in a Russian interface.
        val saved = PromptLanguage.Ru.code
        // Another interface language shows English, but the saved choice is not touched.
        assertEquals(PromptLanguage.En, promptLanguage(promptLanguages(AppLanguage.Es), saved))
        // Back to the Russian interface: the choice is the one of before.
        assertEquals(PromptLanguage.Ru, promptLanguage(russian, saved))
        // A choice that is not among the available languages falls back to the default.
        assertEquals(PromptLanguage.Ru, promptLanguage(russian, "fr"))
    }

    @Test fun theSearchFindsThePromptInTheLanguageThatIsShown() {
        val item = PromptItem("t", "dev", false, mapOf(
            "ru" to PromptText("Резервная копия", "Копия папки", "Сделать резервную копию папки"),
            "en" to PromptText("Backup", "Copy of a folder", "Make a backup of the folder")))
        // A word of the language that is shown finds the prompt.
        assertTrue(PromptLib.score(item, "резервная", PromptLanguage.Ru) > 0)
        assertTrue(PromptLib.score(item, "backup", PromptLanguage.En) > 0)
        // A word of the other language finds it too, but the shown one weighs more.
        val inRussian = PromptLib.score(item, "backup", PromptLanguage.Ru)
        val inEnglish = PromptLib.score(item, "backup", PromptLanguage.En)
        assertTrue("the word of the language that is shown must weigh more", inEnglish > inRussian)
        assertTrue(PromptLib.score(item, "резервная", PromptLanguage.En) > 0)
    }
}
