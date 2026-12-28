package com.kassentra.idc

import com.kassentra.idc.core.design.R

/**
 * The language of the prompt texts. The prompts of the library are written in Russian and English; the interfaces of
 * the other languages show the English ones.
 */
enum class PromptLanguage(val code: String, val labelRes: Int) {
    Ru("ru", R.string.prompt_language_ru),
    En("en", R.string.prompt_language_en);
}

/**
 * The prompt languages available for an interface language. The Russian and the Ukrainian interface may choose
 * between Russian and English; every other interface shows the English prompts only and has no switch.
 *
 * The list is the one place that decides it: a new pair of languages is one line here, the text of the prompts is
 * added to the library file.
 */
fun promptLanguages(interfaceLanguage: AppLanguage): List<PromptLanguage> = when (interfaceLanguage) {
    AppLanguage.Ru, AppLanguage.Uk -> listOf(PromptLanguage.Ru, PromptLanguage.En)
    else -> listOf(PromptLanguage.En)
}

/**
 * The language of the prompts when the owner has not chosen one: the first of the available languages. It is Russian
 * for the Russian and the Ukrainian interface and English for the others.
 */
fun defaultPromptLanguage(interfaceLanguage: AppLanguage): PromptLanguage = promptLanguages(interfaceLanguage).first()

/**
 * The language of the prompts to show: the saved choice when it is among the available languages, otherwise the
 * default. The saved choice itself is not touched here, so a choice made in a Russian interface is still there when
 * the owner returns to it, even after another language of the interface was in between.
 */
fun promptLanguage(available: List<PromptLanguage>, saved: String?): PromptLanguage =
    available.firstOrNull { it.code == saved } ?: available.first()
