package com.kassentra.idc

import android.content.Context
import android.content.res.Configuration
import android.content.res.Resources
import android.os.LocaleList
import androidx.annotation.PluralsRes
import androidx.annotation.StringRes
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.platform.LocalContext
import com.kassentra.idc.core.design.R
import java.text.DateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

/**
 * Languages of the interface. Every code is translated, so the user can pick any of them; a new
 * language only needs its own resource files, without touching the call sites.
 *
 * [resFolders] are the names of the resource folders of the language: Android wants "values-pt-rBR" for
 * Brazilian Portuguese and "values-b+zh+Hans" for Simplified Chinese, not the plain code. English is the base set,
 * so it lives in "values" and has no folder of its own. Hebrew has two folders: Android asks for it by the old code
 * "iw" as well, so both hold the same texts and the language is found by either code.
 */
enum class AppLanguage(val code: String, val rtl: Boolean = false, val labelRes: Int = 0,
    val resFolders: List<String> = emptyList(), val legacyCodes: List<String> = emptyList()) {
    En("en", labelRes = R.string.set_language_en, resFolders = listOf("values")),
    Ru("ru", labelRes = R.string.set_language_ru, resFolders = listOf("values-ru")),
    Uk("uk", labelRes = R.string.set_language_uk, resFolders = listOf("values-uk")),
    He("he", true, labelRes = R.string.set_language_he, resFolders = listOf("values-he", "values-iw"), legacyCodes = listOf("iw")),
    Es("es", labelRes = R.string.set_language_es, resFolders = listOf("values-es")),
    PtBr("pt-BR", labelRes = R.string.set_language_pt_br, resFolders = listOf("values-pt-rBR")),
    De("de", labelRes = R.string.set_language_de, resFolders = listOf("values-de")),
    Fr("fr", labelRes = R.string.set_language_fr, resFolders = listOf("values-fr")),
    Ar("ar", true, labelRes = R.string.set_language_ar, resFolders = listOf("values-ar")),
    ZhHans("zh-Hans", labelRes = R.string.set_language_zh_hans, resFolders = listOf("values-b+zh+Hans"));

    val locale: Locale get() = Locale.forLanguageTag(code)

    /**
     * The locales of the language: its own code and the old codes Android may ask by. Hebrew is asked by "iw" on
     * Android, so both codes go into the configuration of the resources and the texts are found by either of them.
     */
    val locales: List<Locale> get() = listOf(locale) + legacyCodes.map { Locale.forLanguageTag(it) }

    companion object {
        /** Languages the user can pick: the ones that have a name and a translation. */
        val selectable = entries.filter { it.labelRes != 0 }

        /**
         * The language of a code of the system or of the settings. The code of the phone carries the
         * region ("ru-RU", "he-IL") and sometimes the script ("zh-Hans-CN"): the language is taken from
         * the tag, the script only if the language has one.
         */
        fun byCode(code: String?): AppLanguage? {
            // Some phones still report Hebrew with its old code; the language is the same and the texts are found by
            // either code, because the resource folders of Hebrew carry both.
            val c = code?.trim()?.replace('_', '-')?.replace(Regex("^iw(?=-|$)", RegexOption.IGNORE_CASE), "he") ?: return null
            if (c.isEmpty()) return null
            entries.firstOrNull { it.code.equals(c, ignoreCase = true) }?.let { return it }
            val parts = c.split('-')
            if (parts.size < 2) return null
            if (parts[1].length == 4) {  // a script: zh-Hans-CN -> zh-Hans
                val withScript = parts[0] + "-" + parts[1]
                entries.firstOrNull { it.code.equals(withScript, ignoreCase = true) }?.let { return it }
            }
            return entries.firstOrNull { it.code.equals(parts[0], ignoreCase = true) }
        }
    }
}

/** The language the interface is shown in. Provided by the app shell, so a change applies at once. */
val LocalAppLanguage = staticCompositionLocalOf { AppLanguage.En }

/**
 * Language support for the whole app.
 *
 * One object keeps the resources of the chosen language, so services, notifications and plain code can
 * ask for text without Compose ([str]). Compose screens use [tr], which re-reads the text when the
 * language changes and the screen does not need a restart.
 */
object L10n {
    /** "Как в системе": follow the language of the phone. */
    const val SYSTEM = "system"

    @Volatile private var appContext: Context? = null
    /** The application context, once the language is set up. */
    fun app(): Context? = appContext
    @Volatile private var language: AppLanguage = AppLanguage.En
    private val cache = ConcurrentHashMap<String, Resources>()

    /** Remember the context so notifications and services can resolve text without Compose. */
    fun attach(context: Context) {
        appContext = context.applicationContext
    }

    /** Apply a stored language choice ("system" or a language code). */
    fun apply(context: Context, code: String?) {
        attach(context)
        language = resolve(context, code)
    }

    /** The language in use right now. */
    fun current(): AppLanguage = language

    /**
     * The language of a stored choice: "system" follows the phone, an unknown code falls back to
     * English, which is the base set of resources.
     */
    fun resolve(context: Context, code: String?): AppLanguage {
        if (code == SYSTEM) return AppLanguage.byCode(systemTag(context)) ?: AppLanguage.En
        return AppLanguage.byCode(code) ?: AppLanguage.En
    }

    /** The language of the phone, as a resource language tag. */
    fun systemTag(context: Context): String? =
        context.resources.configuration.locales.takeIf { !it.isEmpty }?.get(0)?.toLanguageTag()

    /** Resources of one language; created once and reused. The application context keeps no Activity. */
    fun resources(context: Context, lang: AppLanguage): Resources {
        val app = context.applicationContext
        return cache.getOrPut(lang.code) {
            val cfg = Configuration(app.resources.configuration)
            // Every code of the language is in the configuration: the texts are found by whichever of them Android asks by.
            // Where Android takes "he" and "iw" for one language the list must not hold it twice: old versions refuse that.
            cfg.setLocales(LocaleList(*lang.locales.distinct().toTypedArray()))
            cfg.setLayoutDirection(lang.locales.first())
            app.createConfigurationContext(cfg).resources
        }
    }

    /**
     * Text for code without Compose: services, notifications, errors.
     *
     * The text is read from the language that is in force now, so a Composable must use [tr] instead:
     * [str] does not follow a change of the language.
     */
    fun str(@StringRes id: Int, vararg args: Any): String {
        val ctx = appContext ?: return ""
        val res = resources(ctx, language)
        return if (args.isEmpty()) res.getString(id) else res.getString(id, *args)
    }

    /** Counted text for code without Compose. */
    fun strPlural(@PluralsRes id: Int, count: Int, vararg args: Any): String {
        val ctx = appContext ?: return ""
        val res = resources(ctx, language)
        return if (args.isEmpty()) res.getQuantityString(id, count) else res.getQuantityString(id, count, *args)
    }

    /** Time of day in the language of the interface. */
    fun time(millis: Long): String {
        val ctx = appContext ?: return ""
        return DateFormat.getTimeInstance(DateFormat.SHORT, language.locale).format(Date(millis))
    }

    /** Date in the language of the interface. */
    fun date(millis: Long): String {
        val ctx = appContext ?: return ""
        return DateFormat.getDateInstance(DateFormat.MEDIUM, language.locale).format(Date(millis))
    }

    /** Date and time in the language of the interface. */
    fun dateTime(millis: Long): String {
        val ctx = appContext ?: return ""
        return DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT, language.locale).format(Date(millis))
    }
}

/** Text for code without Compose: services, notifications, errors. */
fun str(@StringRes id: Int, vararg args: Any): String = L10n.str(id, *args)

/** Counted text for code without Compose. */
fun strPlural(@PluralsRes id: Int, count: Int, vararg args: Any): String = L10n.strPlural(id, count, *args)

/**
 * Text of the interface for Compose screens. The text is re-read when the language changes, so the
 * screen updates at once and the app does not need a restart.
 */
@Composable
fun tr(@StringRes id: Int, vararg args: Any): String {
    val lang = LocalAppLanguage.current
    val context = LocalContext.current
    return remember(lang, id, *args) {
        val res = L10n.resources(context, lang)
        if (args.isEmpty()) res.getString(id) else res.getString(id, *args)
    }
}

/** Counted text of the interface for Compose screens. */
@Composable
fun trPlural(@PluralsRes id: Int, count: Int, vararg args: Any): String {
    val lang = LocalAppLanguage.current
    val context = LocalContext.current
    return remember(lang, id, count, *args) {
        val res = L10n.resources(context, lang)
        if (args.isEmpty()) res.getQuantityString(id, count, count) else res.getQuantityString(id, count, *args)
    }
}
