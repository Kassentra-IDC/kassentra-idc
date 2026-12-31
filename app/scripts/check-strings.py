#!/usr/bin/env python3
"""Checks the string resources of the Kassentra IDC Android app.

Rules (exit code 1 when something is wrong):
  * every language has exactly the same set of keys;
  * a folder that stands for another language (values-iw for Hebrew) is its copy, byte for byte;
  * the placeholders (%1$s, %2$d) of a key are the same in every language;
  * plurals have the forms the language needs by CLDR and the same placeholders everywhere;
  * no string is empty;
  * no key is unused in the code;
  * the key of a file starts with the prefix of its screen;
  * no Cyrillic outside the Russian and Ukrainian folders;
  * no string is the English text word for word, except for the allowed names and terms;
  * the lines of a help answer are of the same kinds and in the same order in every language;
  * the commands of a help answer are the same in every language;
  * a quote or a backslash in a command is escaped, so that Android shows and copies it as it is.

Usage:
    python3 scripts/check-strings.py
"""

import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "android" / "core" / "design" / "src" / "main" / "res"
SRC = ROOT / "android"

# resource file -> prefix of the keys it holds
FILES = {
    "strings_common": "common_",
    "strings_idc": "idc_",
    "strings_machines": "mach_",
    "strings_terminal": "term_",
    "strings_screen": "screen_",
    "strings_journal": "jw_",
    "strings_files": "file_",
    "strings_tasks": "task_",
    "strings_passwords": "pass_",
    "strings_settings": "set_",
    "strings_prompts": "prompt_",
    "strings_help": "help_",
    "strings_c418": "c418_",
    "strings_reports": "report_",
}

# language folder -> the language it holds
LANGUAGES = {
    "values": "en",
    "values-ru": "ru",
    "values-uk": "uk",
    "values-he": "he",
    "values-es": "es",
    "values-pt-rBR": "pt-BR",
    "values-de": "de",
    "values-fr": "fr",
    "values-ar": "ar",
    "values-b+zh+Hans": "zh-Hans",
}

# Folders that stand for another language: Android asks for Hebrew by its old code "iw" as well, so
# the folder must hold exactly the same files as the language it stands for.
ALIASES = {"values-iw": "values-he"}

# The language of the base set of resources. Its forms may be more than the language needs,
# Android takes the form it needs; the other languages use exactly the forms of their language.
BASE_LANGUAGE = "en"

# The forms of plurals a language needs by CLDR.
CLDR_PLURALS = {
    "en": {"one", "other"},
    "ru": {"one", "few", "many", "other"},
    "uk": {"one", "few", "many", "other"},
    "he": {"one", "two", "other"},
    "es": {"one", "many", "other"},
    "pt-BR": {"one", "many", "other"},
    "de": {"one", "other"},
    "fr": {"one", "many", "other"},
    "ar": {"zero", "one", "two", "few", "many", "other"},
    "zh-Hans": {"other"},
}

# Languages written in Cyrillic: Cyrillic is normal there.
CYRILLIC_LANGUAGES = {"ru", "uk"}

# The name of a language is shown in that language, so it stays in its own script.
ALLOWED_CYRILLIC = {"set_language_ru", "set_language_uk"}

# Texts that stay the same in every language: names, brands, units and the emergency word.
ALLOWED_IDENTICAL = {
    # the name of a language, written in that language
    "set_language_en", "set_language_ru", "set_language_uk", "set_language_he", "set_language_es",
    "set_language_pt_br", "set_language_de", "set_language_fr", "set_language_ar", "set_language_zh_hans",
    "prompt_language_en",
    # the names of the themes
    "set_theme_name_kassentra", "set_theme_name_pearl", "set_theme_name_graphite",
    # the name of the app and of the tools
    "idc_app_title", "prompt_cat_git", "mach_gpu", "term_metric_temp", "mach_smart_failing",
    # units that are written the same in some languages
    "idc_duration_hours", "idc_duration_minutes",
    # the emergency word
    "common_action_stop",
    # words of the AI journal that are the same in some languages
    "idc_rules_folders_hint", "idc_cat_sudo", "idc_cat_git",
    "jw_app", "jw_bytes", "jw_error", "jw_build", "jw_action", "jw_action_other", "jw_agent", "jw_mode", "jw_backup", "jw_backups", "jw_page", "jw_seconds",
    # words that are the same in many languages
    "common_nav_terminal", "help_topic_terminal", "common_nav_editor", "common_nav_prompts",
    "common_action_no",
    # the names of the systems and the word for the app in the filters of the help
    "help_filter_linux", "help_filter_steamos", "help_filter_windows", "help_filter_app",
    # the names of the systems in the titles of the sections
    "help_topic_steamos", "help_topic_windows",
    "common_tab_status", "common_section_app", "set_size_normal", "term_shell",
    "common_about_version", "common_about_build", "common_row_editor_title", "idc_setup_code",
    # the same word in French
    "common_nav_machines", "idc_section_machines", "mach_machine", "file_tab_machine",
    "set_segment_machine", "prompt_cat_machine", "idc_minutes", "idc_minutes_range",
    "prompt_cat_modes", "prompt_badge_mode",
    "common_state_online", "common_state_offline",
    # format only: units, separators and symbols, no words to translate
    "idc_device_and_server", "idc_notif_shift_ending_text",
    "idc_extend_plus_minutes", "idc_extend_plus_hours", "idc_notif_extension_text",
    "mach_duration_days_hours", "mach_duration_hours_minutes", "mach_duration_minutes",
    "term_uptime_days", "term_uptime_hours", "term_uptime_minutes",
    "file_size_b", "file_size_kb", "file_size_mb", "file_size_gb", "file_size_tb",
    "mach_clock_mhz", "mach_degrees", "mach_disk_speed", "mach_lan_address", "mach_network_speed",
    "mach_percent_value", "mach_power_watt", "mach_ram_usage", "mach_size_value", "mach_swap_usage",
    "mach_tailscale_address", "mach_temp_celsius", "mach_vram_usage",
    "term_agent_line", "term_metrics_cpu_ram", "term_metrics_cpu_ram_temp", "term_probe_failed",
    "term_probe_ok",
    "file_editor_meta", "file_editor_search_counter", "file_meta_pair", "file_size_only", "file_reason_failed",
    "task_card_title", "task_meta_pair",
    # format only: placeholders, separators and product terms
    "report_journal_header", "report_journal_device",
    # names of systems, connection types, the drive self-check and a signal unit
    "mach_master_exp_system_android", "mach_master_area_smart",
    "mach_master_area_usb", "mach_master_area_wifi", "mach_master_area_bluetooth", "mach_master_unit_dbm",
}

PLACEHOLDER = re.compile(r"%(?:%|(\d+)\$([sdf]))")

# The format of a help answer: the first characters of the line say what the line is.
HELP_STEP = re.compile(r"^(\d+)\)")
HELP_MARKERS = {"$ ": "command", "= ": "expected", "! ": "warning", "? ": "problem"}

# The escapes aapt2 understands. Every other backslash is eaten by Android, so it is an error.
ANDROID_ESCAPE = {"n": "\n", "t": "\t", "'": "'", '"': '"', "\\": "\\", "#": "#", "@": "@", "?": "?"}
BACKSLASH = chr(92)
QUOTE = chr(34)

CYRILLIC = re.compile(r"[\u0400-\u04FF]")
NAME = re.compile(r'<\w+\s+name="([^"]+)"')


class Report:
    def __init__(self):
        self.errors = []


    def error(self, where, message):
        self.errors.append(f"{where}: {message}")


def placeholders(text):
    """The set of placeholders of a text: {('1', 's'), ('2', 'd')}."""
    found = set()
    for index, kind in PLACEHOLDER.findall(text):
        found.add((index, kind))
    return found


def texts_of(value):
    """The texts of a value: one text for a string, the items of a plurals."""
    return [value] if isinstance(value, str) else list(value.values())


def parse(path):
    """name -> ('string', text) or ('plurals', {quantity: text})."""
    values = {}
    root = ET.parse(path).getroot()
    for child in root:
        name = child.get("name")
        if child.tag == "string":
            values[name] = ("string", child.text or "")
        elif child.tag == "plurals":
            items = {}
            for item in child.findall("item"):
                items[item.get("quantity")] = item.text or ""
            values[name] = ("plurals", items)
    return values


def used_keys():
    """Every key the code refers to."""
    used = set()
    for source in SRC.rglob("*.kt"):
        if "/build/" in source.as_posix():
            continue
        text = source.read_text(encoding="utf-8")
        used.update(re.findall(r"R\.string\.([A-Za-z0-9_]+)", text))
        used.update(re.findall(r"R\.plurals\.([A-Za-z0-9_]+)", text))
    return used


def check_plurals(report, where, key, english, language, values):
    """The forms of a plurals are the forms of the language, and the placeholders are the English ones."""
    required = CLDR_PLURALS.get(language, set())
    present = set(values)
    if language == BASE_LANGUAGE:
        missing = sorted(required - present)
        if missing:
            report.error(where, f"key {key} has no {', '.join(missing)} form")
    else:
        if present != required:
            extra = sorted(present - required)
            missing = sorted(required - present)
            if extra:
                report.error(where, f"key {key} has the forms {', '.join(extra)} that {language} does not need")
            if missing:
                report.error(where, f"key {key} has no {', '.join(missing)} form")
    english_other = english.get("other", next(iter(english.values())) if english else "")
    for quantity, text in sorted(values.items()):
        if not text.strip():
            report.error(where, f"key {key} ({quantity}) is empty")
            continue
        reference = english.get(quantity, english_other)
        if placeholders(text) != placeholders(reference):
            report.error(where, f"key {key} ({quantity}) has other placeholders")


# A bare percent sign in a text is a substitution for aapt2: a text with one must say that
# it is not a format string, otherwise aapt2 refuses the file.
FORMAT_PART = re.compile(r"%%|%[0-9]+\$[sd]")


def bare_percents(text):
    """The percent signs that are neither an escaped percent nor a positional substitution."""
    return FORMAT_PART.sub("", text).count("%")


def split_raw_lines(text):
    """The lines of a raw string: a newline is written in the XML as the two characters backslash and n."""
    lines, cur, i = [], [], 0
    while i < len(text):
        char = text[i]
        if char == BACKSLASH and i + 1 < len(text):
            following = text[i + 1]
            if following == "n":
                lines.append("".join(cur))
                cur = []
                i += 2
                continue
            cur.append(char)
            cur.append(following)
            i += 2
            continue
        cur.append(char)
        i += 1
    lines.append("".join(cur))
    return lines


def android_unescape(line):
    """The line as aapt2 writes it into the resources: a bare quote is eaten, and so is a
    backslash that does not start an escape aapt2 knows."""
    out, i = [], 0
    while i < len(line):
        char = line[i]
        if char == BACKSLASH and i + 1 < len(line):
            following = line[i + 1]
            if following == "u" and re.match(r"^[0-9A-Fa-f]{4}$", line[i + 2:i + 6] or "x"):
                out.append(chr(int(line[i + 2:i + 6], 16)))
                i += 6
                continue
            out.append(ANDROID_ESCAPE.get(following, following))
            i += 2
            continue
        if char == QUOTE:
            i += 1
            continue
        out.append(char)
        i += 1
    return "".join(out)


def help_lines(raw):
    """The lines of a help answer: the kind of the line, the text as the app shows it and the raw line."""
    result = []
    for raw_line in split_raw_lines(raw):
        step = HELP_STEP.match(raw_line)
        if step:
            result.append(("step", android_unescape(raw_line[step.end():].lstrip()), raw_line))
            continue
        kind = None
        for marker, name in HELP_MARKERS.items():
            if raw_line.startswith(marker):
                kind, text = name, android_unescape(raw_line[len(marker):])
                break
        if kind is None:
            kind, text = "text", android_unescape(raw_line)
        result.append((kind, text, raw_line))
    return result


def check_escaping(report, where, key, raw_line, kind):
    """A quote or a backslash must be escaped: aapt2 eats it otherwise. The command of the help is
    shown and copied as it is, so a lost quote or a lost backslash is a wrong command."""
    i = 0
    while i < len(raw_line):
        char = raw_line[i]
        if char == BACKSLASH:
            if i + 1 >= len(raw_line):
                report.error(where, f"key {key} ends a command with a backslash")
                return
            following = raw_line[i + 1]
            if following == "u":
                if not re.match(r"^[0-9A-Fa-f]{4}$", raw_line[i + 2:i + 6] or "x"):
                    report.error(where, f"key {key} has a broken unicode escape in a command")
                i += 6
                continue
            if following not in ANDROID_ESCAPE:
                report.error(where, f"key {key} has the escape {BACKSLASH}{following} in a {kind} line: "
                                    "Android eats the backslash")
            i += 2
            continue
        if char == QUOTE:
            report.error(where, f"key {key} has a quote without a backslash in a {kind} line: "
                                "Android eats it")
        i += 1


def check_formatted_strings(report, languages):
    """A text with more than one bare percent sign must be marked as not being a format string."""
    for name in FILES:
        for folder, language in LANGUAGES.items():
            path = RES / folder / f"{name}.xml"
            if not path.exists():
                continue
            root = ET.parse(path).getroot()
            for child in root:
                if child.tag != "string":
                    continue
                text = child.text or ""
                # aapt2 refuses a text with more than one such sign
                if bare_percents(text) < 2:
                    continue
                if child.get("formatted") != "false":
                    report.error(f"{name}.xml [{language}]",
                                f"key {child.get('name')} has a percent sign but is not marked as "
                                "not a format string: aapt2 reads it as a substitution")


def check_help_answers(report, languages, name):
    """The answers of the help: the same lines in every language, and commands that Android shows
    and copies as they are written."""
    sets = languages.get(name, {})
    english = sets.get(BASE_LANGUAGE, {})
    for key in sorted(english):
        reference_kinds = None
        reference_commands = None
        for language in LANGUAGES.values():
            if language not in sets or key not in sets[language]:
                continue
            where = f"{name}.xml [{language}]"
            lines = help_lines(sets[language][key][1])
            kinds = [kind for kind, _, _ in lines]
            commands = [text for kind, text, _ in lines if kind == "command"]
            if reference_kinds is None:
                reference_kinds, reference_commands = kinds, commands
            else:
                if kinds != reference_kinds:
                    report.error(where, f"key {key} has another sequence of lines than in English")
                if commands != reference_commands:
                    report.error(where, f"key {key} has other commands than in English")
            numbers = [int(HELP_STEP.match(raw).group(1)) for kind, _, raw in lines if kind == "step"]
            if numbers and numbers != list(range(1, len(numbers) + 1)):
                report.error(where, f"key {key} numbers its steps wrong: {numbers}")
            for kind, text, raw_line in lines:
                if kind == "command" and not text.strip():
                    report.error(where, f"key {key} has an empty command")
                check_escaping(report, where, key, raw_line, kind)


def main():
    report = Report()
    languages = {}

    for folder, language in LANGUAGES.items():
        for name in FILES:
            path = RES / folder / f"{name}.xml"
            if not path.exists():
                report.error(path, "resource file is missing")
                continue
            values = parse(path)
            languages.setdefault(name, {})[language] = values

            # the same name twice in one file breaks the build
            names = NAME.findall(path.read_text(encoding="utf-8"))
            for key in {n for n in names if names.count(n) > 1}:
                report.error(path, f"key {key} is defined twice")

            for key, (kind, value) in values.items():
                if kind == "string":
                    if not value.strip():
                        report.error(path, f"key {key} is empty")
                    else:
                        found = placeholders(value)
                        if not found and re.search(r"(?<!%)%(?!\d+\$)[sd]", value):
                            report.error(path, f"key {key} has a placeholder without a number")
                else:
                    for quantity, text in value.items():
                        if not text.strip():
                            report.error(path, f"key {key} ({quantity}) is empty")

    # A folder that stands for another language is its copy, byte for byte.
    for folder, source in ALIASES.items():
        alias_dir = RES / folder
        source_dir = RES / source
        if not alias_dir.is_dir():
            report.error(alias_dir, "the folder of the alias is missing")
            continue
        for name in FILES:
            alias = alias_dir / f"{name}.xml"
            original = source_dir / f"{name}.xml"
            if not alias.exists():
                report.error(alias, "the file of the alias is missing")
                continue
            if not original.exists():
                report.error(original, "the file of the original is missing")
                continue
            if alias.read_bytes() != original.read_bytes():
                report.error(alias, f"the file is not the same as in {source}, byte for byte")
        alias_files = {p.name for p in alias_dir.iterdir() if p.is_file()}
        source_files = {p.name for p in source_dir.iterdir() if p.is_file()} if source_dir.is_dir() else set()
        for name in sorted(alias_files - source_files):
            report.error(alias_dir / name, f"the file is not in {source}")

    # Every folder of the resources belongs to a language.
    for path in sorted(RES.iterdir()):
        if not path.is_dir() or not path.name.startswith("values"):
            continue
        if path.name in LANGUAGES or path.name in ALIASES:
            continue
        report.error(path, "the folder belongs to no language")

    used = used_keys()

    for name, prefix in FILES.items():
        sets = languages.get(name, {})
        if BASE_LANGUAGE not in sets:
            continue
        english = sets[BASE_LANGUAGE]
        for language, values in sets.items():
            where = f"{name}.xml [{language}]"
            missing = sorted(set(english) - set(values))
            extra = sorted(set(values) - set(english))
            for key in missing:
                report.error(where, f"key {key} is missing")
            for key in extra:
                report.error(where, f"key {key} is not in the English set")
            for key in sorted(set(english) & set(values)):
                kind_en, value_en = english[key]
                kind_language, value_language = values[key]
                if kind_en != kind_language:
                    report.error(where, f"key {key} is a {kind_language}, not a {kind_en}")
                    continue
                if kind_en == "string":
                    if placeholders(value_en) != placeholders(value_language):
                        report.error(where, f"key {key} has other placeholders")
                else:
                    check_plurals(report, where, key, value_en, language, value_language)

        for key in english:
            if not key.startswith(prefix):
                report.error(f"{name}.xml", f"key {key} does not start with {prefix}")
            if key not in used:
                report.error(f"{name}.xml", f"key {key} is not used in the code")

    # Cyrillic is normal in Russian and Ukrainian only.
    for name in FILES:
        for language, values in languages.get(name, {}).items():
            if language in CYRILLIC_LANGUAGES:
                continue
            where = f"{name}.xml [{language}]"
            for key, (_, value) in values.items():
                if key in ALLOWED_CYRILLIC:
                    continue
                for text in texts_of(value):
                    if CYRILLIC.search(text):
                        report.error(where, f"key {key} has Cyrillic in a {language} set")

    # A translation must not be the English text word for word, except for the allowed names and terms.
    for name in FILES:
        sets = languages.get(name, {})
        if BASE_LANGUAGE not in sets:
            continue
        english = sets[BASE_LANGUAGE]
        for language, values in sets.items():
            if language == BASE_LANGUAGE:
                continue
            where = f"{name}.xml [{language}]"
            for key in sorted(set(english) & set(values)):
                if key in ALLOWED_IDENTICAL:
                    continue
                kind_en, value_en = english[key]
                kind_language, value_language = values[key]
                if kind_en != kind_language:
                    continue
                if kind_en == "string":
                    if value_language.strip() == value_en.strip():
                        report.error(where, f"key {key} is the English text word for word")
                else:
                    for quantity, text in sorted(value_language.items()):
                        reference = value_en.get(quantity, value_en.get("other", ""))
                        if text.strip() == reference.strip():
                            report.error(where, f"key {key} ({quantity}) is the English text word for word")

    check_formatted_strings(report, languages)
    for name in ("strings_help", "strings_c418"):
        check_help_answers(report, languages, name)

    if report.errors:
        print(f"check-strings: {len(report.errors)} problem(s)")
        for line in report.errors:
            print(f"  - {line}")
        return 1

    count = sum(len(values.get(BASE_LANGUAGE, {})) for values in languages.values())
    print(f"check-strings: OK, {count} keys in {len(FILES)} files, {len(LANGUAGES)} languages")
    return 0


if __name__ == "__main__":
    sys.exit(main())
