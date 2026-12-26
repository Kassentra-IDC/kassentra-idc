import json
import re
from .runtime import ROOT, require, Error, platform, clean
from .library import PROBES, FIX
from . import planner

DIR = ROOT / "catalog"
LANGUAGES = {
    "en": "en",
    "ru": "ru",
    "uk": "uk",
    "he": "he",
    "iw": "he",
    "es": "es",
    "pt-br": "pt-BR",
    "pt": "pt-BR",
    "de": "de",
    "fr": "fr",
    "ar": "ar",
    "zh-hans": "zh-Hans",
    "zh": "zh-Hans",
}


def language(lang):
    code = lang.strip().replace("_", "-").lower()
    return LANGUAGES.get(code) or LANGUAGES.get(code.split("-")[0], "en")


def entries(lang):
    texts = json.loads((DIR / "i18n" / (language(lang) + ".json")).read_text())
    return [
        dict(row, **texts[row["id"]])
        for row in json.loads((DIR / "problems.json").read_text())
    ]


def listing(options, lang):
    require(len(options) % 2 == 0)
    filters = {}
    for key, value in zip(options[::2], options[1::2]):
        require(key in ("--class", "--area", "--level", "--lang"))
        filters[key[2:]] = value
    rows = entries(filters.pop("lang", lang))
    return [r for r in rows if all(r[k] == v for k, v in filters.items())]


def words(s):
    return {
        w[:5]
        for w in re.findall(r"[\w]+", s.casefold().replace("ё", "е"))
        if len(w) > 1
    }


def search(app, data):
    query = words(clean(data["text"]))
    require(query)
    cfg = app.settings()
    rows = entries(data.get("lang", cfg["lang"]))
    scored = []
    public = set()
    for r in rows:
        matched = query & words(r["title"] + " " + " ".join(r["symptoms"]))
        if matched:
            public.update(matched)
            scored.append((sum(len(w) for w in matched), r))
    hits = [r for _, r in sorted(scored, key=lambda x: -x[0])[:25]]
    if len(hits) > 1 and app.reserve():
        prompt = (
            'Rank relevant diagnostic topics. Return JSON {"ids":["id"]} using only the provided ids. No tools. '
            + json.dumps(
                dict(words=sorted(public), options={r["id"]: r["title"] for r in hits})
            )
        )
        try:
            answer = planner.agent(cfg["model"], prompt, None, timeout=9)
            ids = answer["ids"]
            require(
                set(answer) == {"ids"}
                and type(ids) == list
                and len(ids) == len(set(ids))
                and set(ids) <= {r["id"] for r in hits}
            )
            hits.sort(key=lambda r: ids.index(r["id"]) if r["id"] in ids else len(ids))
        except (KeyError, ValueError, TypeError, Error, OSError):
            pass
    return hits


def selection(t, d, lang):
    problems = d.get("problems", [])
    manual = d.get("checks", [])
    require(type(problems) == type(manual) == list)
    require(
        all(k in PROBES and PROBES[k][0] == platform(t) for k in manual),
        "invalid_check",
    )
    lookup = {r["id"]: r for r in entries(lang)}
    require(
        all(i in lookup and t["kind"] in lookup[i]["os"] for i in problems),
        "invalid_problem",
    )
    picked = [lookup[i] for i in dict.fromkeys(problems)]
    checks = list(manual)
    changes = []
    for row in picked:
        checks.extend(k for k in row["checks"] if PROBES[k][0] == platform(t))
        changes.extend(k for k in row["fixes"] if FIX[k].os == platform(t))
    if manual or problems:
        checks.append(platform(t) + "_release")
    return picked, list(dict.fromkeys(checks)), changes
