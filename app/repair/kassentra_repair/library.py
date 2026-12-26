import json
from .runtime import ROOT, require, platform
from .probes import PROBES
from .fixes import FIX, PURGE


def titles(k):
    path = ROOT / "skills" / k / "skill.json"
    data = json.loads(path.read_text())
    value = data.get("titles")
    return dict(value) if isinstance(value, dict) else {}


def title_lang(lang):
    code = (lang or "").strip().replace("_", "-").lower()
    base = code.split("-")[0]
    if base == "iw":
        base = "he"
    return base if base in ("ru", "uk", "en") else "en"


def localized_title(spec, lang):
    names = spec.get("titles") if isinstance(spec.get("titles"), dict) else {}
    code = title_lang(lang)
    return (
        names.get(code)
        or names.get("en")
        or spec.get("title")
        or spec.get("id", "")
    )


def definition(k):
    if k in FIX:
        f = FIX[k]
        os, area, title, rights = f.os, f.area, f.title, ["read", "change", *f.needs]
        params = {} if f.read else {"item": "hex24", "bytes": "integer"}
        script = f"snapshot {k}\napply {k}\nverify {k}\nrollback {k}\n"
        if k == PURGE:
            params.update(source="skill", case="case_id")
            script = f"eligible {k}\napply {k}\nverify {k}\n"
    else:
        os, area, _, _ = PROBES[k]
        title = k.replace("_", " ")
        rights = ["read"]
        params = {}
        script = f"probe {k}\n"
    versions = {
        "linux": ["12", "13"],
        "android": ["33", "34", "35"],
        "windows": ["19045", "22631", "26100"],
    }
    return dict(
        id=k,
        kind=os,
        area=area,
        title=title,
        titles=titles(k),
        rights=rights,
        params=params,
        versions=versions[os],
    ), script


def check(k, t=None, phase="probe"):
    require(k in PROBES or k in FIX, "denied")
    policy = ROOT / "policy.json"
    require(not policy.stat().st_mode & 0o222, "unsafe_policy")
    rules = json.loads(policy.read_text())
    path = ROOT / "skills" / k
    spec, script = definition(k)
    require(
        json.loads((path / "skill.json").read_text()) == spec
        and (path / "run.ops").read_text() == script,
        "denied",
    )
    names = spec.get("titles")
    require(
        isinstance(names, dict)
        and set(names) == {"ru", "en", "uk"}
        and all(isinstance(v, str) and v.strip() for v in names.values()),
        "denied",
    )
    require(
        phase + " " + k in script.splitlines()
        and rules["grants"].get(k) == spec["rights"],
        "denied",
    )
    require(
        set(spec["rights"]) <= set(rules["allowed"])
        and (phase == "probe" or "change" in spec["rights"]),
        "denied",
    )
    if t:
        require(platform(t) == spec["kind"], "wrong_platform")
    return spec
