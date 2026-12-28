import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import re
import subprocess
import sys
import time
from .runtime import ROOT, require, Error, execute, platform, clean
from .text import Text
from .store import Store, uid, LOCAL, KINDS, DEFAULTS
from .library import PROBES, FIX, check, definition, localized_title
from .probes import probe
from . import fixes, planner, catalog


def online(t):
    if t["reach"] == "local":
        return True
    try:
        execute(t, "1" if t["kind"] == "windows" else ["echo", "1"], 3)
        return True
    except Error:
        return False


def lang_ok(s):
    return re.fullmatch("[a-z]{2}(-[A-Za-z]{2,4})?", s)


def version(report):
    d = next(
        (r["facts"] for r in report if r["area"] == "version" and r["status"] == "ok"),
        {},
    )
    return ".".join(str(int(x)) for x in d.values()) or "unknown"


def elapsed(start):
    return round((time.monotonic() - start) * 1000)


class Engine(Store):
    def __init__(self):
        super().__init__()
        cutoff = time.time() - 14 * 86400
        with self.transaction():
            for c in self.rows("case"):
                key = c["id"]
                if c["state"] not in ("done", "rolled_back", "failed") and c["created"] < cutoff:
                    self.db.execute("DELETE FROM photos WHERE id=?", (key,))
                    self.drop("case", key)
                elif not c.get("busy"):
                    # Older releases retained images even after diagnosis.
                    if self.db.execute("DELETE FROM photos WHERE id=?", (key,)).rowcount:
                        self.put("case", key, dict(c, had_photo=True))

    @contextmanager
    def transaction(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def target(self, key):
        return LOCAL if key == "local" else self.get("target", key)

    def targets(self, op, d):
        if not op:
            items = [LOCAL, *self.rows("target")]
            with ThreadPoolExecutor(8) as pool:
                return [
                    dict(
                        id=t["id"],
                        kind=t["kind"],
                        reach=t["reach"],
                        name=t["name"],
                        online=ok,
                    )
                    for t, ok in zip(items, pool.map(online, items))
                ]
        key = d.get("id", uid())
        require(re.fullmatch("[A-Za-z0-9_-]{1,64}", key) and key != "local")
        if op == "remove":
            self.target(key)
            require(
                not any(
                    c["target"] == key and (c["busy"] or c["snapshots"])
                    for c in self.rows("case")
                ),
                "busy",
            )
            self.drop("target", key)
            return {}
        require(
            op == "add"
            and not self.get("target", key, {})
            and len(self.rows("target")) < 24
        )
        kind = d["kind"]
        reach = d["reach"]
        require(kind in KINDS and reach == ("adb" if kind == "android" else "ssh"))
        field = "alias" if reach == "ssh" else "serial"
        require(set(d) <= {"id", "name", "kind", "reach", field})
        require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:-]{0,95}", d[field]))
        if reach == "ssh":
            from pathlib import Path

            path = Path.home() / ".ssh/config"
            require(
                path.is_file()
                and any(
                    d[field] in line.split("#")[0].split()[1:]
                    for line in path.read_text().splitlines()
                    if line.strip().lower().startswith(("host ", "host\t"))
                ),
                "unknown_alias",
            )
        t = dict(
            id=key,
            kind=kind,
            reach=reach,
            name=clean(d.get("name", key))[:80],
            **{field: d[field]},
        )
        self.put("target", key, t)
        return t

    def skills(self, op, k, lang=""):
        def named(spec):
            item = dict(spec)
            name = localized_title(item, lang)
            item["title"] = name
            item["name"] = name
            return item

        if op == "drafts":
            return [d for d in self.rows("draft") if not d["approved"]]
        if op == "list":
            return [named(dict(definition(i)[0], **self.flag(i))) for i in [*PROBES, *FIX]] + [
                d for d in self.rows("draft") if d["approved"]
            ]
        require(op in ("show", "approve", "disable"))
        if k.startswith("draft_"):
            draft = self.get("draft", k)
            if op != "show":
                draft.update(approved=op == "approve", disabled=op == "disable")
                self.put("draft", k, draft)
            return draft
        require(k in PROBES or k in FIX, "not_found")
        if op != "show":
            self.put("flags", k, dict(disabled=op == "disable", failures=0))
        return named(dict(definition(k)[0], **self.flag(k)))

    def scan(self, t, quick=False, selected=None):
        keys = [
            k
            for k, (os, area, _, _) in PROBES.items()
            if (not selected or k in selected)
            and os == platform(t)
            and not self.flag(k)["disabled"]
            and (
                not quick
                or area
                in {
                    "disk",
                    "smart",
                    "space",
                    "memory",
                    "temperature",
                    "load",
                    "boot",
                    "updates",
                    "network",
                    "battery",
                    "wifi",
                }
            )
        ]

        def read(k):
            start = time.monotonic()
            check(k, t)
            return (probe(t, k, True) if quick else probe(t, k)), elapsed(start)

        with ThreadPoolExecutor(8) as pool:
            results = list(pool.map(read, keys))
        with self.transaction():
            for r, ms in results:
                # Missing utilities and unsupported metrics aren't skill failures.
                if r["status"] != "unknown" or r["facts"]:
                    self.record(r["skill"], r["status"] != "unknown", ms)
        return [r for r, _ in results]

    def call(self, args, d):
        require(type(d) == dict and args)
        group, op, key = (*args, "", "")[:3]
        if args == ["version"]:
            return dict(version="1.0.3", schema=1)
        if args[:2] == ["catalog", "list"]:
            return catalog.listing(args[2:], self.settings()["lang"])
        if args == ["catalog", "search"]:
            return catalog.search(self, d)
        if group == "quick":
            require(len(args) == 3 and op == "--target")
            return self.scan(self.target(key), True)
        if args == ["targets"]:
            return self.targets("", d)
        with self.transaction():
            if group == "targets":
                return self.targets(op, d)
            if group == "skills":
                rest = list(args[1:])
                lang = ""
                if "--lang" in rest:
                    at = rest.index("--lang")
                    require(at + 1 < len(rest), "bad_arguments")
                    lang = rest[at + 1]
                    rest = rest[:at] + rest[at + 2:]
                require(len(rest) <= 2, "bad_arguments")
                return self.skills(rest[0] if rest else "", rest[1] if len(rest) > 1 else "", lang)
            if group == "memory":
                return self.memory(op, d)
            if group == "settings":
                if op == "set":
                    require(d.keys() <= DEFAULTS.keys())
                    cfg = dict(self.get("settings", "main", DEFAULTS), **d)
                    require(
                        cfg["model"] in planner.MODELS
                        and type(cfg["daily_limit"]) == int
                        and 0 <= cfg["daily_limit"] <= 1000
                        and lang_ok(cfg["lang"])
                    )
                    self.put("settings", "main", cfg)
                require(op in ("get", "set"))
                return self.settings()
            require(group == "case", "unknown_command")
            if op == "new":
                require(len(args) == 4 and key == "--target")
                t = self.target(args[3])
                text = clean(d.get("text", ""))
                lang = d.get("lang", self.settings()["lang"])
                require(lang_ok(lang))
                picked, checks, changes = catalog.selection(t, d, lang)
                require(text.strip() or checks)
                topics = planner.topics(text)
                if any(
                    r["id"]
                    in (
                        "wireless_router",
                        "wireless_mesh",
                        "wireless_dfs",
                        "wireless_wpa",
                        "wireless_guest",
                    )
                    for r in picked
                ):
                    topics.append("advice")
                for k in changes:
                    if FIX[k].area not in topics:
                        topics.append(FIX[k].area)
                if not text:
                    text = ", ".join(r["title"] for r in picked)[:600] or ", ".join(
                        checks
                    )
                cid = uid()
                self.put(
                    "case",
                    cid,
                    dict(
                        id=cid,
                        case_id=cid,
                        device=t,
                        target=t["id"],
                        lang=lang,
                        text=text,
                        areas=topics,
                        checks=checks,
                        problems=[r["id"] for r in picked],
                        suggested=changes,
                        created=int(time.time()),
                        state="diagnosing",
                        progress=0,
                        busy=False,
                        report=[],
                        plan={"steps": [], "estimated": 0},
                        photo_request=None,
                        result=None,
                        snapshots=[],
                        options={},
                        selected=[],
                        cancel=False,
                    ),
                )
                return dict(case_id=cid)
            if op == "list":
                return [
                    {
                        k: c[k]
                        for k in (
                            "case_id",
                            "target",
                            "text",
                            "created",
                            "state",
                            "progress",
                        )
                    }
                    for c in self.rows("case")
                ]
            c = self.get("case", key)
            if op == "status":
                return self.public(c)
            if op == "cancel":
                require(
                    c["state"] not in ("done", "rolled_back", "failed"), "invalid_state"
                )
                c["cancel"] = True
                if not c["busy"]:
                    c.update(state="failed", result="cancelled")
                self.put("case", key, c)
                return self.public(c)
            require(not c["busy"], "busy")
            if op == "delete":
                self.db.execute("DELETE FROM photos WHERE id=?", (key,))
                self.drop("case", key)
                return {}
            require(c["device"] == self.target(c["target"]), "target_changed")
            if op == "run":
                require(
                    c["state"] == "diagnosing" and not c["progress"], "invalid_state"
                )
            elif op == "photo":
                require(
                    c["state"] in ("need_photo", "diagnosing") and not c["cancel"],
                    "invalid_state",
                )
                try:
                    raw = base64.b64decode(d["base64"], validate=True)
                except ValueError:
                    raise Error("photo_format") from None
                require(0 < len(raw) <= 8388608, "photo_size")
                require(
                    (
                        d["mime"] == "image/jpeg"
                        and raw.startswith(b"\xff\xd8\xff")
                        and raw.endswith(b"\xff\xd9")
                    )
                    or (
                        d["mime"] == "image/png"
                        and raw.startswith(b"\x89PNG\r\n\x1a\n")
                        and raw.endswith(b"IEND\xaeB`\x82")
                    ),
                    "photo_format",
                )
                self.db.execute(
                    "INSERT OR REPLACE INTO photos VALUES(?,?,?)", (key, d["mime"], raw)
                )
                model = self.settings()["model"]
                require(d.get("model", model) == model, "model_changed")
                c.update(state="diagnosing", photo_request=None, had_photo=True, photo_model=model)
            elif op == "consent":
                require(
                    c["state"] in ("waiting_consent", "plan_ready") and not c["cancel"],
                    "invalid_state",
                )
                ids = d["steps"]
                require(
                    type(ids) == list
                    and ids
                    and len(set(ids)) == len(ids)
                    and set(ids) <= c["options"].keys()
                    and type(d["no_rollback_ok"]) == bool,
                    "invalid_consent",
                )
                c["consent"] = ids
                c["selected"] = [c["options"][i]["id"] for i in ids]
                if fixes.PURGE in c["selected"]:
                    require(
                        d["no_rollback_ok"] and len(ids) == 1, "no_rollback_required"
                    )
                c["no_rollback_ok"] = d["no_rollback_ok"]
                for k in c["selected"]:
                    self.authorize(k, c)
                c.update(state="fixing", progress=65)
            elif op == "rollback":
                require(
                    c["snapshots"] and c["state"] in ("failed", "done"), "invalid_state"
                )
                c.update(state="fixing", cancel=False)
            else:
                raise Error("unknown_command")
            if op in ("consent", "rollback"):
                require(
                    not any(
                        x["busy"]
                        and x["target"] == c["target"]
                        and x["state"] in ("fixing", "verifying")
                        for x in self.rows("case")
                    ),
                    "busy",
                )
            c.update(busy=True, job=op, ticket=uid())
            self.put("case", key, c)
            self.spawn(key, c["ticket"])
            return self.public(c)

    def public(self, c):
        return {
            k: v
            for k, v in c.items()
            if k
            not in (
                "contexts",
                "before",
                "claimed",
                "device",
                "snapshots",
                "options",
                "ticket",
                "job",
                "cancel",
                "consent",
                "busy",
            )
        }

    def spawn(self, cid, ticket):
        subprocess.Popen(
            [sys.executable, "-EBs", "-m", "kassentra_repair.worker", cid, ticket],
            cwd=ROOT,
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def save(self, c, **kw):
        with self.transaction():
            old = self.get("case", c["id"])
            require(old.get("ticket") == c["ticket"], "stale_job")
            c.update(kw, cancel=old["cancel"])
            self.put("case", c["id"], c)

    def authorize(self, k, c):
        require(not self.flag(k)["disabled"], "disabled")
        check(k, c["device"], "apply")
        require("advice" not in c["areas"], "advice_only")

    def expired(self, t):
        for past in self.rows("case"):
            if past["device"] != t or past["busy"] or past["state"] != "done":
                continue
            for snap in past["snapshots"]:
                k = snap["k"]
                if FIX[k].read or k == fixes.PURGE:
                    continue
                check(k, t, "snapshot")
                p = snap["p"]
                if fixes.quarantine(t, k, "eligible", p["item"], past["id"]):
                    yield dict(p, source=k, case=past["id"])

    def purge(self, c, p):
        require(
            c.get("no_rollback_ok") and c["selected"] == [fixes.PURGE],
            "no_rollback_required",
        )
        t = c["device"]
        require(p in self.expired(t), "changed")
        source = p["source"]
        case = p["case"]
        require(fixes.quarantine(t, source, "expire", p["item"], case), "changed")
        require(
            not fixes.quarantine(t, source, "check", p["item"], case),
            "verification_failed",
        )
        old = self.get("case", case)
        old["snapshots"] = [
            s for s in old["snapshots"] if s["p"].get("item") != p["item"]
        ]
        self.put("case", case, old)

    def diagnose(self, c):
        t = c["device"]
        self.save(c, progress=10)
        report = self.scan(t, selected=c["checks"])
        c["version"] = version(report)
        similar = self.similar(c)
        c["similar"] = [x["id"] for x in similar]
        areas = c["areas"]
        choices = []
        c["before"] = {}
        c["contexts"] = {}
        if "advice" not in areas and c["version"] != "unknown":
            for k, f in FIX.items():
                if c["problems"] and k not in c["suggested"]:
                    continue
                if f.os != platform(t) or self.flag(k)["disabled"]:
                    continue
                if f.area not in areas and not any(
                    r["area"] == f.area and r["status"] in ("warn", "bad")
                    for r in report
                ):
                    continue
                if "quarantine" in areas and k != fixes.PURGE:
                    continue
                if k == fixes.PURGE:
                    check(k, t, "eligible")
                    choices.extend(dict(id=k, params=p) for p in self.expired(t))
                    continue
                check(k, t, "snapshot")
                try:
                    if f.read:
                        ctx = fixes.context(t, k)
                        c["contexts"][k] = ctx
                        c["before"][k] = fixes.snapshot(
                            dict(t, scheme=ctx), k, {}, c["id"]
                        )
                        choices.append(dict(id=k, params={}))
                    else:
                        for row in fixes.quarantine(t, k, "list"):
                            choices.append(dict(id=k, params=row))
                except (Error, ValueError):
                    pass
        self.save(c, progress=45)
        require(not c["cancel"], "cancelled")
        preferred = [k for x in similar if x["success"] for k in x["steps"]]
        c["recipes"] = []
        available = {x["id"] for x in choices}
        for draft in self.rows("draft"):
            if (
                draft["approved"]
                and not draft["disabled"]
                and draft["kind"] == t["kind"]
                and draft["version"] == c["version"]
                and set(draft["steps"]) <= available
                and set(draft["steps"]) & set(preferred)
            ):
                c["recipes"].append(draft["id"])
                preferred = draft["steps"] + preferred
        choices.sort(
            key=lambda x: (
                preferred.index(x["id"]) if x["id"] in preferred else len(preferred)
            )
        )
        selected = choices
        photo = self.db.execute(
            "SELECT mime,image FROM photos WHERE id=?", (c["id"],)
        ).fetchone()
        request = "screen" if "photo" in areas else ""
        summary = ""
        c["planner"] = "rules"
        if self.reserve():
            model = c["photo_model"] if photo and "photo_model" in c else self.settings()["model"]
            try:
                selected, summary, request = planner.ask(
                    model,
                    c["lang"],
                    areas,
                    report,
                    choices,
                    [dict(steps=x["steps"], success=x["success"], **({"note": x["note"]} if x.get("note") else {})) for x in similar],
                    photo,
                )
                c["planner"] = model
            except (ValueError, Error, TypeError, KeyError, IndexError, OSError) as ex:
                c["model_error"] = str(ex) if isinstance(ex, Error) else "bad_plan"
        else:
            c["model_error"] = "daily_limit"
        if photo:
            self.db.execute("DELETE FROM photos WHERE id=?", (c["id"],))
        ru = c["lang"] == "ru"
        tr = Text(c["lang"])
        for r in report:
            tr.report(r)
        c["advice"] = planner.advice(report, areas, ru)
        c["advice"].extend(
            dict(area=r["id"], text=r["advice"])
            for r in catalog.entries(c["lang"])
            if r["id"] in c["problems"]
        )
        c["summary"] = summary or tr.words[0]
        c["report"] = report
        if photo and summary:
            c["findings"] = planner.topics(summary) or ["photo"]
            self.experience(c, False)
        if request and not photo:
            what = tr.area(request)
            c["photo_request"] = dict(what=what, why=tr.words[5])
            self.save(c, state="need_photo", progress=50)
            return
        steps = []
        for choice in selected:
            k = choice["id"]
            f = FIX[k]
            sid = uid()
            c["options"][sid] = choice
            title = tr.title(k, f)
            if choice["params"]:
                title += f" {choice['params']['item']} ({choice['params']['bytes']} B)"
            rollback = tr.words[4 if k == fixes.PURGE else 2 if f.read else 3]
            tested = c["version"] in definition(k)[0]["versions"] and any(
                x["success"]
                and k in x["steps"]
                and x["version"] == c["version"]
                and x["kind"] == t["kind"]
                for x in similar
            )
            why = tr.words[6] + " · " + tr.area(f.area)
            if ru:
                why = planner.reason(k, f.area)
            if not tested:
                why += " · " + tr.words[11]
            changes = [t["name"] + " · " + title]
            if k in c["before"]:
                changes.append(c["before"][k] + " → " + f.value)
            steps.append(
                dict(
                    no_rollback=k == fixes.PURGE,
                    id=sid,
                    skill=k,
                    title=title,
                    why=why,
                    risk=f.risk,
                    changes=changes,
                    rollback=rollback,
                    needs=list(f.needs),
                    params=choice["params"],
                    tested=tested,
                )
            )
        c["plan"] = dict(
            steps=steps,
            estimated=len(steps) * 10,
            bytes=sum(s["params"].get("bytes", 0) for s in steps),
        )
        self.save(
            c,
            state="waiting_consent" if steps else "done",
            progress=60 if steps else 100,
            result=None if steps else c["summary"],
        )

    def current_version(self, t):
        k = platform(t) + "_release"
        check(k, t)
        require(not self.flag(k)["disabled"], "disabled")
        return version([probe(t, k)])

    def apply(self, c):
        t = c["device"]
        require(
            c["version"] != "unknown" and self.current_version(t) == c["version"],
            "version_changed",
        )
        for sid in c["consent"]:
            choice = c["options"][sid]
            k, p = choice["id"], choice["params"]
            self.save(c, state="fixing")
            require(not c["cancel"], "cancelled")
            self.authorize(k, c)
            start = time.monotonic()
            try:
                if k == fixes.PURGE:
                    self.purge(c, p)
                    self.record(k, True, elapsed(start))
                    continue
                t = fixes.bound(c["device"], k, c["contexts"].get(k, ""))
                old = fixes.snapshot(t, k, p, c["id"])
                require(old == c["before"].get(k, "present"), "changed")
                c["snapshots"].append(dict(k=k, p=p, old=old))
                self.save(c)
                require(not c["cancel"], "cancelled")
                self.authorize(k, c)
                fixes.write(t, k, p, c["id"], old)
                self.save(c, state="verifying", progress=85)
                fixes.verify(t, k, p, c["id"], old)
            except Exception:
                self.record(k, False, elapsed(start))
                raise
            self.record(k, True, elapsed(start))
            require(not c["cancel"], "cancelled")
        self.recipe_result(c, True)
        self.experience(c, True)
        self.save(c, state="done", progress=100, result=Text(c["lang"]).words[1])

    def recipe_result(self, c, success):
        for key in c.get("recipes", []):
            draft = self.get("draft", key, {})
            if draft and draft["steps"] == c["selected"]:
                draft["failures"] = 0 if success else draft.get("failures", 0) + 1
                if draft["failures"] >= 2:
                    draft["disabled"] = True
                self.put("draft", key, draft)

    def reverse(self, c):
        t = c["device"]
        for s in reversed(c["snapshots"][:]):
            try:
                k, p, old = s["k"], s["p"], s["old"]
                check(k, t, "rollback")
                t = fixes.bound(c["device"], k, c["contexts"].get(k, ""))
                fixes.write(t, k, p, c["id"], old, True)
                fixes.verify(t, k, p, c["id"], old, True)
                c["snapshots"].remove(s)
                self.save(c)
            except Exception:
                continue
        self.recipe_result(c, False)
        self.experience(c, False)
        self.save(
            c,
            state="failed" if c["snapshots"] else "rolled_back",
            progress=100,
            result="rollback_failed" if c["snapshots"] else "rolled_back",
        )

    def work(self, cid, ticket):
        with self.transaction():
            c = self.get("case", cid)
            require(
                c["busy"] and c["ticket"] == ticket and not c.get("claimed"),
                "stale_job",
            )
            c["claimed"] = True
            self.put("case", cid, c)
        try:
            if c["job"] == "rollback":
                require(
                    self.current_version(c["device"]) == c["version"], "version_changed"
                )
                self.reverse(c)
            elif c["job"] == "consent":
                self.apply(c)
            else:
                self.diagnose(c)
        except Exception as ex:
            c["error"] = str(ex) if isinstance(ex, Error) else "operation_failed"
            if c["job"] == "consent" and c["snapshots"]:
                self.reverse(c)
            else:
                if c["job"] == "consent":
                    self.recipe_result(c, False)
                    self.experience(c, False)
                self.save(c, state="failed", result=c["error"])
        finally:
            if c["job"] == "photo":
                self.db.execute("DELETE FROM photos WHERE id=?", (cid,))
            c.pop("claimed", None)
            if c["cancel"] and c["state"] in (
                "need_photo",
                "waiting_consent",
                "diagnosing",
            ):
                c.update(state="failed", result="cancelled")
            self.save(c, busy=False)
