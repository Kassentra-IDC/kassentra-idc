import datetime
import json
from pathlib import Path
import sqlite3
import uuid
from .runtime import require, Error, clean_note
from .planner import PATTERNS
from .library import PROBES, FIX


def uid():
    return uuid.uuid4().hex


def day():
    return datetime.date.today().isoformat()


KINDS = ("linux", "steamos", "server", "windows", "android")
DEFAULTS = dict(model="codex", daily_limit=5, lang="ru")
LOCAL = dict(id="local", name=__import__("platform").node() or "local", kind="linux", reach="local")


class Store:
    def __init__(self):
        self.path = Path.home() / ".local/state/kassentra-repair"
        self.path.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path.chmod(0o700)
        self.db = sqlite3.connect(
            self.path / "memory.sqlite", timeout=3, isolation_level=None
        )
        self.db.execute("PRAGMA secure_delete=ON")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS docs(bucket TEXT,id TEXT,data TEXT,PRIMARY KEY(bucket,id));
        CREATE TABLE IF NOT EXISTS photos(id TEXT PRIMARY KEY,mime TEXT,image BLOB);
        CREATE TABLE IF NOT EXISTS budget(day TEXT PRIMARY KEY,used INTEGER);
        CREATE TABLE IF NOT EXISTS attempts(skill TEXT,success INTEGER,ms INTEGER);
        """)

    def get(self, b, k, default=None):
        r = self.db.execute(
            "SELECT data FROM docs WHERE bucket=? AND id=?", (b, k)
        ).fetchone()
        if r:
            return json.loads(r[0])
        if default is not None:
            return default
        raise Error("not_found")

    def put(self, b, k, d):
        self.db.execute(
            "INSERT OR REPLACE INTO docs VALUES(?,?,?)", (b, k, json.dumps(d))
        )

    def drop(self, b, k):
        self.db.execute("DELETE FROM docs WHERE bucket=? AND id=?", (b, k))

    def rows(self, b):
        return [
            json.loads(x[0])
            for x in self.db.execute(
                "SELECT data FROM docs WHERE bucket=? ORDER BY rowid DESC", (b,)
            )
        ]

    def settings(self):
        row = self.db.execute(
            "SELECT used FROM budget WHERE day=?", (day(),)
        ).fetchone()
        return dict(
            self.get("settings", "main", DEFAULTS), used_today=row[0] if row else 0
        )

    def reserve(self):
        limit = self.settings()["daily_limit"]
        if not limit:
            return False
        return bool(
            self.db.execute(
                """INSERT INTO budget VALUES(?,1)
            ON CONFLICT(day) DO UPDATE SET used=used+1 WHERE used<?""",
                (day(), limit),
            ).rowcount
        )

    def flag(self, k):
        return self.get("flags", k, dict(disabled=False, failures=0))

    def record(self, k, ok, ms):
        self.db.execute("INSERT INTO attempts VALUES(?,?,?)", (k, int(ok), ms))
        flag = self.flag(k)
        flag["failures"] = 0 if ok else flag["failures"] + 1
        if flag["failures"] >= 2:
            flag["disabled"] = True
        self.put("flags", k, flag)

    def stats(self):
        return [
            dict(id=k, success=ok, failures=n - ok, total_ms=ms)
            for k, ok, n, ms in self.db.execute(
                "SELECT skill,sum(success),count(*),sum(ms) FROM attempts GROUP BY skill ORDER BY skill"
            )
        ]

    def experience(self, c, success):
        entry = dict(
            id=c["id"],
            kind=c["device"]["kind"],
            target=c["target"],
            version=c["version"],
            symptoms=c["areas"],
            findings=c.get("findings", []),
            steps=c["selected"],
            success=success,
        )
        self.put("experience", c["id"], entry)
        if success:
            self.put(
                "draft",
                "draft_" + c["id"],
                dict(
                    id="draft_" + c["id"],
                    kind=entry["kind"],
                    version=entry["version"],
                    steps=entry["steps"],
                    approved=False,
                    disabled=False,
                ),
            )
        else:
            self.drop("draft", "draft_" + c["id"])

    def similar(self, c):
        scored = []
        for x in self.rows("experience"):
            overlap = len(set(c["areas"]) & set(x["symptoms"]))
            if overlap and x["kind"] == c["device"]["kind"]:
                scored.append(
                    (
                        overlap
                        + int(x["target"] == c["target"])
                        + int(x["version"] == c["version"]),
                        x,
                    )
                )
        return [x for _, x in sorted(scored, key=lambda pair: -pair[0])[:5]]

    def memory(self, op, d):
        if op == "stats":
            db_file = self.path / "memory.sqlite"
            return dict(
                skills=self.stats(),
                cases=len(self.rows("case")),
                experience=len(self.rows("experience")),
                size=db_file.stat().st_size if db_file.exists() else 0,
                **self.settings(),
            )
        if op == "add":
            # A finished case written by hand (for example after the owner fixed it with the AI): what was seen,
            # what helped, in a short note. Data only: it never runs anything.
            require(
                set(d) <= {"kind", "target", "version", "symptoms", "findings", "steps", "success", "note"}
                and d.get("kind") in KINDS
                and type(d.get("success")) == bool
            )
            import re

            target = d.get("target", "manual")
            version = str(d.get("version", "unknown"))
            require(re.fullmatch("[A-Za-z0-9_-]{1,64}", target) and re.fullmatch(r"unknown|[0-9.]{1,20}", version))
            symptoms, findings, steps = d.get("symptoms", []), d.get("findings", []), d.get("steps", [])
            require(
                type(symptoms) == list and set(symptoms) <= PATTERNS.keys() and symptoms
                and type(findings) == list and set(findings) <= PATTERNS.keys()
                and type(steps) == list and set(steps) <= FIX.keys()
            )
            note = d.get("note", "")
            require(isinstance(note, str) and len(note) <= 600)
            entry = dict(id=uid(), kind=d["kind"], target=target, version=version, symptoms=symptoms,
                         findings=findings, steps=steps, success=d["success"])
            if note:
                entry["note"] = clean_note(note)
            self.put("experience", entry["id"], entry)
            return dict(id=entry["id"])
        if op == "notes":
            return [
                dict(id=x["id"], kind=x["kind"], symptoms=x["symptoms"], success=x["success"], note=x["note"])
                for x in self.rows("experience")
                if x.get("note")
            ]
        if op == "export":
            path = self.path / ("experience-" + uid() + ".json")
            with path.open("x") as f:
                json.dump(
                    dict(
                        schema=1,
                        experience=self.rows("experience"),
                        attempts=self.db.execute("SELECT * FROM attempts").fetchall(),
                    ),
                    f,
                )
            return dict(path=str(path))
        if op == "import":
            if "path" in d:
                path = Path(d["path"])
                require(
                    path.is_absolute()
                    and path.suffix == ".json"
                    and path.is_file()
                    and not path.is_symlink()
                    and path.stat().st_size <= 8388608
                )
                d = json.loads(path.read_bytes())
            require(set(d) == {"schema", "experience", "attempts"} and d["schema"] == 1)
            import re

            for x in d["experience"]:
                x.setdefault("findings", [])
                require(
                    type(x["findings"]) == list
                    and set(x["findings"]) <= PATTERNS.keys()
                )
                note = x.pop("note", "")
                require(isinstance(note, str) and len(note) <= 600)
                if note:
                    x["note"] = clean_note(note)
                require(
                    set(x) - {"note"}
                    == {
                        "findings",
                        "id",
                        "kind",
                        "target",
                        "version",
                        "symptoms",
                        "steps",
                        "success",
                    }
                    and x["kind"] in KINDS
                    and type(x["success"]) == bool
                )
                require(
                    re.fullmatch("[a-f0-9]{32}", x["id"])
                    and re.fullmatch("[A-Za-z0-9_-]{1,64}", x["target"])
                    and re.fullmatch(r"unknown|[0-9.]{1,20}", x["version"])
                )
                require(
                    type(x["symptoms"]) == list
                    and set(x["symptoms"]) <= PATTERNS.keys()
                    and type(x["steps"]) == list
                    and set(x["steps"]) <= FIX.keys()
                )
                if not self.get("experience", x["id"], {}):
                    self.put("experience", x["id"], x)
            for k, ok, ms in d["attempts"]:
                require(k in FIX or k in PROBES)
                require(
                    type(ok) == int
                    and ok in (0, 1)
                    and type(ms) == int
                    and 0 <= ms <= 3600000
                )
                self.db.execute("INSERT INTO attempts VALUES(?,?,?)", (k, ok, ms))
            return dict(imported=len(d["experience"]))
        if op == "forget":
            require(d.get("confirm") == "FORGET", "confirmation_required")
            require(not any(c["busy"] for c in self.rows("case")), "busy")
            for table in ("docs", "photos", "attempts"):
                self.db.execute("DELETE FROM " + table)
            for p in self.path.glob("experience-*.json"):
                p.unlink()
            return {}
        raise Error("unknown_command")
