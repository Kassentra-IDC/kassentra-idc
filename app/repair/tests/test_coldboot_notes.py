import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from kassentra_repair import engine as e
from kassentra_repair import library, probes


class ColdBootTest(unittest.TestCase):
    def test_parser_counts_hangs(self):
        # boot, framebuffer seen (-1: start of the boot no longer in the journal), clean end
        out = "-5 -1 1\n-4 0 0\n-3 1 1\n-2 1 1\n-1 1 1\n0 1 0\n"
        facts = probes.coldboot(out)
        self.assertEqual(facts, {"boots_checked": 6, "boots_unknown": 1, "no_framebuffer": 1,
                                 "unclean_ends": 1, "suspect_hangs": 1})
        self.assertEqual(probes.severity(facts), "warn")
        ok = probes.coldboot("-2 1 1\n-1 1 1\n0 1 0\n")
        self.assertEqual(ok["suspect_hangs"], 0)
        self.assertEqual(probes.severity(ok), "ok")
        # the running boot has no shutdown yet: it is never counted as unclean
        self.assertEqual(probes.coldboot("0 0 0\n")["suspect_hangs"], 0)

    def test_skill_is_read_only_and_checked(self):
        spec = library.check("linux_coldboot")
        self.assertEqual(spec["rights"], ["read"])
        self.assertEqual(spec["area"], "boot")
        cmd = probes.PROBES["linux_coldboot"][2]
        script = json.loads(cmd[6:])
        for bad in ("rm ", "sudo", ">", "tee", "dd "):
            self.assertNotIn(bad, script.replace(">/dev/null", "").replace("2>&1", ""), bad)

    def test_catalog_has_the_problem(self):
        problems = json.loads((ROOT / "catalog" / "problems.json").read_text())
        p = next(x for x in problems if x["id"] == "pc_boot_logo_hang")
        self.assertIn("linux_coldboot", p["checks"])
        for f in (ROOT / "catalog" / "i18n").glob("*.json"):
            self.assertIn("pc_boot_logo_hang", json.loads(f.read_text()), f.name)


class NotesTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        env = patch.dict(os.environ, HOME=d.name)
        env.start()
        self.addCleanup(env.stop)
        self.app = e.Engine()
        self.addCleanup(self.app.db.close)
        self.call = lambda s, **data: self.app.call(s.split(), data)

    def test_add_note_export_import(self):
        r = self.call("memory add", kind="steamos", target="steamos", version="3.9",
                      symptoms=["boot", "display", "gpu"], findings=["boot"], steps=[], success=True,
                      note="B650M AORUS + RX 9060 XT: freeze on logo at cold start; BIOS F37 -> F43 helped")
        self.assertRegex(r["id"], "^[a-f0-9]{32}$")
        notes = self.call("memory notes")
        self.assertEqual(len(notes), 1)
        self.assertIn("F43", notes[0]["note"])
        backup = json.loads(Path(self.call("memory export")["path"]).read_text())
        self.call("memory forget", confirm="FORGET")
        self.assertEqual(self.call("memory notes"), [])
        self.call("memory import", **backup)
        self.assertEqual(len(self.call("memory notes")), 1)

    def test_note_hides_secrets_and_rejects_bad_input(self):
        self.call("memory add", kind="linux", symptoms=["boot"], success=False,
                  note="password hunter2 and ghp_abcdefghijklmnopqrstuvwxyz123456")
        note = self.call("memory notes")[0]["note"]
        self.assertNotIn("hunter2", note)
        self.assertNotIn("ghp_", note)
        # ordinary words that only contain a keyword stay as they are
        self.call("memory add", kind="steamos", symptoms=["boot"], success=True,
                  note="загрузка обрывается без выключения; после обновления BIOS выключить Secure Boot")
        kept = [n["note"] for n in self.call("memory notes") if "Secure" in n["note"]][0]
        self.assertEqual(kept, "загрузка обрывается без выключения; после обновления BIOS выключить Secure Boot")
        for bad in (dict(kind="linux", symptoms=["boot"], success=True, note="x" * 700),
                    dict(kind="linux", symptoms=[], success=True),
                    dict(kind="linux", symptoms=["nope"], success=True),
                    dict(kind="linux", symptoms=["boot"], steps=["rm_rf"], success=True),
                    dict(kind="mac", symptoms=["boot"], success=True),
                    dict(kind="linux", symptoms=["boot"], success=True, command="reboot")):
            with self.assertRaises(e.Error, msg=str(bad)):
                self.call("memory add", **bad)


if __name__ == "__main__":
    unittest.main()
