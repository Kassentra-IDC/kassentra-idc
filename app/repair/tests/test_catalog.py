import sys
import unittest
import tempfile
import json
from pathlib import Path
from unittest.mock import patch
from collections import Counter
from itertools import product

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from kassentra_repair import engine as e


class CatalogTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        env = patch.dict("os.environ", HOME=temp.name)
        env.start()
        self.addCleanup(env.stop)
        self.app = e.Engine()
        self.addCleanup(self.app.db.close)
        self.call = lambda cmd, **data: self.app.call(cmd.split(), data)
        self.call("settings set", daily_limit=0)

    def test_coverage(self):
        rows = self.call("catalog list")
        self.assertEqual(len(rows), len({r["id"] for r in rows}))
        self.assertGreaterEqual(len(e.PROBES), 60)
        self.assertGreaterEqual(len(e.FIX) - 1, 25)
        counts = Counter(r["class"] for r in rows)
        for cl, n in dict(pc=70, android=45, wireless=30, peripheral=35).items():
            self.assertGreaterEqual(counts[cl], n)
            for area, level in product(
                ["hardware", "software"], ["simple", "medium", "complex"]
            ):
                result = self.call(
                    f"catalog list --class {cl} --area {area} --level {level}"
                )
                self.assertTrue(result)
                self.assertTrue(
                    all(
                        (r["class"], r["area"], r["level"]) == (cl, area, level)
                        for r in result
                    )
                )
        langs = ["en", "ru", "uk", "he", "es", "pt-BR", "de", "fr", "ar", "zh-Hans"]
        texts = {}
        for lang in langs:
            tr = json.loads((ROOT / f"catalog/i18n/{lang}.json").read_text())
            texts[lang] = tr
            self.assertEqual(set(tr), {r["id"] for r in rows})
            for r in rows:
                self.assertTrue(r["checks"] and set(r["checks"]) <= e.PROBES.keys())
                self.assertTrue(set(r["fixes"]) <= e.FIX.keys() - {e.fixes.PURGE})
                self.assertEqual(set(tr[r["id"]]), {"title", "symptoms", "advice"})
                for field in ("title", "symptoms", "advice"):
                    self.assertTrue(tr[r["id"]][field])
                self.assertIsInstance(tr[r["id"]]["title"], str)
                self.assertIsInstance(tr[r["id"]]["advice"], str)
                self.assertIsInstance(tr[r["id"]]["symptoms"], list)
                self.assertTrue(
                    all(isinstance(s, str) and s for s in tr[r["id"]]["symptoms"])
                )
        for code, lang in [
            *((lang, lang) for lang in langs),
            ("iw", "he"),
            ("pt", "pt-BR"),
            ("zh", "zh-Hans"),
            ("en-US", "en"),
            ("ru-RU", "ru"),
            ("uk-UA", "uk"),
        ]:
            result = self.call(f"catalog list --lang {code}")
            self.assertEqual(
                {r["id"]: (r["title"], r["symptoms"], r["advice"]) for r in result},
                {
                    i: (v["title"], v["symptoms"], v["advice"])
                    for i, v in texts[lang].items()
                },
            )
        self.assertEqual(
            self.call("catalog list --lang nl"), self.call("catalog list --lang en")
        )

    def test_select(self):
        found = self.call("catalog search", text="перегрев VRM", lang="ru")
        self.assertIn("VRM", found[0]["title"])
        cid = self.call(
            "case new --target local", problems=[found[0]["id"]], checks=["linux_ram"]
        )["case_id"]
        c = self.call("case status " + cid)
        self.assertIn("linux_ram", c["checks"])
        self.assertIn("linux_thermal", c["checks"])
        with self.assertRaises(e.Error):
            self.call("case new --target local", checks=["linux_mouse"])
        with self.assertRaises(e.Error):
            self.call("case new --target local", checks=["android_ram"])
        with self.assertRaises(e.Error):
            self.call("case new --target local", problems=["id;echo"])

    def test_ranking(self):
        self.call("settings set", daily_limit=1)
        with patch.object(
            e.planner, "agent", return_value={"ids": ["wireless_noise"]}
        ) as agent:
            hits = self.call("catalog search", lang="en", text="USB password=secret123")
            self.assertEqual(hits[0]["id"], "wireless_noise")
            self.assertNotIn("secret123", agent.call_args.args[1])

    def test_only_selected(self):
        cid = self.call("case new --target local", checks=["linux_ram"])["case_id"]
        with (
            patch.object(self.app, "spawn"),
            patch.object(
                e,
                "probe",
                side_effect=lambda t, k: dict(
                    area=e.PROBES[k][1], skill=k, status="ok", facts={"major": 13}
                ),
            ) as probe,
        ):
            self.call("case run " + cid)
            self.app.work(cid, self.app.get("case", cid)["ticket"])
            self.assertEqual(
                {call.args[1] for call in probe.call_args_list},
                {"linux_release", "linux_ram"},
            )
            self.assertEqual(self.call("case status " + cid)["state"], "done")
