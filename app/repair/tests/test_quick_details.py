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
from kassentra_repair import probes

LOCAL = {"id": "local", "kind": "linux", "reach": "local", "name": "x"}
APT = """Listing...
bind9-host/stable-security 1:9.20.30-1~deb13u1 amd64 [upgradable from: 1:9.20.29-1~deb13u1]
tzdata/stable-updates 2026e-0+deb13u1 all [upgradable from: 2026c-0+deb13u1]
"""
WIRELESS = """Inter-| sta-|   Quality        |   Discarded packets               | Missed | WE
 face | tus | link level noise |  nwid  crypt   frag  retry   misc | beacon | 22
wlp3s0: 0000   56.  %s.  -256        0      0      0      0   9789        0
"""


class QuickDetailsTest(unittest.TestCase):
    def run_probe(self, key, *outputs, target=LOCAL, detail=True):
        answers = list(outputs)

        def fake(t, args, timeout=4, smart_status=False):
            value = answers.pop(0) if len(answers) > 1 else answers[0]
            if isinstance(value, Exception):
                raise value
            return value

        with patch.object(probes, "execute", fake), patch.object(probes.time, "sleep", lambda s: None):
            return probes.probe(target, key, detail)

    def test_updates_are_listed_with_versions_and_security(self):
        r = self.run_probe("linux_updates", APT)
        self.assertEqual(r["facts"], {"updates": 2})
        self.assertEqual(r["details"], [
            {"kind": "update", "name": "bind9-host", "from": "1:9.20.29-1~deb13u1", "to": "1:9.20.30-1~deb13u1", "security": True},
            {"kind": "update", "name": "tzdata", "from": "2026c-0+deb13u1", "to": "2026e-0+deb13u1", "security": False}])
        self.assertEqual(r["command"], "sudo apt update && sudo apt upgrade")

    def test_no_updates_no_command(self):
        r = self.run_probe("linux_updates", "Listing...\n")
        self.assertEqual(r["status"], "ok")
        self.assertNotIn("details", r)
        self.assertNotIn("command", r)

    def test_steamos_lists_packages_without_an_apt_command(self):
        r = self.run_probe("linux_updates", "mesa 1:26.1-1 -> 1:26.2-1\n", target=dict(LOCAL, kind="steamos"))
        self.assertEqual(r["details"], [{"kind": "update", "name": "mesa", "from": "1:26.1-1", "to": "1:26.2-1", "security": False}])
        self.assertNotIn("command", r)

    def test_windows_updates_have_titles(self):
        t = {"id": "w", "kind": "windows", "reach": "ssh", "name": "w", "alias": "w"}
        r = self.run_probe("windows_updates", "2\nS|2026-12 Cumulative Update (KB5000001)\n-|Driver 1.2\n", target=t)
        self.assertEqual(r["facts"], {"updates": 2})
        self.assertEqual([(d["name"], d["security"]) for d in r["details"]],
                         [("2026-12 Cumulative Update (KB5000001)", True), ("Driver 1.2", False)])
        self.assertEqual(self.run_probe("windows_updates", "0", target=t)["status"], "ok")

    def test_details_only_for_the_quick_check(self):
        self.assertNotIn("details", self.run_probe("linux_updates", APT, detail=False))
        self.assertNotIn("command", self.run_probe("linux_updates", APT, detail=False))
        seen = {}

        def fake(t, k, detail=False):
            seen[k] = detail
            return dict(area="boot", status="ok", facts={"boots": 1}, title_key="", advice_key="", skill=k)

        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ, HOME=d), patch.object(e, "probe", fake), \
                patch.object(e, "check", lambda *a, **k: None):
            app = e.Engine()
            app.call(["quick", "--target", "local"], {})
            self.assertTrue(seen and all(seen.values()))
            seen.clear()
            app.scan(e.LOCAL)
            self.assertTrue(seen and not any(seen.values()))
            app.db.close()

    def test_long_list_is_cut(self):
        many = "".join(f"p{i}/stable 2 all [upgradable from: 1]\n" for i in range(90))
        r = self.run_probe("linux_updates", many)
        self.assertEqual(r["facts"], {"updates": 90})
        self.assertEqual(len(r["details"]), 40)

    def test_errors_show_the_last_lines_without_secrets(self):
        line = "Dec 12 20:06:%02d HOST app[%d]: failed to open /home/user/secret.txt token=abc%d"
        r = self.run_probe("linux_previous", "\n".join(line % (i, i, i) for i in range(12)))
        self.assertEqual((r["status"], len(r["details"])), ("warn", 1))
        self.assertTrue(r["details"][0]["text"].startswith("Dec 12 20:06 · app: failed to open"))
        text = json.dumps(r["details"])
        for bad in ("HOST", "/home/user", "abc11"):
            self.assertNotIn(bad, text)

    def test_a_few_old_errors_are_not_an_alarm(self):
        self.assertEqual(self.run_probe("linux_previous", "Dec 12 20:06:35 H systemd[1]: Failed to start x")["status"], "ok")


class WifiTest(unittest.TestCase):
    run_probe = QuickDetailsTest.run_probe

    def test_driver_placeholder_is_not_a_signal(self):
        gone = e.Error("unavailable")
        r = self.run_probe("linux_wifi", gone, WIRELESS % -256, WIRELESS % -54)
        self.assertEqual((r["facts"], r["status"]), ({"rssi": -54.0}, "ok"))
        r = self.run_probe("linux_wifi", gone, WIRELESS % -256)
        self.assertEqual((r["facts"], r["status"]), ({}, "unknown"))
        self.assertEqual(self.run_probe("linux_wifi", gone, WIRELESS % -82)["status"], "warn")


class BootTest(unittest.TestCase):
    def test_without_journal_rights_nothing_is_claimed(self):
        facts = probes.coldboot("-2 -2 0\n-1 -2 0\n0 -2 0\n")
        self.assertEqual(facts, {"journal_access": 0})
        self.assertEqual(probes.severity(facts), "ok")

    def test_script_tells_no_rights_from_a_cut_journal(self):
        script = json.loads(probes.PROBES["linux_coldboot"][2][6:])
        self.assertIn('[ -z "$k" ]', script)
        self.assertIn("f=-2", script)


if __name__ == "__main__":
    unittest.main()
