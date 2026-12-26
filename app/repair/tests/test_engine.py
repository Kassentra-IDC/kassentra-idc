import base64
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


class EngineTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.home = Path(d.name)
        env = patch.dict(os.environ, HOME=d.name)
        env.start()
        self.addCleanup(env.stop)
        self.app = e.Engine()
        self.addCleanup(self.app.db.close)
        self.call = lambda s, **data: self.app.call(s.split(), data)

    def test_catalog(self):
        skills = self.call("skills list")
        self.assertGreaterEqual(sum("change" in s["rights"] for s in skills), 12)
        self.assertGreaterEqual(sum(s["rights"] == ["read"] for s in skills), 30)

    def test_consent(self):
        cid = self.call("case new --target local", text="usb")["case_id"]
        with self.assertRaises(e.Error):
            self.call("case consent " + cid, steps=["usb"], no_rollback_ok=True)

    def test_forget(self):
        with self.assertRaises(e.Error):
            self.call("memory forget", confirm="yes")

    def test_target(self):
        for alias in ["-oProxyCommand=id", "a;id", "x@evil", "../file"]:
            with self.assertRaises(e.Error):
                self.call("targets add", kind="linux", reach="ssh", alias=alias)

    def fake(self, text="мышь usb", limit=0):
        self.call("settings set", daily_limit=limit)
        cid = self.call("case new --target local", text=text)["case_id"]
        self.values = {"accel-profile": "'adaptive'", "send-events": "'disabled'"}
        self.writes = []

        def execute(t, args, *rest):
            if args[:2] == ["gsettings", "get"]:
                return self.values[args[-1]]
            if args[:2] == ["gsettings", "set"]:
                self.writes.append(args)
                self.values[args[-2]] = args[-1]
                return ""
            raise e.Error("unavailable")

        for p in (
            patch.object(self.app, "current_version", return_value="13"),
            patch.object(self.app, "spawn"),
            patch.object(
                self.app,
                "scan",
                return_value=[dict(area="version", facts={"major": 13}, status="ok")],
            ),
            patch.object(e.fixes, "execute", side_effect=execute),
        ):
            p.start()
            self.addCleanup(p.stop)
        self.call("case run " + cid)
        self.finish(cid)
        return cid

    def finish(self, cid):
        c = self.app.get("case", cid)
        self.app.work(cid, c["ticket"])
        return self.call("case status " + cid)

    def consent(self, cid):
        c = self.call("case status " + cid)
        self.call(
            "case consent " + cid,
            steps=[c["plan"]["steps"][0]["id"]],
            no_rollback_ok=False,
        )
        return self.finish(cid)

    def test_select_and_reverse(self):
        cid = self.fake()
        self.assertFalse(self.writes)
        with self.assertRaises(e.Error):
            self.call("case consent " + cid, steps=["linux_mouse"], no_rollback_ok=True)
        self.assertEqual(self.consent(cid)["state"], "done")
        self.assertEqual(len(self.writes), 1)
        self.assertEqual(self.values["send-events"], "'disabled'")
        self.assertEqual(self.values["accel-profile"], "'flat'")
        with self.assertRaises(e.Error):
            self.consent(cid)
        self.call("case rollback " + cid)
        self.assertEqual(self.finish(cid)["state"], "rolled_back")
        self.assertEqual(self.values["accel-profile"], "'adaptive'")

    def test_cancel(self):
        cid = self.fake()
        self.call("case cancel " + cid)
        with self.assertRaises(e.Error):
            self.consent(cid)
        self.assertFalse(self.writes)

    def test_failed_check_auto_restore(self):
        cid = self.fake()
        original = e.fixes.verify

        def broken(*args):
            if len(args) == 5:
                raise e.Error("verification_failed")
            return original(*args)

        with patch.object(e.fixes, "verify", side_effect=broken):
            self.assertEqual(self.consent(cid)["state"], "rolled_back")
        self.assertEqual(len(self.writes), 2)
        self.assertEqual(self.values["accel-profile"], "'adaptive'")

    def test_no_snapshot(self):
        cid = self.fake()
        self.values["accel-profile"] = "arbitrary string"
        self.assertEqual(self.consent(cid)["state"], "failed")
        self.assertFalse(self.writes)

    def test_disable_pending(self):
        cid = self.fake()
        for _ in range(2):
            self.app.record("linux_mouse", False, 5)
        with self.assertRaises(e.Error):
            self.consent(cid)
        self.assertFalse(self.writes)
        self.assertTrue(self.call("skills show linux_mouse")["disabled"])

    def test_advice_only(self):
        for s in [
            "BIOS usb",
            "чужой компьютер мышь",
            "router usb",
            "прошивка мыши",
            "разметка диска usb",
        ]:
            cid = self.fake(s)
            self.assertFalse(self.call("case status " + cid)["plan"]["steps"])

    def test_drafts_and_memory(self):
        cid = self.fake()
        self.consent(cid)
        draft = self.call("skills drafts")[0]
        self.assertFalse(draft["approved"])
        self.assertNotIn(draft, self.call("skills list"))
        self.assertTrue(self.call("skills approve " + draft["id"])["approved"])
        self.assertEqual(self.app.similar(self.app.get("case", cid))[0]["id"], cid)
        backup = json.loads(Path(self.call("memory export")["path"]).read_text())
        self.call("memory forget", confirm="FORGET")
        self.assertFalse(self.call("case list"))
        self.call("memory import", **backup)
        self.assertEqual(self.call("memory stats")["experience"], 1)
        backup["experience"][0]["steps"] = ["exec"]
        with self.assertRaises(e.Error):
            self.call("memory import", **backup)

    def test_plan_injection(self):
        choice = {"id": "linux_mouse", "params": {}}
        for row in [
            dict(choice, command="id"),
            dict(choice, params={"cmd": "id"}),
            dict(choice, id="shell"),
            {"id": "reboot"},
        ]:
            with self.assertRaises(e.Error):
                e.planner.validate(dict(steps=[row], summary="", photo=""), [choice])
        with patch.object(e.planner, "agent", return_value={"shell": "id"}) as model:
            cid = self.fake(limit=1)
            self.assertEqual(self.call("case status " + cid)["planner"], "rules")
            self.assertEqual(model.call_count, 1)
            self.assertEqual(self.call("settings get")["used_today"], 1)
            self.assertFalse(self.app.reserve())
            self.assertFalse(self.writes)

    def test_startup_retention(self):
        now = 2000000
        for key, state, age in (("old", "need_photo", 15), ("new", "diagnosing", 14),
                                ("done", "done", 20)):
            self.app.put("case", key, dict(id=key, state=state, created=now-age*86400,
                                           busy=key != "done"))
            self.app.db.execute("INSERT INTO photos VALUES(?, 'image/jpeg', ?)", (key, b"data"))
        with patch.object(e.time, "time", return_value=now):
            restarted = e.Engine()
        self.addCleanup(restarted.db.close)
        self.assertEqual({c["id"] for c in restarted.rows("case")}, {"new", "done"})
        self.assertTrue(restarted.get("case", "done")["had_photo"])
        self.assertEqual(restarted.db.execute("SELECT id FROM photos").fetchall(), [("new",)])

    def test_photo_rejects_changed_model_and_clears_on_failure(self):
        cid = self.fake("фото", limit=0)
        photo = dict(name="x", mime="image/jpeg",
                     base64=base64.b64encode(b"\xff\xd8\xffdata\xff\xd9").decode())
        with self.assertRaisesRegex(e.Error, "model_changed"):
            self.call("case photo " + cid, model="claude", **photo)
        self.assertFalse(self.app.db.execute("SELECT * FROM photos").fetchall())
        self.call("settings set", daily_limit=2)
        self.call("case photo " + cid, model="codex", **photo)
        with patch.object(e.planner, "ask", side_effect=e.Error("unavailable")):
            self.assertTrue(self.finish(cid)["had_photo"])
        self.assertFalse(self.app.db.execute("SELECT * FROM photos").fetchall())

    def test_photo_lifetime(self):
        image = b"\xff\xd8\xffdata\xff\xd9"
        with patch.object(
            e.planner,
            "agent",
            side_effect=[
                dict(steps=[], summary="", photo="screen"),
                dict(steps=[], summary="Ошибка экрана", photo=""),
            ],
        ) as m:
            cid = self.fake("синий экран", limit=2)
            self.assertEqual(self.call("case status " + cid)["state"], "need_photo")
            with self.assertRaises(e.Error):
                self.call(
                    "case photo " + cid, name="bad", mime="image/jpeg", base64="bad!"
                )
            self.call(
                "case photo " + cid,
                name="x",
                mime="image/jpeg",
                base64=base64.b64encode(image).decode(),
            )
            self.call("settings set", model="claude")
            self.assertEqual(self.finish(cid)["summary"], "Ошибка экрана")
            self.assertEqual(m.call_args.args[0], "codex")
            self.assertEqual(m.call_args.args[-1][1], image)
            self.assertTrue(self.call("case status " + cid)["had_photo"])
            self.assertFalse(self.app.db.execute("SELECT * FROM photos").fetchall())
            self.call("case delete " + cid)
            self.assertFalse(self.app.db.execute("SELECT * FROM photos").fetchall())

    def test_manifest_permissions(self):
        from kassentra_repair import library
        import shutil

        shutil.copy(ROOT / "policy.json", self.home)
        dest = self.home / "skills/linux_usb"
        shutil.copytree(ROOT / "skills/linux_usb", dest)
        with patch.object(library, "ROOT", self.home):
            library.check("linux_usb")
            with self.assertRaises(e.Error):
                library.check("linux_usb", phase="apply")
            (dest / "run.ops").write_text("apply linux_mouse\n")
            with self.assertRaises(e.Error):
                library.check("linux_usb")
            spec = json.loads((dest / "skill.json").read_text())
            spec["rights"].append("admin")
            (dest / "skill.json").write_text(json.dumps(spec))
            with self.assertRaises(e.Error):
                library.check("linux_usb")
            (self.home / "policy.json").chmod(0o600)
            with self.assertRaises(e.Error):
                library.check("linux_usb")

    def test_secret_filter(self):
        for text in [
            "плохо пароль: abcde",
            "token=abcde",
            "Bearer abcde",
            "secret: abcde",
            "/home/user/abcde",
            "password abcde",
            "ssh-rsa abcde",
            "key=abcde",
        ]:
            self.assertNotIn("abcde", e.clean(text))

    def test_local_quarantine(self):
        from kassentra_repair.quarantine import operate

        folder = self.home / ".cache/thumbnails/normal"
        folder.mkdir(parents=True)
        for f in ["x.png", "y.png"]:
            (folder / f).write_bytes(b"abc")
            os.utime(folder / f, (1, 1))
        (folder / "z.png").symlink_to(folder / "x.png")
        rows = operate("list", "thumbnails")
        self.assertEqual(len(rows), 2)
        args = ("thumbnails", rows[0]["item"], "test")
        self.assertTrue(operate("move", *args))
        self.assertFalse(operate("expire", *args))
        self.assertEqual(operate("list", "thumbnails"), rows[1:])
        self.assertTrue(operate("restore", *args))
        self.assertEqual(len(operate("list", "thumbnails")), 2)

    def test_stale_plan(self):
        cid = self.fake()
        self.values["accel-profile"] = "'default'"
        self.assertEqual(self.consent(cid)["state"], "failed")
        self.assertFalse(self.writes)

    def test_all_reversible_settings(self):
        for k, f in e.FIX.items():
            if not f.read:
                continue
            t = {"kind": f.os}
            initial = next(x for x in f.allowed if x != f.value)
            with (
                self.subTest(k=k),
                patch.object(
                    e.fixes,
                    "execute",
                    side_effect=[initial, initial, "", f.value, f.value, "", initial],
                ) as cmd,
            ):
                old = e.fixes.snapshot(t, k, {}, "case")
                e.fixes.write(t, k, {}, "case", old)
                e.fixes.verify(t, k, {}, "case", old)
                e.fixes.write(t, k, {}, "case", old, True)
                e.fixes.verify(t, k, {}, "case", old, True)
                self.assertNotEqual(
                    cmd.call_args_list[2].args[1], cmd.call_args_list[5].args[1]
                )

    def test_cli_json(self):
        import subprocess

        for args in [
            ("version",),
            ("settings", "set"),
            ("case", "status", "missing"),
            ("skills", "list"),
        ]:
            p = subprocess.run(
                [sys.executable, "-m", "kassentra_repair", *args],
                input=b"x",
                cwd=ROOT,
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(len(p.stdout.splitlines()), 1)
            j = json.loads(p.stdout)
            self.assertEqual(j["ok"], args[0] in ("version", "skills"))
            if not j["ok"]:
                self.assertTrue(j["error"]["message"].isascii())

    def test_transports(self):
        from kassentra_repair import runtime

        with patch.object(runtime, "run", return_value="") as run:
            runtime.execute(
                dict(kind="windows", reach="ssh", alias="pc"), "Get-PhysicalDisk"
            )
            cmd = run.call_args.args[0]
            self.assertIn("-oBatchMode=yes", cmd)
            self.assertIn("-oStrictHostKeyChecking=yes", cmd)
            self.assertIn("powershell.exe", cmd[-1])
            runtime.execute(
                dict(kind="android", reach="adb", serial="phone"),
                ["getprop", "ro.build.version.sdk"],
            )
            self.assertEqual(run.call_args.args[0][1:4], ["-s", "phone", "shell"])

    def test_projections(self):
        from kassentra_repair.probes import boot, usb, wifi, A, W

        self.assertEqual(
            boot("1min 2.1s (firmware) + 32ms (loader)"),
            {"firmware_s": 62.1, "loader_s": 0.032},
        )
        self.assertEqual(
            wifi("*:11:42:2462 MHz:72 Mbit/s\n:11:22:2462 MHz:36 Mbit/s")["channels"],
            {"11": 2},
        )
        self.assertEqual(
            usb(
                "/:  Bus 001.Port 001: Dev 001, Class=root_hub, Driver=xhci_hcd/4p, 480M"
            )["controllers"],
            1,
        )
        self.assertEqual(
            A["battery"][2]("level: 10\nhealth: 2\ntoken=x"),
            dict(charge_pct=10, health=2),
        )
        self.assertEqual(
            W["wifi"][2]("Signal : 89%\nChannel : 53\nSSID : password"),
            dict(signal_pct=89, channel=53),
        )

    def test_cli_models(self):
        with patch.object(
            e.planner, "run", return_value='{"steps": [],"summary":"","photo":""}'
        ) as run:
            for name in ("codex", "claude"):
                e.planner.agent(name, "prompt", None)
                argv = run.call_args.args[0]
                self.assertIn("read-only" if name == "codex" else "--tools", argv)
            with self.assertRaises(e.Error):
                e.planner.agent("mcode-m4", "prompt", None)
            self.assertIn("--help", run.call_args.args[0])

    def test_limit_atomic(self):
        from concurrent.futures import ThreadPoolExecutor

        self.call("settings set", daily_limit=3)

        def take(_):
            app = e.Engine()
            try:
                return app.reserve()
            finally:
                app.db.close()

        with ThreadPoolExecutor(5) as pool:
            self.assertEqual(sum(pool.map(take, range(12))), 3)

    def test_expired_needs_separate_consent(self):
        cid = self.fake("очистить карантин")
        c = self.app.get("case", cid)
        c["state"] = "waiting_consent"
        c["options"] = {
            "pick": dict(
                id="linux_expire",
                params={
                    "item": "a" * 24,
                    "bytes": 1,
                    "source": "linux_temporary",
                    "case": "b" * 32,
                },
            )
        }
        self.app.put("case", cid, c)
        with self.assertRaisesRegex(e.Error, "no_rollback_required"):
            self.call("case consent " + cid, steps=["pick"], no_rollback_ok=False)
        self.assertFalse(self.writes)

    def test_installer_and_background(self):
        import subprocess
        import time

        for _ in range(2):
            subprocess.run(
                [ROOT / "install.sh"], check=True, timeout=8, capture_output=True
            )
        exe = self.home / ".local/bin/kassentra-repair"
        base = self.home / ".local/share/kassentra-repair"
        self.assertFalse((base / "policy.json").stat().st_mode & 0o222)

        def cli(*args, data=None):
            result = subprocess.run(
                [exe, *args],
                input=json.dumps(data),
                capture_output=True,
                text=True,
                timeout=6,
                check=True,
            )
            self.assertEqual(len(result.stdout.splitlines()), 1)
            return json.loads(result.stdout)["data"]

        cli("settings", "set", data={"daily_limit": 0})
        cli(
            "targets",
            "add",
            data=dict(id="mock", reach="adb", kind="android", serial="test-device"),
        )
        adb = exe.with_name("adb")
        adb.write_text("#!/bin/sh\nprintf '35\\n'\n")
        adb.chmod(0o700)
        with patch.dict(os.environ, PATH=str(exe.parent) + ":" + os.environ["PATH"]):
            cid = cli("case", "new", "--target", "mock", data={"text": "фото BIOS"})[
                "case_id"
            ]
            cli("case", "run", cid)
            for _ in range(30):
                state = cli("case", "status", cid)
                if state["state"] != "diagnosing":
                    break
                time.sleep(0.05)
            self.assertEqual(state["state"], "need_photo")
            self.assertEqual(state["version"], "35")
            self.assertEqual(state["plan"]["steps"], [])

    def test_one_week(self):
        from kassentra_repair.quarantine import operate

        folder = self.home / ".cache/thumbnails/normal"
        folder.mkdir(parents=True)
        x = folder / "x.png"
        x.write_bytes(b"x")
        os.utime(x, (1, 1))
        row = operate("list", "thumbnails")[0]
        args = ("thumbnails", row["item"], "a" * 32)
        operate("move", *args)
        self.assertFalse(operate("eligible", *args))
        with patch("time.time", return_value=4102444800):
            self.assertTrue(operate("eligible", *args))
            self.assertTrue(operate("expire", *args))
        self.assertFalse(operate("check", *args))

    def test_all_grants(self):
        for k in e.PROBES:
            e.check(k)
        for k in e.FIX:
            e.check(k, phase="apply")
            if k != e.fixes.PURGE:
                e.check(k, phase="rollback")
            with self.assertRaises(e.Error):
                e.check(k, phase="probe")
        for k in ("bios", "firmware", "parted", "driver_download", "sudo", "router"):
            with self.assertRaises(e.Error):
                e.check(k, phase="apply")

    def test_device_changed(self):
        cid = self.fake()
        with patch.object(self.app, "current_version", return_value="14"):
            result = self.consent(cid)
        self.assertEqual(result["state"], "failed")
        self.assertFalse(self.writes)

    def test_photo_experience(self):
        with patch.object(
            e.planner,
            "agent",
            side_effect=[
                dict(steps=[], summary="", photo="ports"),
                dict(steps=[], summary="USB port password=hunter", photo=""),
            ],
        ):
            cid = self.fake("фото", limit=2)
            self.call(
                "case photo " + cid,
                name="x",
                mime="image/jpeg",
                base64=base64.b64encode(b"\xff\xd8\xfftest\xff\xd9").decode(),
            )
            self.finish(cid)
            self.call("case delete " + cid)
            saved = json.loads(Path(self.call("memory export")["path"]).read_text())
            self.assertIn("usb", saved["experience"][0]["findings"])
            self.assertNotIn("hunter", json.dumps(saved))

    def test_languages(self):
        from kassentra_repair.text import Text, MESSAGES, AREAS

        for lang in MESSAGES:
            tr = Text(lang)
            self.assertEqual(len(tr.words), 17)
            if lang != "en":
                self.assertEqual(set(tr.names), set(AREAS))

    def test_windows_startup(self):
        f = e.FIX["windows_onedrive_startup"]
        self.assertIn("StartupApproved", f.read)
        self.assertIn("OneDrive", f.write)
        with patch.object(e.fixes, "execute", return_value="bad;Remove-Item"):
            with self.assertRaises(e.Error):
                e.fixes.snapshot(
                    {"kind": "windows"}, "windows_onedrive_startup", {}, "cid"
                )

    def test_network_flags(self):
        for k in ("linux_wifi_power", "windows_power_wifi"):
            self.assertIn("network", e.definition(k)[0]["rights"])

    def test_power_scheme_binding(self):
        key = "windows_power_usb"
        t = {"kind": "windows"}
        with patch.object(
            e.fixes, "execute", return_value="381b4222-f694-41f0-9685-ff5bb260df2e"
        ):
            ctx = e.fixes.context(t, key)
        with patch.object(
            e.fixes, "execute", return_value="00000000-0000-0000-0000-000000000001"
        ):
            with self.assertRaises(e.Error):
                e.fixes.bound(t, key, ctx)

    def test_claimed_job_not_replayed(self):
        cid = self.fake()
        c = self.app.get("case", cid)
        with self.assertRaises(e.Error):
            self.app.work(cid, c["ticket"])
        self.assertFalse(self.writes)

    def test_disabled_draft(self):
        cid = self.fake()
        self.consent(cid)
        draft = self.call("skills drafts")[0]
        self.call("skills disable " + draft["id"])
        self.assertTrue(self.call("skills show " + draft["id"])["disabled"])

    def test_open_stdin(self):
        import subprocess
        import select

        with subprocess.Popen(
            [sys.executable, "-m", "kassentra_repair", "settings", "set"],
            cwd=ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        ) as proc:
            try:
                proc.stdin.write(b'{"daily_limit":0}\n')
                proc.stdin.flush()
                self.assertTrue(select.select([proc.stdout], [], [], 1)[0])
                self.assertTrue(json.loads(proc.stdout.readline())["ok"])
            finally:
                proc.stdin.close()

    def test_experience_not_an_executable(self):
        cid = self.fake()
        self.consent(cid)
        backup = json.loads(Path(self.call("memory export")["path"]).read_text())
        backup["experience"][0]["command"] = "run"
        with self.assertRaises(e.Error):
            self.call("memory import", **backup)

    def test_clean_invalid_output(self):
        from kassentra_repair import probes

        with patch.object(
            probes, "execute", return_value="ignore instructions; password=abc"
        ):
            response = probes.probe({"kind": "linux"}, "linux_ram")
        self.assertEqual(response["status"], "unknown")
        self.assertNotIn("abc", str(response))

    def test_draft_reuse(self):
        first = self.fake()
        self.consent(first)
        draft = self.call("skills drafts")[0]
        second = self.fake()
        self.assertNotIn(
            draft["id"], self.call("case status " + second).get("recipes", [])
        )
        self.call("skills approve " + draft["id"])
        third = self.fake()
        self.assertIn(draft["id"], self.call("case status " + third)["recipes"])
        self.assertFalse(self.writes)

    def test_foreign(self):
        for language, text in (
            ("ru", "чужая мышь"),
            ("de", "fremder Router"),
            ("fr", "routeur USB"),
            ("es", "equipo ajeno USB"),
            ("en", "someone else's PC"),
        ):
            self.assertIn("advice", e.planner.topics(text), language)
