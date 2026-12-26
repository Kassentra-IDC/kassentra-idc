"""Stage E: install.sh updates a device with automatic rollback (fake systemctl/journalctl, temp HOME)."""
import os, shutil, subprocess, tempfile, unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
NAMES = ["idc-device.py", "idc_platform.py", "idc_uinput.py", "idc_health_probe.py", "idc_desktop.py", "sites_device_pairing.py",
         "sites_owner_enrollment.py", "sites_linux_info.py", "sites_queue_bridge.py", "sites_queue_transport.py"]
SYSTEMCTL = r'''#!/bin/sh
S="$HOME/fake-systemd"; mkdir -p "$S"; echo "$*" >> "$S/log"
case "$2" in
  restart)
    if grep -q BROKEN "$HOME/.local/lib/kassentra-idc/idc-agent"; then echo failed > "$S/ActiveState"; else echo active > "$S/ActiveState"; fi
    n=$(( $(cat "$S/n" 2>/dev/null || echo 100) + 1 )); echo $n > "$S/n"; echo $n > "$S/MainPID";;
  show)
    if [ "$4" = MainPID ] && [ -f "$S/busy_pid" ]; then cat "$S/busy_pid"; else cat "$S/$4" 2>/dev/null || echo 0; fi;;
esac
exit 0
'''
JOURNALCTL = '#!/bin/sh\n[ "$(cat "$HOME/fake-systemd/ActiveState" 2>/dev/null)" = active ] && echo WAIT_OWNER_GRANT\nexit 0\n'


class InstallRollback(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="idc-upd-"))
        self.home = self.tmp / "home"; (self.home / ".config/kassentra-idc").mkdir(parents=True)
        for f in ("identity.json", "service-token"):
            (self.home / ".config/kassentra-idc" / f).write_text("x\n")
        self.bin = self.tmp / "bin"; self.bin.mkdir()
        for name, body in (("systemctl", SYSTEMCTL), ("journalctl", JOURNALCTL), ("loginctl", "#!/bin/sh\necho yes\n")):
            (self.bin / name).write_text(body); (self.bin / name).chmod(0o755)
        self.dest = self.home / ".local/lib/kassentra-idc"
        self.busy = None

    def tearDown(self):
        if self.busy: os.killpg(self.busy.pid, 9); self.busy.wait()
        shutil.rmtree(self.tmp)

    def bundle(self, ver, agent="good", py="x = 1\n"):
        b = self.tmp / ("b-" + ver) / "kassentra-idc-device"; (b / "scripts").mkdir(parents=True, exist_ok=True)
        body = {"good": "#!/bin/sh\n# GOOD %s\necho idc-agent t\n", "broken": "#!/bin/sh\n# BROKEN %s\necho idc-agent t\n",
                "dead": "#!/bin/sh\n# %s\nexit 1\n"}[agent] % ver
        (b / "idc-agent").write_text(body); (b / "idc-agent").chmod(0o755)
        for n in NAMES: (b / "scripts" / n).write_text(py)
        (b / "kassentra-idc-device.service").write_text("[Service]\n# %s\n" % ver)
        (b / "VERSION").write_text(ver + "\n")
        shutil.copy(HERE / "install-idc-device.sh", b / "install.sh")
        return b

    def run_install(self, b, *args):
        env = {**os.environ, "HOME": str(self.home), "PATH": str(self.bin) + ":" + os.environ["PATH"], "IDC_UPDATE_CHECK_SECONDS": "4"}
        return subprocess.run(["sh", str(b / "install.sh"), *args], env=env, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=60)

    def version(self):
        return (self.dest / "VERSION").read_text().strip()

    def test_custom_server_without_token(self):
        conf = self.home / ".config/kassentra-idc"
        (conf / "service-token").unlink()
        (conf / "server").write_text("https://example.invalid\n")
        result = self.run_install(self.bundle("own", py="print(1)\n"), "--pair")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("service-token", result.stderr)

    def test_update_success_keeps_previous(self):
        self.assertEqual(self.run_install(self.bundle("v1")).returncode, 0)
        r = self.run_install(self.bundle("v2"))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("UPDATED v1 -> v2", r.stdout)
        self.assertEqual(self.version(), "v2")
        self.assertEqual((self.dest / "previous/VERSION").read_text().strip(), "v1")

    def test_failed_start_rolls_back(self):
        self.run_install(self.bundle("v1")); self.run_install(self.bundle("v2"))
        r = self.run_install(self.bundle("v3", agent="broken"))
        self.assertEqual(r.returncode, 4, r.stdout + r.stderr)
        self.assertIn("ROLLED_BACK v2", r.stdout)
        self.assertEqual(self.version(), "v2")
        self.assertIn("GOOD v2", (self.dest / "idc-agent").read_text())
        self.assertIn("# v2", (self.home / ".config/systemd/user/kassentra-idc-device.service").read_text())
        self.assertEqual((self.home / "fake-systemd/ActiveState").read_text().strip(), "active")

    def test_bad_bundle_rejected_before_changes(self):
        self.run_install(self.bundle("v1"))
        for b in (self.bundle("v2", agent="dead"), self.bundle("v3", py="def (\n")):
            r = self.run_install(b)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("UPDATE_REJECTED", r.stderr)
            self.assertEqual(self.version(), "v1")

    def test_busy_shift_blocks_restart_unless_forced(self):
        self.run_install(self.bundle("v1"))
        # C396: since C347 only processes under an idc-agent child of the service count as the AI's work.
        agent = self.tmp / "idc-agent"; agent.symlink_to("/bin/sh")
        self.busy = subprocess.Popen(["sh", "-c", "%s -c 'sleep 60; :'; :" % agent], start_new_session=True, stdout=subprocess.DEVNULL)
        (self.home / "fake-systemd/busy_pid").write_text(str(self.busy.pid))
        import time; time.sleep(0.3)
        r = self.run_install(self.bundle("v2"))
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertIn("DEVICE_BUSY", r.stderr)
        self.assertEqual(self.version(), "v1")
        self.assertEqual(self.run_install(self.bundle("v2"), "--force").returncode, 0)
        self.assertEqual(self.version(), "v2")

    def test_rust_service_bundle_returns_to_python_unit(self):
        unit = self.home / ".config/systemd/user/kassentra-idc-device.service"
        def build(ver, service, broken=False):
            agent = self.tmp / ("agent-" + ver)
            agent.write_text("#!/bin/sh\n# %s\necho idc-agent t\n" % ("BROKEN" if broken else "GOOD")); agent.chmod(0o755)
            out = self.tmp / ("out-" + ver)
            subprocess.run(["sh", str(HERE / "build-device-bundle.sh"), str(out), ver, str(agent)], check=True,
                           env={**os.environ, "IDC_SERVICE": service}, stdout=subprocess.DEVNULL)
            subprocess.run(["tar", "xzf", str(next(out.glob("*.tar.gz"))), "-C", str(out)], check=True)
            return out / "kassentra-idc-device"
        self.assertEqual(self.run_install(build("py1", "python")).returncode, 0)
        self.assertIn("idc-device.py", unit.read_text())
        self.assertEqual(self.run_install(build("rs-bad", "rust", broken=True)).returncode, 4)
        self.assertIn("idc-device.py", unit.read_text()); self.assertEqual(self.version(), "py1")
        self.assertEqual(self.run_install(build("rs1", "rust")).returncode, 0)
        self.assertIn("idc-agent service", unit.read_text())
        self.assertEqual(self.run_install(build("rs1", "rust"), "--rollback").returncode, 0)
        self.assertIn("idc-device.py", unit.read_text()); self.assertEqual(self.version(), "py1")

    def test_manual_rollback(self):
        self.run_install(self.bundle("v1")); self.run_install(self.bundle("v2"))
        r = self.run_install(self.bundle("v2"), "--rollback")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("ROLLED_BACK v1", r.stdout)
        self.assertEqual(self.version(), "v1")


if __name__ == "__main__":
    unittest.main()
