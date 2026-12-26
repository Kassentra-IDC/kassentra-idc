#!/usr/bin/env python3
"""Targeted Stage 1a regression checks: exit 1 on known unsafe behavior.
Runs only in a fresh TemporaryDirectory; no account, network, installation.
Usage: python3 scripts/review-stage1a-regressions.py --agent /path/to/idc-agent
"""
import argparse
import importlib.util
import json
import os
import pathlib
import shlex
import stat
import tempfile
import time

spec = importlib.util.spec_from_file_location("probe", pathlib.Path(__file__).with_name("mcp-probe.py"))
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)

ap = argparse.ArgumentParser()
ap.add_argument("--agent", required=True)
agent = str(pathlib.Path(ap.parse_args().agent).resolve())
checks = p.Checks()
with tempfile.TemporaryDirectory(prefix="kassentra-idc-review-") as d:
    t = pathlib.Path(d)
    root = t / "root"
    root.mkdir()
    cfg = t / "test.toml"

    p.write_config(str(cfg), str(root), False)
    c, _ = p.start(agent, str(cfg), str(t / "restricted-data"))
    try:
        err, msg = c.call("idc_system_info", {})
        checks.check("R4 restricted default=deny rejects unlisted tool", err and msg.startswith("policy_denied"), "unlisted system info permitted")
    finally:
        c.close()

    p.write_config(str(cfg), str(root), True)
    target = root / "mode-test"
    target.write_text("before")
    target.chmod(0o600)
    old = os.umask(0o022)
    try:
        c, _ = p.start(agent, str(cfg), str(t / "trusted-data"))
        try:
            err, msg = c.call("idc_write_file", {"path": str(target), "content": "after"})
            mode = stat.S_IMODE(target.stat().st_mode)
            checks.check("R2 preserve existing private mode", not err and mode == 0o600 and target.read_text() == "after", f"error={err}, mode={oct(mode)}")
        finally:
            c.close()
    finally:
        os.umask(old)

    with cfg.open("a") as f:
        f.write("\n[limits]\nresponse_bytes = 16\n")
    path = root / "response-test"
    try:
        c, _ = p.start(agent, str(cfg), str(t / "small-response-data"))
    except (RuntimeError, OSError) as exc:
        # A config validation failure before execution is safe, but distinguish it from PASS
        # if the failure is unrelated; inspect the text in a fresh test run.
        checks.check("R3 invalid limit rejected before side effect", "response" in str(exc).lower() and not path.exists(), str(exc)[:160])
    else:
        try:
            err, msg = c.call("idc_write_file", {"path": str(path), "content": "written"})
            # Correct outcome: no action on preflight error, or explicit success/ack.
            checks.check("R3 no ambiguous response after mutation", not (err and path.exists() and "performed" not in msg.lower()), f"error={err}, file_written={path.exists()}, code={msg.split(':')[0]}")
        finally:
            c.close()

    p.write_config(str(cfg), str(root), True)
    with cfg.open("a") as f:
        f.write("\n[sessions]\nmax_running = 1\n")
    c, _ = p.start(agent, str(cfg), str(t / "quota-data"))
    try:
        err, msg = c.call("idc_run", {"command": "sleep 4", "cwd": str(root), "background": True})
        assert not err, msg
        sid = json.loads(msg)["session_id"]
        marker = root / "quota-marker"
        err, msg = c.call("idc_run", {"command": "sleep 0.5; printf quota-test > " + shlex.quote(str(marker)), "cwd": str(root), "background": True})
        time.sleep(1)
        checks.check("R1 rejected command never executes", err and not marker.exists(), f"error={err}, marker={marker.exists()}")
        c.call("idc_kill", {"session_id": sid})
    finally:
        c.close()
print(f"Regression checks: {checks.total}, failed: {checks.failed}")
raise SystemExit(1 if checks.failed else 0)

