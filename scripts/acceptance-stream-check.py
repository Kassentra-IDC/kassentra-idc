#!/usr/bin/env python3
"""Real MCP stdio streaming/exit acceptance in a private fixture."""
import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import shlex
import tempfile
import time

parser = argparse.ArgumentParser()
parser.add_argument("--agent", required=True)
args = parser.parse_args()
agent = str(pathlib.Path(args.agent).resolve())
spec = importlib.util.spec_from_file_location("probe", pathlib.Path(__file__).with_name("mcp-probe.py"))
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
os.umask(0o077)
with tempfile.TemporaryDirectory(prefix="kassentra-stream-") as t:
    root = pathlib.Path(t) / "root"
    root.mkdir()
    cfg = pathlib.Path(t) / "config.toml"
    p.write_config(str(cfg), str(root), True)
    with cfg.open("a") as f:
        f.write('idc_process_output = "allow"\n')
    c, _ = p.start(agent, str(cfg), str(pathlib.Path(t) / "data"))
    try:
        n = 1310720
        cmd = "python3 -c " + shlex.quote(f"import sys,time;sys.stdout.write('A'*{n});sys.stdout.flush();time.sleep(1.5)")
        err, msg = c.call("idc_run", {"command": cmd, "cwd": str(root), "background": True})
        assert not err, msg
        sid = json.loads(msg)["session_id"]
        offset = 0
        digest = hashlib.sha256()
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            err, msg = c.call("idc_process_output", {"session_id": sid, "offset": offset, "max_bytes": 65536})
            assert not err, msg
            result = json.loads(msg)
            data = result["data"].encode()
            assert result["dropped_from"] is None
            digest.update(data)
            assert result["next_offset"] == offset + len(data)
            offset = result["next_offset"]
            if not result["running"] and not data:
                break
            if not data:
                time.sleep(.1)
        assert offset == n and digest.hexdigest() == hashlib.sha256(b"A" * n).hexdigest()
        assert not result["running"] and result["exit_code"] == 0, result
        print("PASS stream bytes", offset, "exit", result["exit_code"], "sha256", digest.hexdigest(), flush=True)
        err, msg = c.call("idc_run", {"command": "sleep 15", "cwd": str(root), "background": True})
        assert not err, msg
        sid = json.loads(msg)["session_id"]
        err, msg = c.call("idc_kill", {"session_id": sid})
        assert not err, msg
        assert json.loads(msg)["stopped"] is True
        print("PASS long task terminated", flush=True)
    finally:
        c.close()
