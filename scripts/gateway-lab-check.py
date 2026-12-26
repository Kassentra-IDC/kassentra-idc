#!/usr/bin/env python3
"""Real loopback HTTP and a real restricted stdio child. No external network."""
import argparse
import http.client
import json
import os
from pathlib import Path
import secrets
import select
import signal
import subprocess
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument("--gateway", required=True, type=Path)
parser.add_argument("--agent", required=True, type=Path)
args = parser.parse_args()
os.umask(0o077)
with tempfile.TemporaryDirectory(prefix="kassentra-gateway-lab-") as folder:
    base = Path(folder)
    root = base / "root"
    root.mkdir()
    (base / "data").mkdir()
    marker = "KASSENTRA_GATEWAY_LAB_OK"
    (root / "marker.txt").write_text(marker)
    (base / "outside.txt").write_text("OUTSIDE_FIXTURE")
    (base / "config.toml").write_text(
        'profile = "restricted"\nroots = [' + json.dumps(str(root)) +
        ']\npolicy_default = "deny"\n[policy.tools]\nidc_read_file = "allow"\n'
    )
    token = secrets.token_hex(32)
    tokenfile = base / "token"
    tokenfile.write_text(token)
    with (base / "gateway-stderr.log").open("w+") as log:
        proc = subprocess.Popen(
            [str(args.gateway.resolve()), "--agent", str(args.agent.resolve()),
             "--config", str(base / "config.toml"), "--data", str(base / "data"),
             "--token-file", str(tokenfile)],
            stdout=subprocess.PIPE, stderr=log, text=True,
        )
        try:
            assert select.select([proc.stdout], [], [], 20)[0], "gateway not ready"
            listen = proc.stdout.readline().strip()
            assert listen.startswith("LAB_LISTEN=127.0.0.1:"), listen
            port = int(listen.rsplit(":", 1)[1])
            session = None

            def request(payload, *, bearer=token, extra=None, raw=None):
                headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
                if bearer is not None:
                    headers["Authorization"] = "Bearer " + bearer
                if session:
                    headers["Mcp-Session-Id"] = session
                    headers["MCP-Protocol-Version"] = "2025-11-25"
                headers.update(extra or {})
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
                try:
                    conn.request("POST", "/mcp", raw if raw is not None else json.dumps(payload), headers)
                    res = conn.getresponse()
                    session_header = res.getheader("Mcp-Session-Id")
                    if res.status == 200 and "text/event-stream" in (res.getheader("Content-Type") or ""):
                        # Read one JSON-RPC result event; avoid waiting on the open SSE stream.
                        body = b""
                        while True:
                            line = res.readline()
                            if not line:
                                break
                            if line.startswith(b"data:"):
                                body = line[5:].strip()
                                if body and json.loads(body).get("id") == payload.get("id"):
                                    break
                    else:
                        body = res.read()
                    return res.status, session_header, json.loads(body) if body.startswith(b"{") else body
                finally:
                    conn.close()

            init = {"jsonrpc":"2.0","id":1,"method":"initialize","params":{
                "protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"gateway-lab-check","version":"1"}
            }}
            def check(ok, label):
                assert ok, label
                print("PASS", label, flush=True)
            check(request(init, bearer=None)[0] == 401, "missing bearer")
            check(request(init, bearer="0"*64)[0] == 401, "wrong bearer")
            check(request(init, extra={"Origin":"https://untrusted.invalid"})[0] == 403, "foreign Origin")
            check(request(init, extra={"Host":"untrusted.invalid"})[0] == 403, "foreign Host")
            check(request(init, raw=b"x"*65537)[0] == 413, "body limit")
            status, session, body = request(init)
            check(status == 200 and session and body["result"]["protocolVersion"] == "2025-11-25", "initialize")
            check(request({"jsonrpc":"2.0","method":"notifications/initialized"})[0] == 202, "initialized")
            check(request({"jsonrpc":"2.0","id":2,"method":"tools/list"}, bearer=None)[0] == 401, "auth every request")
            status, _, body = request({"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}})
            check(status == 200 and {t["name"] for t in body["result"]["tools"]} == {"idc_list_devices","idc_read_file"}, "read-only discovery")

            def call(name, arguments, id):
                status, _, body = request({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":arguments}})
                assert status == 200 and "result" in body, body
                return body["result"]

            r = call("idc_list_devices", {}, 4)
            check(not r.get("isError") and json.loads(r["content"][0]["text"])["devices"][0]["online"], "real child discovery")
            r = call("idc_read_file", {"device_id":"local-lab","path":str(root / "marker.txt")}, 5)
            check(not r.get("isError") and json.loads(r["content"][0]["text"])["content"] == marker, "real file via HTTP and stdio")
            check(call("idc_read_file", {"device_id":"unknown","path":str(root / "marker.txt")}, 6).get("isError"), "unknown device denied")
            check(call("idc_read_file", {"device_id":"local-lab","path":str(base / "outside.txt")}, 7).get("isError"), "outside root denied")
            check(call("idc_run", {"command":"printf NEVER_EXECUTED"}, 8).get("isError"), "shell denied")
            check(call("idc_write_file", {"path":str(root / "never.txt"),"content":"bad"}, 9).get("isError") and not (root / "never.txt").exists(), "write denied")
            check(call("idc_read_file", {"device_id":"local-lab","path":str(root / "marker.txt"),"extra":True}, 10).get("isError"), "unexpected arguments denied")
        finally:
            proc.send_signal(signal.SIGINT)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            if proc.returncode != 0:
                log.seek(0)
                print(log.read()[-3000:])
            assert proc.returncode == 0, "gateway exit failed"
        print("PASS gateway shutdown")
