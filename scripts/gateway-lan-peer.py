#!/usr/bin/env python3
"""Temporary physical SteamOS peer for gateway-oauth-check.py --lan-ip.
Transfer only the project release bridge over pinned HTTPS, verify hash, create
a private synthetic marker and locally generated device credential. No real files.
Print only the fixture root and credential DIGEST, never the credential itself.
"""
import argparse
import base64
import hashlib
import http.client
import ipaddress
import json
import os
import secrets
import ssl
import tempfile
from pathlib import Path

p = argparse.ArgumentParser()
p.add_argument("--ready", type=Path, required=True)
p.add_argument("--ca", type=Path, required=True)
p.add_argument("--source-ip", required=True)
args = p.parse_args()
os.umask(0o077)
ready = json.loads(args.ready.read_text())
host = ready["host"]
assert ipaddress.IPv4Address(host).is_private
assert ipaddress.IPv4Address(args.source_ip).is_private
folder = Path(tempfile.mkdtemp(prefix="kassentra-lan-", dir=Path.home()))
(folder / "root").mkdir()
(folder / "data").mkdir()
(folder / "ca.pem").write_bytes(args.ca.read_bytes())
context = ssl.create_default_context(cafile=str(folder / "ca.pem"))

def request(method, path, headers=None, artifact=False):
    c = http.client.HTTPSConnection(host, ready["artifact_port"] if artifact else ready["port"],
                                    context=context, timeout=15, source_address=(args.source_ip, 0))
    try:
        c.request(method, path, headers=headers or {})
        r = c.getresponse()
        return r.status, r.read(32 * 1024 * 1024)
    finally:
        c.close()

status, body = request("GET", "/idc-bridge", artifact=True)
assert status == 200 and hashlib.sha256(body).hexdigest() == ready["sha256"], "artifact verification failed"
(folder / "idc-bridge").write_bytes(body)
(folder / "idc-bridge").chmod(0o700)
assert request("GET", "/mcp")[0] == 404, "MCP unexpectedly accessible"
assert request("POST", "/pair/beta")[0] == 404, "pairing unexpectedly accessible"
h = {"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13",
     "Sec-WebSocket-Key": base64.b64encode(os.urandom(16)).decode()}
assert request("GET", "/agent/beta", {**h, "Host": "wrong.invalid"})[0] == 403
assert request("GET", "/agent/beta", h)[0] == 401
token = secrets.token_hex(32)
(folder / "token").write_text(token)
(folder / "root" / "marker").write_text("beta-OAUTH")
(folder / "config.toml").write_text('profile = "restricted"\nroots = ['+json.dumps(str(folder/"root"))+
                                     ']\npolicy_default = "deny"\n[policy.tools]\nidc_read_file = "allow"\n')
print(json.dumps(dict(root=str(folder/"root"), digest=hashlib.sha256(token.encode()).hexdigest(),
                      negative_checks=4)))
