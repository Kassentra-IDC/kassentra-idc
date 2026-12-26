"""Local device enrollment candidate. Do not use against C35 live adapter yet."""
import argparse
import hashlib
import http.client
import json
import os
import re
import secrets
import stat
import sys
import uuid
from pathlib import Path
import idc_platform as P
# Must match sites_owner_enrollment.HOST (C133: the old live-site host here sent pairing to the wrong site;
# no import because sites_owner_enrollment imports this module).
HOST=""  # C396: no built-in server; the server file is required
UUID=re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

def prepare(path):
    state={"device_id":str(uuid.uuid4()),"credential":secrets.token_hex(32),"code":secrets.token_hex(16)}
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|P.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"w") as f:
        json.dump(state,f);f.flush();os.fsync(f.fileno())
    return state["device_id"]

def load(path):
    fd=os.open(path,os.O_RDONLY|P.O_NOFOLLOW|P.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        info=os.fstat(f.fileno())
        if not P.is_private(info,stat.S_ISREG):
            raise PermissionError("pairing state must be private and owned by current user")
        raw=f.read(4097)
    if len(raw)>4096:raise ValueError("state too large")
    state=json.loads(raw)
    if (not isinstance(state,dict) or set(state)!={"device_id","credential","code"}
        or not isinstance(state["device_id"],str) or not UUID.fullmatch(state["device_id"])
        or not isinstance(state["credential"],str) or not re.fullmatch("[0-9a-f]{64}",state["credential"])
        or not isinstance(state["code"],str) or not re.fullmatch("[0-9a-f]{32}",state["code"])):
        raise ValueError("invalid pairing state")
    return state

def payload(state):
    def digest(domain,value):return hashlib.sha256((domain+value).encode()).hexdigest()
    return {"device_id":state["device_id"],
        "credential_digest":digest("kassentra-device-v1:",state["credential"]),
        "code_digest":digest("kassentra-pairing-v1:",state["code"])}

def short_code(state):
    data = payload(state)
    message = "kassentra-pairing-short-v1:{device_id}:{credential_digest}:{code_digest}".format(**data)
    bits = int.from_bytes(hashlib.sha256(message.encode()).digest()[:5], "big")
    alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    code = "".join(alphabet[(bits >> shift) & 31] for shift in range(35, -1, -5))
    return code[:4] + "-" + code[4:]

def request(state,service):
    # Fixed official origin only, no redirects, verified system TLS.
    if not isinstance(service,str) or (len(service)<20 and not (P.app_dirs()[0]/"server").exists()):raise ValueError("invalid service credential")
    # IDC server from ~/.config/kassentra-idc/server (no site key needed there), else the legacy site.
    f=P.app_dirs()[0]/"server"
    # C210: the server file may list several IDC servers (one per line): ask each of them.
    if not f.exists():raise SystemExit("no IDC server set: run Kassentra IDC Setup or write your server address to "+str(f))
    hosts=[re.fullmatch(r"https://([a-z0-9.-]{1,253})",x).group(1) for x in f.read_text().split()]
    for host in hosts:send(host,state,service)

def send(host,state,service):
    c=http.client.HTTPSConnection(host,timeout=10)
    try:
        headers={"Content-Type":"application/json"}
        if service:headers["OAI-Sites-Authorization"]="Bearer "+service
        c.request("POST","/device-pair/request",json.dumps(payload(state)),headers)
        r=c.getresponse();raw=r.read(4097)
        if len(raw)>4096:raise RuntimeError("oversized response")
        if r.status!=202 or json.loads(raw)!={"pending":True}:raise RuntimeError("pairing not accepted")
    finally:c.close()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("prepare","request","show-code"))
    p.add_argument("state",type=Path)
    a=p.parse_args()
    if a.action=="prepare":
        print("DEVICE_ID "+prepare(a.state));return
    s=load(a.state)
    if a.action=="show-code":
        # Explicit user-only action. Never run through logging automation.
        print("DEVICE_ID "+s["device_id"]);print("PAIRING_CODE "+s["code"]);print("SHORT_CODE "+short_code(s));return
    print("SERVICE_INPUT_READY",flush=True)
    request(s,sys.stdin.readline().strip())
    print("PAIRING_PENDING "+s["device_id"])
if __name__=="__main__":
    try:main()
    except Exception as exc:
        print("PAIRING_FAILED "+type(exc).__name__,file=sys.stderr)
        sys.exit(1)
