#!/usr/bin/env python3
"""Real gateway + two real bridge processes + two restricted agent children, loopback only."""
import argparse, hashlib, http.client, json, os, secrets, select, signal, subprocess, tempfile, time
from pathlib import Path
parser=argparse.ArgumentParser()
for name in ("gateway","bridge","agent"): parser.add_argument("--"+name, required=True, type=Path)
args=parser.parse_args()
os.umask(0o077)
with tempfile.TemporaryDirectory(prefix="kassentra-ws-lab-") as folder:
    base=Path(folder)
    gateway_token=secrets.token_hex(32)
    (base/"gateway.token").write_text(gateway_token)
    devices=[]
    tokens={}
    for ident in ("device-a","device-b"):
        p=base/ident
        p.mkdir(); (p/"root").mkdir(); (p/"data").mkdir()
        (p/"root"/"marker.txt").write_text(ident+"-REAL")
        (p/"config.toml").write_text('profile = "restricted"\nroots = ['+json.dumps(str(p/"root"))+']\npolicy_default = "deny"\n[policy.tools]\nidc_read_file = "allow"\n')
        token=secrets.token_hex(32); tokens[ident]=token
        (p/"token").write_text(token)
        devices.append({"id":ident,"name":ident,"credential_sha256":hashlib.sha256(token.encode()).hexdigest()})
    (base/"registry.json").write_text(json.dumps({"devices":devices}))
    processes=[]
    def launch(argv, name):
        log=(base/(name+".log")).open("w+")
        proc=subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=log, text=True)
        processes.append((proc,log))
        return proc
    def stop(proc):
        if proc.poll() is None:
            proc.send_signal(signal.SIGINT)
            try: proc.wait(10)
            except subprocess.TimeoutExpired:
                proc.kill(); proc.wait()
                raise AssertionError("graceful shutdown timeout")
    def check(ok,label):
        assert ok,label
        print("PASS",label,flush=True)
    def wait_until(fn):
        until=time.monotonic()+12
        while time.monotonic()<until:
            if fn(): return True
            time.sleep(.15)
        return False
    try:
        gw=launch([str(args.gateway.resolve()),"--registry",str(base/"registry.json"),"--token-file",str(base/"gateway.token")],"gateway")
        assert select.select([gw.stdout],[],[],15)[0], "gateway startup timeout"
        line=gw.stdout.readline().strip()
        assert line.startswith("LAB_LISTEN=127.0.0.1:"), "gateway registry mode unavailable"
        port=int(line.rsplit(":",1)[1])
        session=None
        request_id=0
        def request(method, params=None, *, notification=False):
            global request_id
            request_id+=1
            payload={"jsonrpc":"2.0","method":method}
            if not notification: payload["id"]=request_id
            if params is not None: payload["params"]=params
            h={"Content-Type":"application/json","Accept":"application/json, text/event-stream","Authorization":"Bearer "+gateway_token}
            if session: h.update({"Mcp-Session-Id":session,"MCP-Protocol-Version":"2025-11-25"})
            c=http.client.HTTPConnection("127.0.0.1",port,timeout=12)
            try:
                c.request("POST","/mcp",json.dumps(payload),h)
                res=c.getresponse(); sid=res.getheader("Mcp-Session-Id")
                if notification: assert res.status==202; return None,sid
                assert res.status==200,res.status
                while True:
                    line=res.readline()
                    if not line: raise AssertionError("missing result")
                    if line.startswith(b"data:"):
                        if not line[5:].strip(): continue
                        v=json.loads(line[5:])
                        if v.get("id")==request_id: return v["result"],sid
                    elif line.startswith(b"{"):
                        return json.loads(line)["result"],sid
            finally: c.close()
        _,session=request("initialize",{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"multi-check","version":"1"}})
        request("notifications/initialized",notification=True)
        def call(name,arguments): return request("tools/call",{"name":name,"arguments":arguments})[0]
        def online():
            r=call("idc_list_devices",{})
            return {d["device_id"]:d["online"] for d in json.loads(r["content"][0]["text"])["devices"]}
        def connect(ident,token,origin=None):
            c=http.client.HTTPConnection("127.0.0.1",port,timeout=5)
            h={"Authorization":"Bearer "+token,"Upgrade":"websocket","Connection":"Upgrade","Sec-WebSocket-Version":"13","Sec-WebSocket-Key":"dGhlIHNhbXBsZSBub25jZQ=="}
            if origin: h["Origin"]=origin
            c.request("GET","/agent/"+ident,headers=h)
            res=c.getresponse(); status=res.status; c.close(); return status
        def bridge(ident):
            p=base/ident
            return launch([str(args.bridge.resolve()),"--port",str(port),"--device-id",ident,"--token-file",str(p/"token"),"--agent",str(args.agent.resolve()),"--config",str(p/"config.toml"),"--data",str(p/"data")],ident)
        check(online()=={"device-a":False,"device-b":False},"registered offline IDs")
        check(connect("device-a",tokens["device-b"])==401,"cross-device credential rejected")
        check(connect("unknown",tokens["device-a"])==401,"unknown device rejected")
        check(connect("device-a",gateway_token)==401,"client token not an agent credential")
        check(connect("device-a",tokens["device-a"],"https://untrusted.invalid")==403,"agent Origin rejected")
        a,b=bridge("device-a"),bridge("device-b")
        check(wait_until(lambda: all(online().values())),"two real agents online")
        check(connect("device-a",tokens["device-a"])==409,"duplicate online connection rejected")
        def read(ident,target): return call("idc_read_file",{"device_id":ident,"path":str(base/target/"root/marker.txt")})
        for ident in tokens:
            r=read(ident,ident)
            check(not r.get("isError") and json.loads(r["content"][0]["text"])["content"]==ident+"-REAL","real routed marker "+ident)
        check(read("device-a","device-b").get("isError"),"wrong device root denied")
        check(call("idc_run",{"command":"printf NEVER"}).get("isError"),"shell blocked")
        stop(a)
        check(wait_until(lambda: online()=={"device-a":False,"device-b":True}),"disconnect isolated")
        check(read("device-a","device-a").get("isError"),"offline call rejected")
        a=bridge("device-a")
        check(wait_until(lambda: all(online().values())),"same stable ID reconnects")
        check(not read("device-a","device-a").get("isError"),"read after reconnect")
        # A bridge must not remain online when its actual local MCP child dies.
        children=subprocess.check_output(["ps","--ppid",str(a.pid),"-o","pid=,args="],text=True).splitlines()
        child=[int(line.split()[0]) for line in children if "idc-agent mcp" in line]
        assert len(child)==1, children
        os.kill(child[0],signal.SIGKILL)
        check(wait_until(lambda: online()=={"device-a":False,"device-b":True}),"dead local MCP child is offline")
        # Restart the gateway while B's bridge remains in place; its retry must reconnect.
        stop(gw); check(gw.returncode==0,"first gateway shutdown")
        gw=launch([str(args.gateway.resolve()),"--registry",str(base/"registry.json"),"--token-file",str(base/"gateway.token"),"--port",str(port)],"gateway-restarted")
        assert select.select([gw.stdout],[],[],15)[0], "gateway restart timeout"
        assert gw.stdout.readline().strip()=="LAB_LISTEN=127.0.0.1:"+str(port)
        session=None
        _,session=request("initialize",{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"multi-check","version":"1"}})
        request("notifications/initialized",notification=True)
        check(wait_until(lambda: online()=={"device-a":False,"device-b":True}),"bridge reconnects after gateway restart")
        check(not read("device-b","device-b").get("isError"),"correct read after gateway restart")
        stop(a); stop(b)
        check(wait_until(lambda: not any(online().values())),"both disconnected")
        stop(gw)
        check(gw.returncode==0,"gateway shutdown")
    except BaseException:
        for p,log in processes:
            log.seek(0)
            print(log.read()[-1200:])
        raise
    finally:
        for p,log in reversed(processes):
            stop(p); log.close()
