#!/usr/bin/env python3
"""Real SQLite pairing, revocation, restart and read-only bridge on loopback."""
import ssl
import argparse, concurrent.futures, hashlib, http.client, json, os, secrets, select, signal, sqlite3, subprocess, tempfile, time
from pathlib import Path
parser=argparse.ArgumentParser()
for name in ("gateway","bridge","agent","admin"): parser.add_argument("--"+name, required=True,type=Path)
parser.add_argument("--tls",action="store_true")
args=parser.parse_args()
if args.tls: assert "--tls-cert" in subprocess.check_output([str(args.gateway),"--help"],text=True),"TLS mode missing"
# Check the new mode exists before creating any process.
assert "--registry-db" in subprocess.check_output([str(args.gateway),"--help"],text=True), "persistent registry not implemented"
os.umask(0o077)
with tempfile.TemporaryDirectory(prefix="kassentra-pair-lab-") as folder:
    base=Path(folder); db=base/"registry.sqlite"
    client_token=secrets.token_hex(32); (base/"client.token").write_text(client_token)
    procs=[]
    if args.tls:
        def openssl(*a):
            subprocess.run(["openssl",*a],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        for name in ("ca","wrong-ca"):
            openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN="+name,"-keyout",str(base/(name+".key")),"-out",str(base/(name+".pem")),"-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign")
        openssl("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=loopback","-keyout",str(base/"server.key"),"-out",str(base/"server.csr"))
        (base/"server.ext").write_text("basicConstraints=critical,CA:FALSE\nsubjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
        openssl("x509","-req","-in",str(base/"server.csr"),"-CA",str(base/"ca.pem"),"-CAkey",str(base/"ca.key"),"-CAcreateserial","-days","1","-extfile",str(base/"server.ext"),"-out",str(base/"server.pem"))
        tls_context=ssl.create_default_context(cafile=str(base/"ca.pem"))
    def connection(port,host="127.0.0.1",context=None):
        if args.tls: return http.client.HTTPSConnection(host,port,timeout=12,context=context or tls_context)
        return http.client.HTTPConnection(host,port,timeout=12)

    def check(ok,label):
        assert ok,label
        print("PASS",label,flush=True)
    def admin(*argv,ok=True):
        p=subprocess.run([str(args.admin),"--db",str(db),*argv],capture_output=True,text=True)
        assert (p.returncode==0)==ok, p.stderr
    def launch(argv,name):
        log=(base/(name+".log")).open("w+")
        p=subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=log,text=True); procs.append((p,log)); return p
    def stop(p):
        if p.poll() is None:
            p.send_signal(signal.SIGINT)
            try: p.wait(10)
            except subprocess.TimeoutExpired: p.kill(); p.wait(); raise AssertionError("shutdown timeout")
    def wait_for(fn):
        end=time.monotonic()+10
        while time.monotonic()<end:
            if fn(): return True
            time.sleep(.15)
        return False
    try:
        admin("init")
        check(db.stat().st_mode & 0o077 == 0,"private SQLite file")
        def issue(id,ttl=60):
            path=base/(id+"-"+secrets.token_hex(4)+".pair")
            admin("issue","--id",id,"--name",id,"--ttl",str(ttl),"--code-file",str(path))
            assert path.stat().st_mode & 0o077 == 0
            return path.read_text().strip()
        def gateway(port=None):
            cmd=[str(args.gateway),"--registry-db",str(db),"--token-file",str(base/"client.token")]
            if port: cmd+=["--port",str(port)]
            if args.tls: cmd+=["--tls-cert",str(base/"server.pem"),"--tls-key",str(base/"server.key")]
            p=launch(cmd,"gateway-"+str(len(procs)))
            assert select.select([p.stdout],[],[],15)[0]
            line=p.stdout.readline().strip(); assert line.startswith("LAB_LISTEN=127.0.0.1:"),line
            return p,int(line.rsplit(":",1)[1])
        gw,port=gateway()
        if args.tls:
            for name,host,ctx in (("wrong CA","127.0.0.1",ssl.create_default_context(cafile=str(base/"wrong-ca.pem"))),("wrong hostname","localhost",tls_context)):
                c=connection(port,host,ctx)
                try:
                    c.request("GET","/mcp")
                    c.getresponse()
                    raise AssertionError(name+" accepted")
                except ssl.SSLCertVerificationError: check(True,"TLS "+name+" rejected")
                finally: c.close()
            c=http.client.HTTPConnection("127.0.0.1",port,timeout=3)
            try:
                c.request("GET","/mcp"); r=c.getresponse(); check(r.status>=400,"plaintext rejected")
            except (OSError,http.client.HTTPException): check(True,"plaintext rejected")
            finally: c.close()

        def pair(id,code,token,extra=None):
            h={"Authorization":"Bearer "+code,"Content-Type":"application/json"}
            h.update(extra or {})
            c=connection(port)
            try:
                c.request("POST","/pair/"+id,json.dumps({"credential_sha256":hashlib.sha256(token.encode()).hexdigest()}),h)
                r=c.getresponse(); r.read(); return r.status
            finally: c.close()
        def init():
            global session, counter
            session=None; counter=0
            _,session=request("initialize",{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"pair-check","version":"1"}})
            request("notifications/initialized",notification=True)
        def request(method,params=None,notification=False):
            global counter
            counter+=1
            data={"jsonrpc":"2.0","method":method}
            if not notification: data["id"]=counter
            if params is not None: data["params"]=params
            h={"Content-Type":"application/json","Accept":"application/json, text/event-stream","Authorization":"Bearer "+client_token}
            if session: h.update({"Mcp-Session-Id":session,"MCP-Protocol-Version":"2025-11-25"})
            c=connection(port)
            try:
                c.request("POST","/mcp",json.dumps(data),h); r=c.getresponse(); sid=r.getheader("Mcp-Session-Id")
                if notification: assert r.status==202; return None,sid
                assert r.status==200,r.status
                while True:
                    line=r.readline()
                    if not line: raise AssertionError("no result")
                    if line.startswith(b"data:") and line[5:].strip():
                        v=json.loads(line[5:])
                        if v.get("id")==counter: return v["result"],sid
                    elif line.startswith(b"{"): return json.loads(line)["result"],sid
            finally: c.close()
        init()
        def call(name,arguments): return request("tools/call",{"name":name,"arguments":arguments})[0]
        def online():
            r=call("idc_list_devices",{}); assert not r.get("isError")
            return {d["device_id"]:d["online"] for d in json.loads(r["content"][0]["text"])["devices"]}
        check(online()=={},"empty registry")
        a=issue("alpha"); b=issue("beta")
        token_a=secrets.token_hex(32); token_b=secrets.token_hex(32)
        check(pair("alpha",b,token_a)==401,"pairing bound to target ID")
        check(pair("alpha",a,client_token)==409,"client credential cannot become device")
        check(pair("alpha",a,token_a,{"Origin":"https://untrusted.invalid"})==403,"pairing origin rejected")
        check(pair("alpha",a,token_a)==204,"one-time pairing succeeds")
        check(pair("alpha",a,token_b)==401,"pairing replay rejected")
        check(pair("beta",b,token_a)==409,"duplicate device credential rejected")
        check(pair("beta",b,token_b)==204,"second device paired")
        short=issue("expired",1); time.sleep(1.2)
        check(pair("expired",short,secrets.token_hex(32))==401,"expired code rejected")
        code=issue("race")
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            result=sorted(pool.map(lambda _:pair("race",code,secrets.token_hex(32)),range(2)))
        check(result==[204,401],"concurrent redeem exactly once")
        admin("revoke","--id","race")
        check(online()=={"alpha":False,"beta":False},"paired IDs persistent")
        def bridge(id,token,ca="ca.pem"):
            p=base/id
            p.mkdir(exist_ok=True); (p/"root").mkdir(exist_ok=True); (p/"data").mkdir(exist_ok=True)
            (p/"root"/"marker").write_text(id+"-PAIRED")
            (p/"token").write_text(token)
            (p/"config.toml").write_text('profile = "restricted"\nroots = ['+json.dumps(str(p/"root"))+']\npolicy_default = "deny"\n[policy.tools]\nidc_read_file = "allow"\n')
            cmd=[str(args.bridge),"--port",str(port),"--device-id",id,"--token-file",str(p/"token"),"--agent",str(args.agent),"--config",str(p/"config.toml"),"--data",str(p/"data")]
            if args.tls: cmd+=["--tls-ca",str(base/ca)]
            return launch(cmd,id+"-"+str(len(procs)))
        if args.tls:
            bad=bridge("alpha",token_a,"wrong-ca.pem")
            time.sleep(1.5)
            check(online()=={"alpha":False,"beta":False},"bridge refuses untrusted certificate")
            stop(bad)
        pa,pb=bridge("alpha",token_a),bridge("beta",token_b)
        check(wait_for(lambda:online()=={"alpha":True,"beta":True}),"paired real bridges")
        def read(id): return call("idc_read_file",{"device_id":id,"path":str(base/id/"root"/"marker")})
        check(json.loads(read("alpha")["content"][0]["text"])["content"]=="alpha-PAIRED","paired real read")
        admin("revoke","--id","alpha")
        check(wait_for(lambda:online()=={"beta":True}),"live revocation removes active lease")
        check(read("alpha").get("isError"),"revoked read denied")
        check(wait_for(lambda:pa.poll() is not None),"revoked bridge cannot reconnect")
        check(json.loads(read("beta")["content"][0]["text"])["content"]=="beta-PAIRED","other device unaffected")
        stop(gw); gw,newport=gateway(port); assert newport==port; init()
        check(wait_for(lambda:online()=={"beta":True}),"registry and revocation survive gateway restart")
        check(read("alpha").get("isError"),"revoked read remains denied after restart")
        # Fail closed if persistent authority/audit becomes inaccessible.
        os.chmod(db,0o644)
        try:
            check(call("idc_list_devices",{}).get("isError"),"unavailable private registry fails closed")
            check(read("beta").get("isError"),"audit unavailable denies read")
        finally:
            os.chmod(db,0o600)
        check(wait_for(lambda:online()=={"beta":True}),"bridge returns after authority restored")
        fresh=issue("alpha"); fresh_token=secrets.token_hex(32)
        check(pair("alpha",fresh,fresh_token)==204,"explicit re-pair same stable ID")
        old=bridge("alpha",token_a)
        check(wait_for(lambda:old.poll() is not None) and old.returncode!=0,"old credential denied after re-pair")
        new=bridge("alpha",fresh_token)
        check(wait_for(lambda:online()=={"alpha":True,"beta":True}),"new credential reconnects same ID")
        check(json.loads(read("alpha")["content"][0]["text"])["content"]=="alpha-PAIRED","re-paired device reads")
        stop(new)
        with sqlite3.connect(db) as c:
            rows=c.execute("SELECT action,device_id,actor,outcome FROM audit ORDER BY seq").fetchall()
        check(("read","beta","lab-client","ok") in rows and ("revoke","alpha","lab-admin","ok") in rows and ("pair","alpha","pair-code","ok") in rows,"audit attributes action and target")
        check(("connect","beta","device-credential","ok") in rows and ("disconnect","alpha","device-credential","closed") in rows,"connection audit bound to credential identity")
        raw=repr(rows)
        check(all(secret not in raw for secret in (a,b,token_a,token_b,client_token,fresh,fresh_token)),"audit contains no credentials")
        stop(pb); stop(gw)
        check(gw.returncode==0,"graceful shutdown")
    except BaseException:
        for p,log in procs:
            log.seek(0); print(log.read()[-1000:])
        raise
    finally:
        for p,log in reversed(procs):
            stop(p); log.close()
