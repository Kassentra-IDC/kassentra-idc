#!/usr/bin/env python3
"""Real external authorization server, authorization-code S256 PKCE, HTTPS and WSS.
Synthetic accounts only, no actual user login or external endpoint."""
import argparse,base64,hashlib,http.client,http.cookiejar,http.server,json,os,secrets,select,signal,socket,ssl,subprocess,tempfile,time,threading,urllib.parse,urllib.request
from pathlib import Path
parser=argparse.ArgumentParser()
for name in ("gateway","bridge","agent","admin","provider"):parser.add_argument("--"+name,required=True,type=Path)
parser.add_argument("--external-resource",action="store_true")
parser.add_argument("--external-path",default="/mcp")
parser.add_argument("--lan-ip")
parser.add_argument("--lan-peer")
parser.add_argument("--handoff-dir",type=Path)
parser.add_argument("--release-bridge",type=Path)
args=parser.parse_args(); os.umask(0o077)
physical=bool(args.lan_ip)
assert not physical or all((args.lan_peer,args.handoff_dir,args.release_bridge))
if physical:
    import ipaddress
    assert ipaddress.IPv4Address(args.lan_ip).is_private and ipaddress.IPv4Address(args.lan_peer).is_private
    assert args.handoff_dir.is_dir() and args.handoff_dir.stat().st_mode & 0o077==0

def digest(s):return hashlib.sha256(s.encode()).hexdigest()
def rand():return secrets.token_hex(32)
def port():
    with socket.socket() as s:s.bind(("127.0.0.1",0));return s.getsockname()[1]
with tempfile.TemporaryDirectory(prefix="kassentra-oauth-lab-") as folder:
    base=Path(folder); procs=[]; db=base/"registry.sqlite"; secret=secrets.token_urlsafe(32)+"+:/"; lab=rand()
    (base/"secret").write_text(secret); (base/"lab").write_text(lab)
    def check(ok,label):
        assert ok,label
        print("PASS",label,flush=True)
    def openssl(*a):subprocess.run(["openssl",*a],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=labCA","-keyout",str(base/"ca.key"),"-out",str(base/"ca.pem"),"-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign")
    openssl("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=loopback","-keyout",str(base/"server.key"),"-out",str(base/"server.csr"))
    (base/"ext").write_text("basicConstraints=critical,CA:FALSE\nsubjectAltName=IP:127.0.0.1"+(",IP:"+args.lan_ip if physical else "")+"\nextendedKeyUsage=serverAuth\n")
    openssl("x509","-req","-in",str(base/"server.csr"),"-CA",str(base/"ca.pem"),"-CAkey",str(base/"ca.key"),"-CAcreateserial","-days","1","-extfile",str(base/"ext"),"-out",str(base/"server.pem"))
    tls=ssl.create_default_context(cafile=str(base/"ca.pem"))
    gp=port(); ap=port(); lp=port(); mp=port() if args.external_resource else gp
    while args.external_resource and mp in (gp,ap,lp):mp=port()
    while ap==gp:ap=port()
    issuer=f"https://127.0.0.1:{ap}"; resource="https://kassentra.example.test"+args.external_path if args.external_resource else f"https://127.0.0.1:{gp}/mcp"; redirect="http://127.0.0.1:43123/callback"
    (base/"provider.json").write_text(json.dumps(dict(issuer=issuer,resource=resource,redirect=redirect,secret=secret,key=str(base/"server.key"),cert=str(base/"server.pem"))))
    (base/"oauth.json").write_text(json.dumps(dict(issuer=issuer,resource=resource,introspection_endpoint=issuer+"/token/introspection",client_id="fixture-resource",client_secret_file=str(base/"secret"),ca_file=str(base/"ca.pem"),acl={"alice":["alpha"],"bob":["beta"]},allowed_client_ids=["fixture-client"])))
    def launch(cmd,name):
        log=(base/(name+".log")).open("w+"); p=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=log,text=True);procs.append((p,log));return p
    def ready(p,prefix):
        assert select.select([p.stdout],[],[],20)[0]
        assert p.stdout.readline().strip().startswith(prefix),"startup failed"
    def stop(p):
        if p.poll() is None:
            p.send_signal(signal.SIGINT)
            try:p.wait(8)
            except subprocess.TimeoutExpired:p.kill();p.wait()
    def admin(*a):subprocess.run([str(args.admin),"--db",str(db),*a],check=True,stdout=subprocess.DEVNULL)
    def https_request(p,method,path,body=None,headers=None):
        c=http.client.HTTPSConnection("127.0.0.1",p,timeout=10,context=tls)
        try:c.request(method,path,body,headers or {});r=c.getresponse();return r.status,dict(r.getheaders()),r.read()
        finally:c.close()
    def form(path,fields):return https_request(ap,"POST",path,urllib.parse.urlencode(fields),{"Content-Type":"application/x-www-form-urlencoded"})
    class Capture(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,req,fp,code,msg,h,newurl):
            if newurl.startswith(redirect):raise Callback(newurl)
            return super().redirect_request(req,fp,code,msg,h,newurl)
    class Callback(Exception):pass
    def get_token(who,scope="kassentra.read",aud=None,bad_verifier=False,client_id="fixture-client"):
        verifier=secrets.token_urlsafe(48); challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("="); state=rand()
        query=dict(client_id=client_id,response_type="code",redirect_uri=redirect,scope=scope,resource=aud or resource,code_challenge=challenge,code_challenge_method="S256",state=state,login_hint=who)
        opener=urllib.request.build_opener(urllib.request.HTTPSHandler(context=tls),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),Capture())
        try:opener.open(issuer+"/auth?"+urllib.parse.urlencode(query),timeout=10);raise AssertionError("no callback")
        except Callback as e:params=urllib.parse.parse_qs(urllib.parse.urlsplit(str(e)).query)
        assert params.get("state")==[state] and "code" in params,params
        status,_,body=form("/token",dict(grant_type="authorization_code",code=params["code"][0],redirect_uri=redirect,client_id=client_id,code_verifier=(secrets.token_urlsafe(48) if bad_verifier else verifier),resource=aud or resource))
        if bad_verifier:return status
        assert status==200,body
        return json.loads(body)["access_token"]
    counter=0
    def mcp(token,method,params=None,extra=None):
        global counter
        counter+=1; req=dict(jsonrpc="2.0",id=counter,method=method)
        if params is not None:req["params"]=params
        headers={"Content-Type":"application/json","Accept":"application/json, text/event-stream","MCP-Protocol-Version":"2025-11-25"}
        if token:headers["Authorization"]="Bearer "+token
        headers.update(extra or {})
        status,h,body=https_request(mp,"POST","/mcp",json.dumps(req),headers)
        return status,h,json.loads(body) if status==200 else body
    def call(token,name,arguments):
        status,_,body=mcp(token,"tools/call",dict(name=name,arguments=arguments))
        assert status==200, (status,body)
        return body["result"]
    def devices(token):
        r=call(token,"idc_list_devices",{})
        assert not r.get("isError"),r
        return {d["device_id"]:d["online"] for d in json.loads(r["content"][0]["text"])["devices"]}
    artifact=None
    def wait_file(path,seconds=150):
        until=time.monotonic()+seconds
        while time.monotonic()<until:
            if path.is_file():return json.loads(path.read_text())
            time.sleep(.2)
        raise AssertionError("physical peer handoff timed out")
    try:
        provider=launch(["node",str(Path(__file__).with_name("oauth-fixture.mjs")),str(args.provider),str(base/"provider.json")],"provider");ready(provider,"OAUTH_FIXTURE_READY")
        subprocess.run(["python3",str(Path(__file__).with_name("gateway-provider-preflight.py")),"--config",str(base/"oauth.json")],check=True)
        admin("init")
        gateway_cmd=[str(args.gateway),"--registry-db",str(db),"--token-file",str(base/"lab"),"--port",str(gp),"--tls-cert",str(base/"server.pem"),"--tls-key",str(base/"server.key"),"--oauth-config",str(base/"oauth.json")]
        if args.external_resource:gateway_cmd+=["--external-mcp-port",str(mp)]
        if physical:gateway_cmd+=["--lan-agent-listen",f"{args.lan_ip}:{lp}","--lan-agent-peer",args.lan_peer]
        gw=launch(gateway_cmd,"gateway");ready(gw,"LAB_LISTEN=")
        if args.external_resource:
            until=time.monotonic()+5
            while time.monotonic()<until:
                try:
                    with socket.create_connection(("127.0.0.1",mp),timeout=.2):break
                except OSError:time.sleep(.1)
        status,h,b=mcp(None,"tools/list",{})
        lower={k.lower():v for k,v in h.items()}
        check(status==401 and "resource_metadata=" in lower.get("www-authenticate",""),"OAuth challenge")
        status,_,body=https_request(mp,"GET","/.well-known/oauth-protected-resource/mcp")
        meta=json.loads(body);check(status==200 and meta["resource"]==resource and meta["authorization_servers"]==[issuer],"protected resource metadata")
        check(mcp(lab,"tools/list",{})[0]==401,"lab bearer cannot bypass OAuth")
        if args.external_resource:
            check(lower.get("www-authenticate","").find("https://kassentra.example.test/.well-known/oauth-protected-resource"+args.external_path)>=0,"canonical external metadata challenge")
            check(https_request(mp,"GET","/.well-known/oauth-protected-resource"+args.external_path)[0]==200,"path-specific canonical metadata route")
            check(https_request(gp,"GET","/mcp")[0]==404,"registration listener has no MCP route")
            check(https_request(mp,"POST","/pair/alpha",headers={"Host":f"127.0.0.1:{mp}"})[0]==404,"external MCP listener has no pairing route even with rewritten Host")
            check(https_request(mp,"GET","/agent/alpha")[0]==404,"external MCP listener has no agent route")
            check(https_request(mp,"GET","/.well-known/oauth-protected-resource",headers={"Host":"kassentra.example.test"})[0]==200,"public Host and root metadata route")
            check(mcp(None,"tools/list",{},{"Host":"evil.invalid","X-Forwarded-Host":"kassentra.example.test"})[0]==403,"untrusted Host and forwarded spoof rejected")
            check(https_request(mp,"GET","/.well-known/oauth-protected-resource",headers={"Host":"evil.invalid"})[0]==403,"metadata wrong Host rejected")
            check(mcp(None,"tools/list",{},{"Host":"kassentra.example.test","Origin":"https://evil.invalid"})[0]==403,"untrusted Origin rejected")
        check(get_token("alice",bad_verifier=True)==400,"real provider rejects wrong PKCE verifier")
        alice=get_token("alice");bob=get_token("bob")
        check(mcp(alice,"initialize",{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"oauth-test","version":"1"}})[0]==200,"real OAuth access token initializes MCP")
        check(mcp(alice,"tools/list",{},{"Mcp-Session-Id":"foreign"})[0]==400,"session reuse denied")
        status,_,listing=mcp(alice,"tools/list",{})
        check(status==200 and all(t["annotations"]["readOnlyHint"] is True and t["annotations"]["destructiveHint"] is False for t in listing["result"]["tools"]),"read-only tool annotations")
        if args.external_resource:
            h2=subprocess.run(["curl","--noproxy","*","--http2","--cacert",str(base/"ca.pem"),"--max-time","5","--silent","--show-error","--output",os.devnull,"--write-out","%{http_version} %{http_code}",f"https://127.0.0.1:{mp}/.well-known/oauth-protected-resource"],capture_output=True,text=True,check=True)
            check(h2.stdout=="2 200","HTTP/2 authority accepted by protected-resource metadata")
        check(mcp(get_token("alice",client_id="unapproved-client"),"tools/list",{})[0]==403,"unapproved OAuth client rejected despite valid owner subject")
        if args.external_resource:check(mcp(alice,"tools/list",{},{"Host":"kassentra.example.test"})[0]==200,"valid resource token accepted for external Host")
        check(mcp(get_token("mallory"),"tools/list",{})[0]==403,"unapproved subject rejected")
        check(mcp(get_token("alice",scope="other.read"),"tools/list",{})[0]==403,"missing scope rejected")
        check(mcp(get_token("alice",aud=resource+"/other"),"tools/list",{})[0]==401,"wrong resource audience rejected")
        if physical:
            # Only the explicitly named peer can download the public project binary.
            # This one-file TLS server is temporary; no arbitrary file path or credentials.
            payload=args.release_bridge.read_bytes()
            class Artifact(http.server.BaseHTTPRequestHandler):
                def log_message(self,*_):pass
                def do_GET(self):
                    if self.client_address[0]!=args.lan_peer or self.path!="/idc-bridge":
                        self.send_error(403);return
                    self.send_response(200);self.send_header("Content-Length",str(len(payload)));self.end_headers();self.wfile.write(payload)
            artifact=http.server.ThreadingHTTPServer((args.lan_ip,0),Artifact)
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(str(base/"server.pem"),str(base/"server.key"))
            artifact.socket=ctx.wrap_socket(artifact.socket,server_side=True)
            threading.Thread(target=artifact.serve_forever,daemon=True).start()
            (args.handoff_dir/"ca.pem").write_bytes((base/"ca.pem").read_bytes())
            (args.handoff_dir/"ready.json").write_text(json.dumps(dict(host=args.lan_ip,port=lp,artifact_port=artifact.server_port,sha256=hashlib.sha256(payload).hexdigest())))
            # Source IP enforcement cannot be bypassed by headers.
            c=http.client.HTTPSConnection(args.lan_ip,lp,timeout=3,context=tls)
            c.request("GET","/agent/beta",headers={"X-Forwarded-For":args.lan_peer});r=c.getresponse()
            check(r.status==403,"LAN listener excludes non-peer source and spoofed header");r.read();c.close()
            handoff=wait_file(args.handoff_dir/"peer.json")
            artifact.shutdown();artifact.server_close();artifact=None
            check(handoff.get("negative_checks")==4,"physical peer rejects MCP/pair/wrong host/unauthenticated bridge")
            assert len(handoff["digest"])==64 and handoff["root"].startswith("/home/deck/kassentra-lan-")
        for id in ("alpha","beta"):
            p=base/id;p.mkdir();(p/"root").mkdir();(p/"data").mkdir()
            if physical and id=="beta":
                admin("issue","--id",id,"--name","SteamOS physical fixture","--ttl","60","--code-file",str(p/"pair"))
                status,_,_=https_request(gp,"POST","/pair/"+id,json.dumps({"credential_sha256":handoff["digest"]}),{"Content-Type":"application/json","Authorization":"Bearer "+(p/"pair").read_text().strip()})
                assert status==204,status
                (args.handoff_dir/"paired").write_text("ready")
                continue
            (p/"root"/"marker").write_text(id+"-OAUTH")
            (p/"config.toml").write_text('profile = "restricted"\nroots = ['+json.dumps(str(p/"root"))+']\npolicy_default = "deny"\n[policy.tools]\nidc_read_file = "allow"\n')
            admin("issue","--id",id,"--name",id,"--ttl","60","--code-file",str(p/"pair"))
            token=rand();(p/"token").write_text(token)
            status,_,_=https_request(gp,"POST","/pair/"+id,json.dumps({"credential_sha256":digest(token)}),{"Content-Type":"application/json","Authorization":"Bearer "+(p/"pair").read_text().strip()})
            assert status==204,status
            launch([str(args.bridge),"--port",str(gp),"--device-id",id,"--token-file",str(p/"token"),"--agent",str(args.agent),"--config",str(p/"config.toml"),"--data",str(p/"data"),"--tls-ca",str(base/"ca.pem")],id)
        if physical:alice=get_token("alice");bob=get_token("bob")
        end=time.monotonic()+(100 if physical else 10)
        refresh_at=time.monotonic()+40
        while time.monotonic()<end:
            if physical and time.monotonic()>refresh_at:
                alice=get_token("alice");bob=get_token("bob");refresh_at=time.monotonic()+40
            if devices(alice)=={"alpha":True} and devices(bob)=={"beta":True}:break
            time.sleep(.2)
        check(devices(alice)=={"alpha":True} and devices(bob)=={"beta":True},"subject ACL filters devices")
        def read(token,id):return call(token,"idc_read_file",{"device_id":id,"path":handoff["root"]+"/marker" if physical and id=="beta" else str(base/id/"root"/"marker")})
        check(json.loads(read(alice,"alpha")["content"][0]["text"])["content"]=="alpha-OAUTH","real file through OAuth+WSS")
        check(read(alice,"beta").get("isError") and read(bob,"alpha").get("isError"),"cross-subject read denied")
        check(json.loads(read(bob,"beta")["content"][0]["text"])["content"]=="beta-OAUTH","second subject independent")
        if physical:
            stop(gw)
            gw=launch(gateway_cmd,"gateway-restart");ready(gw,"LAB_LISTEN=")
            until=time.monotonic()+20
            while time.monotonic()<until:
                if devices(alice)=={"alpha":True} and devices(bob)=={"beta":True}:break
                time.sleep(.2)
            check(devices(alice)=={"alpha":True} and devices(bob)=={"beta":True},"both physical devices reconnect after gateway restart")
            check(json.loads(read(bob,"beta")["content"][0]["text"])["content"]=="beta-OAUTH","physical SteamOS read after reconnect")
            admin("revoke","--id","beta")
            until=time.monotonic()+10
            while time.monotonic()<until:
                if devices(bob)!={"beta":True}:break
                time.sleep(.2)
            check(read(bob,"beta").get("isError") and devices(alice)=={"alpha":True},"physical device revoke denies read and leaves other device intact")
        status,_,_=form("/token/revocation",{"client_id":"fixture-client","token":alice,"token_type_hint":"access_token"})
        check(status==200 and mcp(alice,"tools/list",{})[0]==401,"provider revocation enforced on next request")
        check(mcp(bob,"tools/list",{})[0]==200,"other subject still authorized")
        import sqlite3
        with sqlite3.connect(db) as c:rows=c.execute("SELECT action,device_id,actor,outcome FROM audit").fetchall()
        check(any(a=="read" and d=="alpha" and o=="ok" and json.loads(x)["sub"]=="alice" for a,d,x,o in rows if x.startswith("{")),"gateway audit uses verified subject")
        check(alice not in repr(rows) and bob not in repr(rows),"access tokens absent from audit")
        stop(provider)
        check(mcp(bob,"tools/list",{})[0]==503,"provider unavailable fails closed")
        for p,_ in reversed(procs):stop(p)
        check(gw.returncode==0,"gateway shutdown")
    except BaseException:
        for p,log in procs:log.seek(0);print(log.read()[-2000:])
        raise
    finally:
        if artifact:artifact.shutdown();artifact.server_close()
        for p,log in reversed(procs):stop(p);log.close()
