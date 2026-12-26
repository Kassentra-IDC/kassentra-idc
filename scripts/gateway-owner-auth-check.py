#!/usr/bin/env python3
"""Real password/consent, persistent AS state, PKCE, and actual restricted MCP read.
Synthetic credentials only; optional explicitly requested transient Funnel; never production owner state.
"""
import argparse,concurrent.futures,base64,hashlib,http.client,http.cookiejar,json,os,re,secrets,select,signal,socket,ssl,subprocess,tempfile,time,urllib.parse,urllib.request,urllib.error
from pathlib import Path
p=argparse.ArgumentParser()
for n in ('gateway','bridge','agent','admin','provider'):p.add_argument('--'+n,required=True,type=Path)
p.add_argument("--edge",type=Path)
p.add_argument("--funnel-host",help="Explicit temporary public test on a configured tailnet DNS name")
a=p.parse_args();os.umask(0o077)
if a.funnel_host and (not a.edge or not re.fullmatch(r"[a-z0-9.-]+\.ts\.net",a.funnel_host)):p.error("Funnel requires edge and exact ts.net host")
scripts=Path(__file__).resolve().parent
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def check(ok,label):
    assert ok,label
    print('PASS',label,flush=True)
with tempfile.TemporaryDirectory(prefix='kassentra-owner-test-') as temp:
    b=Path(temp);procs=[]
    pw=secrets.token_urlsafe(32)
    subprocess.run(['node',str(scripts/'owner-idp-init.mjs'),str(b/'state')],input=pw+'\n',text=True,check=True,stdout=subprocess.DEVNULL)
    owner=json.loads((b/'state'/'owner.json').read_text())['subject']
    def openssl(*x):subprocess.run(['openssl',*x],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    openssl('req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=ownerCA','-keyout',str(b/'ca.key'),'-out',str(b/'ca.pem'),'-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign')
    openssl('req','-new','-newkey','rsa:2048','-nodes','-subj','/CN=local','-keyout',str(b/'server.key'),'-out',str(b/'server.csr'))
    (b/'ext').write_text('basicConstraints=critical,CA:FALSE\nsubjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n')
    openssl('x509','-req','-in',str(b/'server.csr'),'-CA',str(b/'ca.pem'),'-CAkey',str(b/'ca.key'),'-CAcreateserial','-days','1','-extfile',str(b/'ext'),'-out',str(b/'server.pem'))
    tls=ssl.create_default_context(cafile=str(b/'ca.pem'))
    ap,gp=port(),port()
    while gp==ap:gp=port()
    mp,ep=port(),port()
    while len({ap,gp,mp,ep})!=4:mp,ep=port(),port()
    public=a.funnel_host or 'kassentra.example.test'
    public_tls=ssl.create_default_context() if a.funnel_host else tls
    issuer=f'https://{public}' if a.funnel_host else f'https://127.0.0.1:{ap}';resource=f'https://{public}/mcp' if a.edge else f'https://127.0.0.1:{gp}/mcp';redirect='http://127.0.0.1:43123/callback';cid='owner-client';icid='owner-introspection'
    (b/'idp.json').write_text(json.dumps(dict(issuer=issuer,resource=resource,port=ap,state_dir=str(b/'state'),client_id=cid,redirect_uri=redirect,introspection_client_id=icid,cert=str(b/'server.pem'),key=str(b/'server.key'))))
    (b/'oauth.json').write_text(json.dumps(dict(issuer=issuer,resource=resource,introspection_endpoint=issuer+'/token/introspection',client_id=icid,client_secret_file=str(b/'state'/'introspection.secret'),ca_file='/etc/ssl/certs/ca-certificates.crt' if a.funnel_host else str(b/'ca.pem'),acl={owner:['owner-pc']},allowed_client_ids=[cid])))
    (b/'lab.token').write_text(secrets.token_hex(32)); db=b/'registry.sqlite'
    def launch(cmd,name,ready=None):
        log=(b/(name+'.log')).open('w+');pr=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=log,text=True);procs.append((pr,log))
        if ready:
            assert select.select([pr.stdout],[],[],15)[0] and pr.stdout.readline().strip().startswith(ready),name+' startup'
        return pr
    def stop(pr):
        if pr.poll() is None:
            pr.send_signal(signal.SIGINT)
            try:pr.wait(6)
            except subprocess.TimeoutExpired:pr.kill();pr.wait()
    def provider(name):return launch(['node',str(scripts/'owner-idp.mjs'),str(a.provider),str(b/'idp.json')],name,'OWNER_IDP_READY')
    def https_request(port,method,path,data=None,headers=None):
        c=http.client.HTTPSConnection('127.0.0.1',port,context=tls,timeout=8)
        try:c.request(method,path,data,headers or {});r=c.getresponse();return r.status,r.read()
        finally:c.close()
    def edge_request(method,path,data=None,headers=None):
        c=http.client.HTTPConnection('127.0.0.1',ep,timeout=8)
        try:c.request(method,path,data,{'Host':public,**(headers or {})});r=c.getresponse();return r.status,r.read()
        finally:c.close()
    def public_request(method,path,data=None,headers=None):
        c=http.client.HTTPSConnection(public,443,context=public_tls,timeout=12)
        try:c.request(method,path,data,headers or {});r=c.getresponse();return r.status,r.read()
        finally:c.close()
    def form(path,data,headers=None):
        if a.funnel_host:return public_request('POST',path,urllib.parse.urlencode(data),{'Content-Type':'application/x-www-form-urlencoded',**(headers or {})})
        return https_request(ap,'POST',path,urllib.parse.urlencode(data),{'Content-Type':'application/x-www-form-urlencoded',**(headers or {})})
    class Callback(Exception):pass
    class Capture(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,req,fp,code,msg,h,url):
            if url.startswith(redirect):raise Callback(url)
            return super().redirect_request(req,fp,code,msg,h,url)
    def flow():
        verifier=secrets.token_urlsafe(48);state=secrets.token_hex(16)
        q=dict(client_id=cid,response_type='code',redirect_uri=redirect,scope='kassentra.read',resource=resource,code_challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('='),code_challenge_method='S256',state=state)
        opener=urllib.request.build_opener(urllib.request.HTTPSHandler(context=public_tls),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),Capture())
        def fetch(url,fields=None,origin=issuer):
            headers={'Origin':origin} if fields is not None else {}
            req=urllib.request.Request(url,urllib.parse.urlencode(fields).encode() if fields is not None else None,headers=headers)
            try:
                with opener.open(req,timeout=8) as r:return r.status,r.geturl(),r.read().decode()
            except urllib.error.HTTPError as e:return e.code,e.geturl(),e.read().decode()
        def nonce(text):
            x=re.search(r'name="csrf" value="([a-f0-9]{64})"',text);assert x,'form CSRF absent';return x.group(1)
        def callback(e):
            q=urllib.parse.parse_qs(urllib.parse.urlsplit(str(e)).query);assert q.get('state')==[state] and q.get('iss')==[issuer];return q
        return verifier,fetch,nonce,callback,issuer+'/auth?'+urllib.parse.urlencode(q)
    def authorize(negative=False,deny=False):
        verifier,fetch,nonce,callback,start=flow();status,url,text=fetch(start)
        check(status==200 and 'name="password"' in text,'browser owner login required') if negative else None
        csrf=nonce(text)
        if negative:
            check(fetch(url,dict(csrf=csrf,password=pw,decision='login'),origin='https://wrong.invalid')[0]==403,'cross-origin login denied')
            check(fetch(url,dict(csrf='0'*64,password=pw,decision='login'))[0]==403,'invalid CSRF denied')
            status,url,text=fetch(url,dict(csrf=csrf,password='invalid-password',decision='login'))
            check(status==401,'wrong owner password denied');csrf=nonce(text)
        status,url,text=fetch(url,dict(csrf=csrf,password=pw,decision='login'))
        assert status==200 and 'value="allow"' in text,'consent required'
        if negative:check(True,'explicit consent required')
        try:fetch(url,dict(csrf=nonce(text),decision='deny' if deny else 'allow'));raise AssertionError('callback absent')
        except Callback as e:q=callback(e)
        if deny:return q
        assert 'code' in q,q.keys()
        return verifier,q['code'][0]
    def exchange(v,c):return form('/token',dict(grant_type='authorization_code',client_id=cid,code=c,code_verifier=v,redirect_uri=redirect,resource=resource))
    def call(token,name,args):
        req=json.dumps(dict(jsonrpc='2.0',id=1,method='tools/call',params=dict(name=name,arguments=args)))
        request=public_request if a.funnel_host else edge_request if a.edge else lambda *x:https_request(gp,*x)
        status,body=request('POST','/mcp',req,{'Authorization':'Bearer '+token,'Content-Type':'application/json','Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})
        return status,json.loads(body) if status==200 else None
    def admin(*x):subprocess.run([str(a.admin),'--db',str(db),*x],check=True,stdout=subprocess.DEVNULL)
    try:
        idp=provider('idp')
        admin('init')
        gw=launch([str(a.gateway),'--registry-db',str(db),'--token-file',str(b/'lab.token'),'--port',str(gp),'--tls-cert',str(b/'server.pem'),'--tls-key',str(b/'server.key'),'--oauth-config',str(b/'oauth.json'),*(['--external-mcp-port',str(mp)] if a.edge else [])],'gw','LAB_LISTEN=')
        if a.edge:
            os.environ.update(XDG_DATA_HOME=str(b/'caddy-data'),XDG_CONFIG_HOME=str(b/'caddy-config'),EDGE_PORT=str(ep),PUBLIC_HOST=public,MCP_PORT=str(mp),AS_PORT=str(ap),AS_HOST=public if a.funnel_host else f'127.0.0.1:{ap}',CA_FILE=str(b/'ca.pem'))
            edge=launch([str(a.edge),'run','--config',str(scripts/'owner-edge.Caddyfile'),'--adapter','caddyfile'],'edge')
            for _ in range(50):
                try:
                    with socket.create_connection(('127.0.0.1',ep),.2):break
                except OSError:time.sleep(.1)
            status,body=edge_request('GET','/.well-known/oauth-authorization-server')
            check(status==200 and json.loads(body)['issuer']==issuer,'edge OAuth metadata')
            status,body=edge_request('GET','/.well-known/oauth-protected-resource/mcp')
            check(status==200 and json.loads(body)['resource']==resource,'edge MCP metadata')
            unauth=edge_request('POST','/mcp',json.dumps(dict(jsonrpc='2.0',id=1,method='tools/list',params={})),{'MCP-Protocol-Version':'2025-11-25','Content-Type':'application/json','Accept':'application/json, text/event-stream'})
            check(unauth[0]==401,'edge unauthenticated request denied: '+str(unauth[0]))
            check(edge_request('GET','/agent')[0]==404 and edge_request('POST','/pair/owner-pc')[0]==404,'edge denies agent and pairing')
            check(edge_request('GET','/mcp',headers={'Host':'wrong.invalid'})[0]==403,'edge rejects wrong host')
            check(edge_request('GET','/unknown')[0]==404,'edge rejects unknown route')
        if a.funnel_host:
            for mode in ('serve','funnel'):
                state=json.loads(subprocess.check_output(['tailscale',mode,'status','--json'],text=True))
                assert not state,'existing serve/funnel configuration; refusing overwrite'
            tun=launch(['tailscale','funnel','--https=443',f'http://127.0.0.1:{ep}'],'funnel')
            for _ in range(60):
                if tun.poll() is not None:raise RuntimeError('Funnel exited; check authorized operator')
                try:
                    st,body=public_request('GET','/.well-known/oauth-authorization-server')
                    if st==200 and json.loads(body)['issuer']==issuer:break
                except (OSError,ValueError,http.client.HTTPException):pass
                time.sleep(2)
            else:raise RuntimeError('Funnel public TLS not ready')
            check(True,'public HTTPS OAuth issuer verified')
            status,body=public_request('GET','/.well-known/oauth-protected-resource/mcp')
            check(status==200 and json.loads(body)['resource']==resource,'public MCP resource metadata')
            check(public_request('POST','/mcp',json.dumps(dict(jsonrpc='2.0',id=1,method='tools/list',params={})),{'Content-Type':'application/json','Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})[0]==401,'public unauthenticated MCP refused')
            check(public_request('GET','/agent/owner-pc')[0]==404 and public_request('POST','/pair/owner-pc')[0]==404,'public device routes closed')
        subprocess.run(['python3',str(scripts/'gateway-provider-preflight.py'),'--config',str(b/'oauth.json')],check=True)
        check(authorize(deny=True).get('error')==['access_denied'],'owner denial returns access_denied')
        v,c=authorize(negative=True)
        status,body=exchange(v,c);check(status==200,'real authorization code and PKCE produce token');token=json.loads(body)['access_token']
        check(call(token,'idc_list_devices',{})[0]==200,'real owner token reaches gateway')
        root=b/'root';root.mkdir();(root/'marker').write_text('OWNER-READ-OK');data=b/'data';data.mkdir()
        (b/'agent.toml').write_text('profile = "restricted"\nroots = ['+json.dumps(str(root))+']\npolicy_default = "deny"\n[policy.tools]\nidc_read_file = "allow"\n')
        admin('issue','--id','owner-pc','--name','Owner fixture','--ttl','60','--code-file',str(b/'pair'))
        dt=secrets.token_hex(32);(b/'device').write_text(dt)
        status,_=https_request(gp,'POST','/pair/owner-pc',json.dumps({'credential_sha256':hashlib.sha256(dt.encode()).hexdigest()}),{'Authorization':'Bearer '+(b/'pair').read_text().strip(),'Content-Type':'application/json'})
        assert status==204
        bridge=launch([str(a.bridge),'--port',str(gp),'--device-id','owner-pc','--token-file',str(b/'device'),'--agent',str(a.agent),'--config',str(b/'agent.toml'),'--data',str(data),'--tls-ca',str(b/'ca.pem')],'bridge')
        for _ in range(30):
            status,result=call(token,'idc_read_file',{'device_id':'owner-pc','path':str(root/'marker')})
            if status==200 and not result['result'].get('isError'):break
            time.sleep(.2)
        check(json.loads(result['result']['content'][0]['text'])['content']=='OWNER-READ-OK','real authenticated owner reads device marker')
        stop(idp);check(call(token,'idc_list_devices',{})[0]==503,'AS outage fail closed')
        idp=provider('idp-restart')
        check(call(token,'idc_list_devices',{})[0]==200,'persistent token remains valid after AS restart')
        status,_=form('/token/revocation',{'client_id':cid,'token':token,'token_type_hint':'access_token'})
        check(status==200 and call(token,'idc_list_devices',{})[0]==401,'owner token revocation enforced')
        v,c=authorize()
        check(exchange(secrets.token_urlsafe(48),c)[0]==400,'bad PKCE verifier rejected')
        v,c=authorize()
        check(exchange(v,c)[0]==200 and exchange(v,c)[0]!=200,'authorization code replay rejected')
        v,c=authorize()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            statuses=list(pool.map(lambda _:exchange(v,c)[0],range(2)))
        check(statuses.count(200)==1,'concurrent authorization code redeemed once')
        _,fetch,nonce,_,start=flow();status,url,text=fetch(start)
        for _ in range(6):
            status,url,text=fetch(url,dict(csrf=nonce(text),password='wrong-password',decision='login'))
            assert status==401
        check(fetch(url,dict(csrf=nonce(text),password=pw,decision='login'))[0]==429,'owner login rate limit')
        stop(idp);idp=provider('idp-lockout-restart')
        _,fetch,nonce,_,start=flow();status,url,text=fetch(start)
        check(fetch(url,dict(csrf=nonce(text),password=pw,decision='login'))[0]==429,'login lockout persists after restart')
        check((b/'state'/'oidc.sqlite').stat().st_mode&0o077==0,'persistent DB private')
    except BaseException:
        for _,log in procs:
            log.seek(0);print(log.read()[-1500:])
        raise
    finally:
        for pr,log in reversed(procs):stop(pr);log.close()
