"""Isolated real Rust gateway lifecycle for the two synthetic operations only."""
import http.client
import json
import secrets
import select
import signal
import subprocess
import tempfile
from pathlib import Path

class FixtureGateway:
    def __init__(self,gateway,agent):
        self.gateway,self.agent=str(gateway),str(agent)
        self.tmp=None
        self.process=None
        self.log=None
        self.restarts=0

    def __enter__(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="kassentra-sites-pilot-")
        try:
            self.base=Path(self.tmp.name)
            self.root=self.base/"fixture"
            self.root.mkdir(mode=0o700)
            (self.base/"data").mkdir(mode=0o700)
            self.marker="KASSENTRA_SITES_PILOT_OK:"+secrets.token_hex(8)
            (self.root/"marker.txt").write_text(self.marker)
            (self.base/"agent.toml").write_text('profile = "restricted"\nroots = ['+json.dumps(str(self.root))+']\npolicy_default = "deny"\n[policy.tools]\nidc_read_file = "allow"\n')
            self.lab=secrets.token_hex(32)
            token=self.base/"lab.token"
            token.touch(mode=0o600)
            token.write_text(self.lab)
            self.log=(self.base/"gateway.log").open("w+")
            self.start()
            return self
        except BaseException:
            self.__exit__(None,None,None)
            raise

    def start(self):
        self.process=subprocess.Popen([self.gateway,"--agent",self.agent,"--config",str(self.base/"agent.toml"),
            "--data",str(self.base/"data"),"--token-file",str(self.base/"lab.token")],
            stdout=subprocess.PIPE,stderr=self.log,text=True)
        try:
            if not select.select([self.process.stdout],[],[],15)[0]:
                raise RuntimeError("fixture gateway startup timeout")
            listen=self.process.stdout.readline().strip()
            if not listen.startswith("LAB_LISTEN=127.0.0.1:"):
                raise RuntimeError("fixture gateway startup failed")
            self.port=int(listen.rsplit(":",1)[1])
            if not self.operation("idc_list_devices")["devices"][0]["online"]:
                raise RuntimeError("fixture device offline")
            if self.operation("idc_read_test_marker")["content"]!=self.marker:
                raise RuntimeError("fixture marker mismatch")
        except BaseException:
            self.stop()
            raise

    def stop(self):
        p=self.process
        if p is None:return
        if p.poll() is None:
            p.send_signal(signal.SIGINT)
            try:p.wait(8)
            except subprocess.TimeoutExpired:
                p.kill();p.wait()
        p.stdout.close()
        self.process=None

    def ensure(self):
        if self.process is not None and self.process.poll() is None:return
        self.stop()
        if self.restarts>=3:raise RuntimeError("fixture gateway restart limit")
        self.restarts+=1
        self.start()

    def __exit__(self,*_):
        try:self.stop()
        finally:
            if self.log is not None:self.log.close()
            if self.tmp is not None:self.tmp.cleanup()

    def rpc(self,payload,session=None,method='POST'):
        headers={'Content-Type':'application/json','Accept':'application/json, text/event-stream','Authorization':'Bearer '+self.lab}
        if session:headers.update({'Mcp-Session-Id':session,'MCP-Protocol-Version':'2025-11-25'})
        c=http.client.HTTPConnection('127.0.0.1',self.port,timeout=5)
        try:
            c.request(method,'/mcp',json.dumps(payload) if payload is not None else None,headers)
            r=c.getresponse();sid=r.getheader('Mcp-Session-Id')
            if r.status==200 and 'text/event-stream' in (r.getheader('Content-Type') or ''):
                body=b''
                while True:
                    line=r.readline(65537)
                    if not line or len(line)>65536:break
                    if line.startswith(b'data:'):
                        body=line[5:].strip()
                        if body and json.loads(body).get('id')==payload.get('id'):break
            else:body=r.read(65537)
            if len(body)>65536:raise RuntimeError('response too large')
            return r.status,sid,json.loads(body) if body.startswith(b'{') else None
        finally:c.close()
    def tool(self,name,args):
        status,sid,r=self.rpc({'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'kassentra-sites-pilot','version':'1'}}})
        if not (status==200 and sid and r['result']['protocolVersion']=='2025-11-25'):
            raise RuntimeError('fixture MCP initialization failed')
        try:
            if self.rpc({'jsonrpc':'2.0','method':'notifications/initialized'},sid)[0]!=202:
                raise RuntimeError('fixture MCP notification failed')
            status,_,r=self.rpc({'jsonrpc':'2.0','id':2,'method':'tools/call','params':{'name':name,'arguments':args}},sid)
            if not (status==200 and 'result' in r and not r['result'].get('isError')):
                raise RuntimeError('fixture MCP call failed')
            return json.loads(r['result']['content'][0]['text'])
        finally:
            try:self.rpc(None,sid,method='DELETE')
            except Exception:pass

    def operation(self,op):
        if op=="idc_read_test_marker":
            data=self.tool("idc_read_file",{"device_id":"local-lab","path":str(self.root/"marker.txt")})
            return {"content":data["content"],"device_id":"local-lab","fixture":True}
        if op=="idc_list_devices":
            d=self.tool("idc_list_devices",{})["devices"][0]
            return {"devices":[{"device_id":d["device_id"],"online":d["online"] is True}]}
        raise ValueError("unsupported fixture operation")
