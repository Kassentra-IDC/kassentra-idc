"""Two distinct real Rust fixture agents on one Debian host, scoped HTTPS/Worker."""
import http.server
import json
import os
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path
from test_sites_queue_e2e import Transport
from sites_fixture_gateway import FixtureGateway
from sites_queue_transport import HTTPSQueue,FatalTransport
from sites_queue_bridge import Bridge
A="11111111-1111-4111-8111-111111111111"
B="22222222-2222-4222-8222-222222222222"

class ScopedRealGateway(unittest.TestCase):
    def test_two_fixtures_and_revocation(self):
        gateway=os.environ["KASSENTRA_TEST_GATEWAY"]
        agent=os.environ["KASSENTRA_TEST_AGENT"]
        w=Transport(self,"device_worker_stdio.mjs")
        with tempfile.TemporaryDirectory() as d:
            cert,key=Path(d)/"cert",Path(d)/"key"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",str(key),
                "-out",str(cert),"-days","1","-subj","/CN=localhost","-addext","subjectAltName=IP:127.0.0.1"],
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
            server_ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);server_ctx.load_cert_chain(cert,key)
            client_ctx=ssl.create_default_context(cafile=str(cert))
            class Handler(http.server.BaseHTTPRequestHandler):
                def log_message(self,*args):pass
                def do_POST(self):
                    if self.headers.get("OAI-Sites-Authorization")!="Bearer fixture-service":
                        self.send_error(401);return
                    body=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                    r=w.receive_raw(w.send(path=self.path,body=body))
                    raw=json.dumps(r["body"]).encode()
                    self.send_response(r["status"]);self.send_header("Content-Type","application/json")
                    self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)
            server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Handler)
            server.socket=server_ctx.wrap_socket(server.socket,server_side=True)
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                url="https://127.0.0.1:"+str(server.server_port)
                def call(device):
                    return w.send(path="/mcp",headers={"oai-authenticated-user-id":"fixture-owner","Idempotency-Key":str(uuid.uuid4())},
                        body={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"idc_read_test_marker","arguments":{"device_id":device}}})
                def complete(bridge):
                    for _ in range(50):
                        if bridge.step()=="accepted":return
                        time.sleep(.02)
                    self.fail("scoped fixture did not complete")
                def result(ident):
                    return json.loads(w.receive(ident)["result"]["content"][0]["text"])
                with FixtureGateway(gateway,agent) as a,FixtureGateway(gateway,agent) as b:
                    self.assertNotEqual(a.marker,b.marker)
                    ra=HTTPSQueue(url,"1"*64,"fixture-service",context=client_ctx,device_id=A)
                    rb=HTTPSQueue(url,"2"*64,"fixture-service",context=client_ctx,device_id=B)
                    ba,bb=Bridge(ra,a.operation),Bridge(rb,b.operation)
                    ia,ib=call(A),call(B)
                    complete(bb);complete(ba)
                    self.assertEqual(result(ia),{"device_id":A,"content":a.marker,"fixture":True})
                    self.assertEqual(result(ib),{"device_id":B,"content":b.marker,"fixture":True})
                    self.assertEqual(w.receive(w.send(revoke=A)),{"revoked":True})
                    with self.assertRaises(FatalTransport):ba.step()
                    ia,ib=call(A),call(B)
                    complete(bb)
                    self.assertTrue(w.receive(ia)["result"]["isError"])
                    self.assertEqual(result(ib)["content"],b.marker)
            finally:
                server.shutdown();server.server_close();thread.join(2)
if __name__=="__main__":unittest.main()
