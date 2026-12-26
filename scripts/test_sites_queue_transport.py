"""New transport acceptance: real loopback TLS, actual Worker queue, no external traffic."""
import os
import signal
import http.server
import json
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path
from sites_queue_bridge import Bridge, Outbox, POLL, RESULT
from sites_queue_transport import HTTPSQueue, RetryableTransport, FatalTransport, drive
from test_sites_queue_e2e import Transport, CALL, OUTCOME
from sites_fixture_gateway import FixtureGateway

class HTTPSChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        d=Path(cls.tmp.name)
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes",
                        "-keyout",str(d/"key"),"-out",str(d/"cert"),"-days","1",
                        "-subj","/CN=localhost","-addext","subjectAltName=IP:127.0.0.1"],
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
        cls.server_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.server_context.load_cert_chain(d/"cert",d/"key")
        cls.client_context=ssl.create_default_context(cafile=str(d/"cert"))
    def setUp(self):
        self.worker=Transport(self)
        self.status=None
        self.status_content_type=None
        self.drop=None
        self.requests=[]
        case=self
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*a): pass
            def do_POST(self):
                body=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                case.requests.append(self.path)
                if (self.headers.get("OAI-Sites-Authorization")!="Bearer fixture-service" or
                    body.pop("token",None)!="e"*64):
                    self.send_error(401);return
                if case.status:
                    self.send_response(case.status)
                    self.send_header("Location","https://127.0.0.1:1/never")
                    if case.status_content_type:self.send_header("Content-Type",case.status_content_type)
                    self.end_headers();return
                reply=case.worker.request(self.path,body)
                if case.drop and case.drop(self.path,body):
                    self.connection.shutdown(socket.SHUT_RDWR);self.connection.close();return
                raw=json.dumps(reply).encode()
                self.send_response(200);self.send_header("Content-Type","application/json")
                self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)
        self.server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Handler)
        self.server.socket=self.server_context.wrap_socket(self.server.socket,server_side=True)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.addCleanup(self.stop_server)
        self.url="https://127.0.0.1:"+str(self.server.server_port)
        self.remote=HTTPSQueue(self.url,"e"*64,"fixture-service",context=self.client_context)
    def stop_server(self):
        self.server.shutdown();self.server.server_close();self.thread.join(2)
    def call(self):
        return self.worker.send(path="/mcp",headers={"oai-authenticated-user-id":"fixture-owner",
            "Idempotency-Key":str(uuid.uuid4())},body=CALL)
    def test_lost_result_ack_and_restart(self):
        ident=self.call()
        count=[]
        self.drop=lambda path,body:path==RESULT and "outcome" in body
        with tempfile.TemporaryDirectory() as d:
            with Outbox(Path(d),"a"*64) as box:
                b=Bridge(self.remote,lambda op:count.append(op) or OUTCOME,outbox=box)
                with self.assertRaises(RetryableTransport):
                    for _ in range(50):
                        b.step();time.sleep(.02)
                self.assertIsNotNone(box.load())
            self.drop=None
            with Outbox(Path(d),"a"*64) as box:
                b=Bridge(self.remote,lambda _:self.fail("replayed operation"),outbox=box)
                self.assertEqual(b.step(),"accepted")
                self.assertIsNone(box.load())
        self.assertEqual(len(count),1)
        self.assertFalse(self.worker.receive(ident)["result"].get("isError",False))
    def test_lost_start_is_not_replayed(self):
        ident=self.call()
        self.drop=lambda path,body:path==RESULT and body.get("start") is True
        b=Bridge(self.remote,lambda _:self.fail("ambiguous permit executed"))
        with self.assertRaises(RetryableTransport):
            for _ in range(50):
                b.step();time.sleep(.02)
        self.drop=None
        self.assertEqual(b.step(),"idle")
        self.assertEqual(self.requests.count(RESULT),1)
    def test_status_and_tls_fail_closed(self):
        for status in [401,403,302,400]:
            self.status=status
            with self.assertRaises(FatalTransport):self.remote(POLL,{})
        self.status=503
        with self.assertRaises(RetryableTransport):self.remote(POLL,{})
        self.status=None
        with self.assertRaises(FatalTransport):
            HTTPSQueue(self.url,"e"*64,"fixture-service")(POLL,{})
        self.assertEqual(self.remote(POLL,{}),{"job":None})
    def test_hosting_401_is_not_owner_pending(self):
        stale=HTTPSQueue(self.url,"e"*64,"stale-service",context=self.client_context)
        with self.assertRaisesRegex(FatalTransport,"^hosting authorization failed$"):
            stale(POLL,{})
        self.status=401
        self.status_content_type="application/json"
        with self.assertRaisesRegex(FatalTransport,"^HTTP 401$"):
            self.remote(POLL,{})
    def test_real_gateway_restart_and_pending_result(self):
        gateway=os.environ["KASSENTRA_TEST_GATEWAY"]
        agent=os.environ["KASSENTRA_TEST_AGENT"]
        ident=self.call()
        calls=[]
        with tempfile.TemporaryDirectory() as d, FixtureGateway(gateway,agent) as local:
            self.drop=lambda path,body:path==RESULT and "outcome" in body
            with Outbox(Path(d),"a"*64) as box:
                b=Bridge(self.remote,lambda op:calls.append(op) or local.operation(op),outbox=box)
                with self.assertRaises(RetryableTransport):
                    for _ in range(50):
                        b.step();time.sleep(.02)
                old=local.process.pid
                local.process.send_signal(signal.SIGINT)
                local.process.wait(10)
            local.ensure()
            self.assertNotEqual(old,local.process.pid)
            self.drop=None
            with Outbox(Path(d),"a"*64) as box:
                b=Bridge(self.remote,lambda _:self.fail("operation replay"),outbox=box)
                self.assertEqual(b.step(),"accepted")
            result=self.worker.receive(ident)["result"]
            self.assertEqual(json.loads(result["content"][0]["text"])["content"],local.marker)
            self.assertEqual(calls,["idc_read_test_marker"])
            ident=self.call()
            b=Bridge(self.remote,local.operation)
            for _ in range(50):
                if b.step()=="accepted":break
                time.sleep(.02)
            else:self.fail("reconnected gateway did not execute")
            result=self.worker.receive(ident)["result"]
            self.assertEqual(json.loads(result["content"][0]["text"])["content"],local.marker)

class WaitingClient(unittest.TestCase):
    def test_driver_backoff_and_fatal_stop(self):
        clock=[0];sleeps=[];events=[];steps=iter([RetryableTransport("network"),RetryableTransport("network"),"idle",FatalTransport("authorization")])
        class Fake:
            def step(self):
                x=next(steps)
                if isinstance(x,Exception):raise x
                return x
        def sleep(n):sleeps.append(n);clock[0]+=n
        with self.assertRaises(FatalTransport):
            drive(Fake(),30,events.append,monotonic=lambda:clock[0],sleep=sleep)
        self.assertEqual(sleeps,[1,2,1])
        self.assertIn("REVERSE_CONNECTED",events)

    def test_wait_and_timeout_fit_shift(self):
        from unittest.mock import patch
        with patch("sites_queue_transport.time.time",return_value=1000), patch("http.client.HTTPSConnection") as connect:
            remote=HTTPSQueue("https://example.test","e"*64,None,device_id=str(uuid.uuid4()),grant_until=1005000)
            response=connect.return_value.getresponse.return_value
            response.status=200
            response.headers.get_content_type.return_value="application/json"
            response.read.return_value=b'{"job":null}'
            response.headers.get.side_effect={"X-IDC-Waited":"1"}.get
            remote(POLL,{})
            self.assertTrue(remote.poll_waited)
            response.headers.get.side_effect={}.get
            remote(POLL,{})
            self.assertFalse(remote.poll_waited)
            wait=float(connect.return_value.request.call_args.args[3]["X-IDC-Wait"])
            self.assertTrue(0<wait<connect.call_args.kwargs["timeout"]<5)
            remote.grant_until=1000000
            with self.assertRaisesRegex(FatalTransport,"HTTP 403"):
                remote(POLL,{})
            self.assertEqual([c.args[1] for c in connect.return_value.request.call_args_list],
                             ["/device-agent/poll", "/device-agent/poll", "/device-agent/grant"])

if __name__=="__main__":unittest.main()
