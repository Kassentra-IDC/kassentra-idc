"""Actual JS worker + Python bridge, in-process SQLite behind stdio only."""
import itertools
import json
from pathlib import Path
import queue
import subprocess
import threading
import time
import tempfile
import unittest
import uuid

from sites_queue_bridge import Bridge, Outbox, POLL, RESULT

ROOT = Path(__file__).resolve().parents[1]
MCP = "/mcp"
CALL = {"jsonrpc":"2.0","id":1,"method":"tools/call",
        "params":{"name":"idc_read_test_marker","arguments":{}}}
OUTCOME = {"content":"KASSENTRA_SITES_PILOT_OK:0123456789abcdef",
           "device_id":"local-lab","fixture":True}


class Transport:
    def __init__(self, case, worker_script="worker_stdio.mjs"):
        self.proc = subprocess.Popen(["node","--disable-warning=ExperimentalWarning",
                                      str(ROOT / "plugin/sites-adapter/tests" / worker_script)],
                                     stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
        case.addCleanup(self.close)
        self.replies = queue.Queue()
        self.stored = {}
        self.ids = itertools.count()
        self.reader = threading.Thread(target=self.read,daemon=True)
        self.reader.start()

    def read(self):
        for line in self.proc.stdout:
            self.replies.put(json.loads(line))

    def send(self, **params):
        ident = next(self.ids)
        self.proc.stdin.write(json.dumps({"id":ident,**params})+"\n")
        self.proc.stdin.flush()
        return ident

    def receive_raw(self, ident):
        deadline=time.monotonic()+10
        while ident not in self.stored:
            response=self.replies.get(timeout=max(0,deadline-time.monotonic()))
            self.stored[response["id"]]=response
        return self.stored.pop(ident)

    def receive(self, ident):
        response=self.receive_raw(ident)
        if response.get("status",200)>=400:
            raise RuntimeError("worker error",response["status"])
        return response["body"]

    def request(self, path, body):
        return self.receive(self.send(path=path, body=body))

    def close(self):
        self.proc.stdin.close()
        try:
            self.proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=2)
        self.reader.join(timeout=2)
        self.proc.stdout.close()


class Stage1bIntegration(unittest.TestCase):
    def ready_bridge(self, t, remote, fn):
        bridge = Bridge(remote, fn)
        for _ in range(100):
            state=bridge.step()
            if state!="idle":
                return bridge,state
            time.sleep(0.01)
        self.fail("worker never enqueued request")

    def test_roundtrip_recovers_client_and_lost_result_ack(self):
        t=Transport(self)
        hdr={"oai-authenticated-user-id":"fixture-owner","Idempotency-Key":str(uuid.uuid4())}
        first=t.send(path=MCP,headers=hdr,body=CALL)
        calls=[]
        acknowledgements=[]
        def remote(path, body):
            reply=t.request(path,body)
            if path==RESULT and "outcome" in body:
                acknowledgements.append(reply)
                if len(acknowledgements)==1:
                    raise TimeoutError("simulated loss after commit")
            return reply
        def fixture(op):
            calls.append(op)
            return OUTCOME
        b=Bridge(remote,fixture)
        with self.assertRaises(TimeoutError):
            for _ in range(100):
                self.assertEqual(b.step(),"idle")
                time.sleep(0.01)
        self.assertEqual(b.step(),"accepted")
        self.assertEqual(acknowledgements,[{"accepted":True},{"accepted":True}])
        second=t.send(path=MCP,headers=hdr,body={**CALL,"id":2})
        a,c=t.receive(first),t.receive(second)
        self.assertEqual(a["result"],c["result"])
        self.assertEqual(json.loads(a["result"]["content"][0]["text"])["content"],OUTCOME["content"])
        self.assertEqual(calls,["idc_read_test_marker"])
        self.assertEqual(t.request(POLL,{}),{"job":None})

    def test_aborted_client_can_reattach_before_bridge_executes(self):
        t=Transport(self)
        hdr={"oai-authenticated-user-id":"fixture-owner","Idempotency-Key":str(uuid.uuid4())}
        first=t.send(path=MCP,headers=hdr,body=CALL)
        self.assertEqual(t.receive(t.send(abort=first)),{"ok":True})
        lost=t.receive(first)
        self.assertTrue(lost["result"]["isError"])
        retry=t.send(path=MCP,headers=hdr,body={**CALL,"id":2})
        b,state=self.ready_bridge(t,t.request,lambda _:OUTCOME)
        self.assertEqual(state,"accepted")
        self.assertEqual(b.step(),"idle")
        answer=t.receive(retry)
        self.assertEqual(answer["id"],2)
        self.assertEqual(json.loads(answer["result"]["content"][0]["text"])["content"],OUTCOME["content"])

    def test_restarted_bridge_recovers_committed_result_without_reading_again(self):
        t = Transport(self)
        hdr = {"oai-authenticated-user-id": "fixture-owner", "Idempotency-Key": str(uuid.uuid4())}
        first = t.send(path=MCP, headers=hdr, body=CALL)
        calls = []
        def remote(path, body):
            reply = t.request(path, body)
            if path == RESULT and "outcome" in body:
                self.assertEqual(reply, {"accepted": True})
                raise TimeoutError("lost committed acknowledgement")
            return reply
        def op(name):
            calls.append(name)
            return OUTCOME
        with tempfile.TemporaryDirectory() as path:
            with Outbox(Path(path), "a"*64) as outbox:
                b = Bridge(remote, op, outbox=outbox)
                with self.assertRaises(TimeoutError):
                    for _ in range(100):
                        self.assertEqual(b.step(), "idle")
                        time.sleep(0.01)
            # New instance and file descriptor; only result replay is permitted.
            with Outbox(Path(path), "a"*64) as outbox:
                b = Bridge(t.request, lambda _: self.fail("operation replay"), outbox=outbox)
                self.assertEqual(b.step(), "accepted")
                self.assertIsNone(outbox.load())
                self.assertEqual(b.step(), "idle")
        answer = t.receive(first)
        self.assertEqual(json.loads(answer["result"]["content"][0]["text"])["content"], OUTCOME["content"])
        self.assertEqual(calls, ["idc_read_test_marker"])


if __name__ == "__main__":
    unittest.main()
