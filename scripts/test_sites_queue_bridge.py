import unittest
import tempfile
from pathlib import Path
from sites_queue_bridge import Bridge, Outbox, POLL, RESULT

JOB = {"id":"11111111-1111-4111-8111-111111111111",
       "lease":"22222222-2222-4222-8222-222222222222",
       "op":"idc_list_devices","expires":30_000}


class BridgeTests(unittest.TestCase):
    def make(self, remote):
        self.calls = []
        self.now = 0
        def op(name):
            self.calls.append(name)
            return {"fixture":True}
        return Bridge(remote, op, lambda: self.now, lambda: self.now)

    def test_post_reconnect_retries_only_identical_result(self):
        payloads = []
        def remote(path, data):
            if path == POLL:
                return {"job":JOB}
            if data.get("start"):
                return {"execute":True}
            payloads.append(data)
            if len(payloads) == 1:
                raise TimeoutError("lost response")
            return {"accepted":True}
        bridge = self.make(remote)
        with self.assertRaises(TimeoutError):
            bridge.step()
        self.assertEqual(bridge.step(), "accepted")
        self.assertEqual(payloads[0], payloads[1])
        self.assertEqual(self.calls, [JOB["op"]])

    def test_lost_permit_never_executes(self):
        count = 0
        def remote(path, data):
            nonlocal count
            if path == POLL:
                count += 1
                return {"job":JOB if count == 1 else None}
            self.assertTrue(data["start"])
            raise ConnectionError("response lost")
        b = self.make(remote)
        with self.assertRaises(ConnectionError):
            b.step()
        self.assertEqual(b.step(), "idle")
        self.assertFalse(self.calls)

    def test_denied_permit_never_executes(self):
        b = self.make(lambda path, data: {"job":JOB} if path == POLL else {"execute":False})
        self.assertEqual(b.step(), "start_denied")
        self.assertFalse(self.calls)

    def test_pending_result_expires_without_reexecuting(self):
        def remote(path, data):
            if path == POLL:
                return {"job":JOB}
            if data.get("start"):
                return {"execute":True}
            raise TimeoutError()
        b = self.make(remote)
        with self.assertRaises(TimeoutError):
            b.step()
        self.now = 30
        self.assertEqual(b.step(), "result_expired")
        self.assertEqual(len(self.calls), 1)

    def test_refuses_unapproved_operation(self):
        b = self.make(lambda path, data: {"job":{**JOB,"op":"idc_start_process"}})
        with self.assertRaises(ValueError):
            b.step()
        self.assertFalse(self.calls)

    def test_durable_result_survives_bridge_restart(self):
        attempts, executions = [], []
        def remote(path, data):
            if path == POLL:
                return {"job": JOB}
            if data.get("start"):
                return {"execute": True}
            attempts.append(data)
            if len(attempts) == 1:
                raise ConnectionError("result acknowledgement lost")
            return {"accepted": True}
        def operation(name):
            executions.append(name)
            return {"fixture": True}
        with tempfile.TemporaryDirectory() as d:
            with Outbox(Path(d), "a"*64) as outbox:
                b = Bridge(remote, operation, lambda: 0, lambda: 0, outbox=outbox)
                with self.assertRaises(ConnectionError):
                    b.step()
            with Outbox(Path(d), "a"*64) as outbox:
                b = Bridge(remote, operation, lambda: 1, lambda: 1, outbox=outbox)
                self.assertEqual(b.step(), "accepted")
                self.assertIsNone(outbox.load())
        self.assertEqual(attempts[0], attempts[1])
        self.assertEqual(executions, [JOB["op"]])

    def test_outbox_expiry_and_scope_fail_closed(self):
        record = {"id": JOB["id"], "lease": JOB["lease"], "outcome": {"error": True}}
        with tempfile.TemporaryDirectory() as d:
            with Outbox(Path(d), "a"*64) as outbox:
                outbox.save(record, JOB["expires"])
                with self.assertRaises(OSError):
                    with Outbox(Path(d), "a"*64):
                        pass
            with Outbox(Path(d), "b"*64) as outbox:
                with self.assertRaises(ValueError):
                    Bridge(lambda *_: self.fail("network"), lambda *_: self.fail("execution"),
                           lambda: 0, lambda: 0, outbox=outbox)
            with Outbox(Path(d), "a"*64) as outbox:
                b = Bridge(lambda *_: self.fail("network"), lambda *_: self.fail("execution"),
                           lambda: 31, lambda: 31, outbox=outbox)
                self.assertIsNone(b.pending)
                self.assertIsNone(outbox.load())

    def test_storage_failure_stops_new_leases(self):
        class BadStore:
            def load(self):
                return None
            def save(self, *_):
                raise OSError("disk failure")
        requests = []
        calls = []
        def remote(path, data):
            requests.append((path, data))
            return {"job": JOB} if path == POLL else {"execute": True}
        b = Bridge(remote, lambda op: calls.append(op) or {"error": True},
                   lambda: 0, lambda: 0, outbox=BadStore())
        with self.assertRaises(OSError):
            b.step()
        with self.assertRaises(RuntimeError):
            b.step()
        self.assertEqual(len(requests), 2)
        self.assertEqual(calls, [JOB["op"]])

if __name__ == "__main__":
    unittest.main()
