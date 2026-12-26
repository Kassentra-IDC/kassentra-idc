import importlib.util,tempfile,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location("idc_device",Path(__file__).with_name("idc-device.py"))
dev=importlib.util.module_from_spec(spec);spec.loader.exec_module(dev)

class MultiServer(unittest.TestCase):
    def test_empty_long_poll_repolls_immediately_then_stops_on_refusal(self):
        from unittest.mock import patch, Mock
        remote=Mock(poll_waited=True)
        for status in (401,403):
            with tempfile.TemporaryDirectory() as d, patch.object(dev,"TerminalAgent"), patch.object(dev,"Bridge") as bridge:
                bridge.return_value.step.side_effect=["idle",dev.FatalTransport("HTTP "+str(status))]
                sleeps=[]
                result=dev.run_shift(remote,5000,None,None,Path(d),"seed",self.fail,clock=lambda:1000,sleep=sleeps.append)
                self.assertEqual(result,"closed")
                self.assertEqual(sleeps,[])
                self.assertEqual(bridge.return_value.step.call_count,2)

    def test_server_list_file(self):
        with tempfile.TemporaryDirectory() as d:
            home=Path(d);(home/".config/kassentra-idc").mkdir(parents=True)
            with self.assertRaises(SystemExit):dev.server_origins(None,home)  # C396: no built-in server
            (home/".config/kassentra-idc/server").write_text("https://a.example\nhttps://b.workers.dev\nhttps://a.example\n")
            self.assertEqual(dev.server_origins(None,home),["https://a.example","https://b.workers.dev"])
            for bad in ("http://a.example","https://a.example/mcp","https://a.example x","https://1 https://2 https://3 https://4 https://5"):
                with self.assertRaises(ValueError):dev.server_origins(bad,home)

    def test_refused_server_only_pauses_itself(self):
        calls,lines,sleeps=[],[],[]
        def run():
            calls.append(1)
            if len(calls)==1:raise dev.FatalTransport("HTTP 401")
            if len(calls)==2:raise OSError("down")
            raise KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            dev.serve_forever("https://b.workers.dev",run,lines.append,sleep=sleeps.append)
        self.assertEqual(lines,["SERVER_REFUSED HTTP 401","SERVER_ERROR OSError"])
        self.assertEqual(sleeps,[60,30])


class Extension(unittest.TestCase):
    def test_legacy_grant_and_new_epoch_do_not_merge(self):
        from sites_queue_transport import HTTPSQueue
        from unittest.mock import Mock
        device="11111111-1111-4111-8111-111111111111"
        remote=HTTPSQueue("https://fixture.invalid","1"*64,"",device_id=device,grant_until=5000)
        remote._post=Mock(side_effect=[{"grant_until":5000},{"grant_until":8000,"shift_id":5000},
                                      {"grant_until":9000,"shift_id":9000},{"grant_until":10000}])
        self.assertEqual(remote.grant(),5000)
        self.assertEqual(remote.grant(),8000)
        self.assertIsNone(remote.grant())
        self.assertIsNone(remote.grant())
        self.assertEqual((remote.shift_id,remote.grant_until),(5000,8000))

    def test_same_agent_past_original_end(self):
        from unittest.mock import patch, Mock
        remote=Mock(poll_waited=True,shift_id=5000)
        remote.grant.return_value=12000
        now=[1000]
        with tempfile.TemporaryDirectory() as d, patch.object(dev,"TerminalAgent") as agent, patch.object(dev,"Bridge") as bridge:
            def step():
                now[0]+=4500
                return "idle"
            bridge.return_value.step.side_effect=step
            dev.run_shift(remote,5000,None,None,Path(d),"seed",self.fail,clock=lambda:now[0])
            agent.assert_called_once()
            self.assertEqual(bridge.return_value.step.call_count,3)

    def test_live_background_session_survives_extension(self):
        import json,os,time,uuid
        from unittest.mock import patch
        from sites_queue_transport import HTTPSQueue
        from test_sites_queue_e2e import Transport
        device="11111111-1111-4111-8111-111111111111"
        with patch.dict(os.environ,{"KASSENTRA_TEST_SCOPE":"terminal-session","KASSENTRA_TEST_RELEASE":"1"}):
            worker=Transport(self,"linux_read_stdio.mjs")
        epoch=worker.receive(worker.send(deadline=True))["until"]
        remote=HTTPSQueue("https://fixture.invalid","1"*64,"",device_id=device,grant_until=epoch)
        def post(path,body,*args):
            reply=worker.receive_raw(worker.send(path=path,body=body))
            if reply["status"]!=200:raise dev.FatalTransport("HTTP %d"%reply["status"])
            return reply["body"]
        remote._post=post
        def send(name,**args):
            return worker.send(path="/mcp",headers={"oai-authenticated-user-id":"fixture-owner","Idempotency-Key":str(uuid.uuid4())},
                body={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":{"device_id":device,**args}}})
        now=[dev.now_ms()]
        pending=[send("idc_run",command="echo still-running; exec sleep 60",background=True)]
        results=[]
        def event(message):
            if message!="TASK accepted":return
            result=worker.receive(pending.pop())["result"]
            self.assertFalse(result.get("isError"),result)
            results.append(json.loads(result["content"][0]["text"]))
            if len(results)==1:
                updated=worker.receive(worker.send(extend_grant=True))
                self.assertGreater(updated["until"],epoch)
                now[0]=epoch+1
                pending.append(send("idc_process_output",session_id=results[0]["session_id"],stream="stdout",offset_bytes=0))
            else:
                self.assertTrue(worker.receive(worker.send(revoke_grant=True))["revoked"])
        with tempfile.TemporaryDirectory() as d:
            workspace=Path(d)/"workspace";workspace.mkdir()
            state=Path(d)/"state";state.mkdir(mode=0o700)
            limit=time.monotonic()+12
            def sleep(_):
                self.assertLess(time.monotonic(),limit)
                time.sleep(.04)
            dev.run_shift(remote,epoch,os.environ["KASSENTRA_TEST_AGENT"],workspace,state,"seed",event,clock=lambda:now[0],sleep=sleep)
            self.assertEqual(len(results),2)
            self.assertIn("still-running",results[1]["data"])
            self.assertEqual(remote.shift_id,epoch)
            self.assertGreater(remote.grant_until,epoch)
            self.assertEqual({p.name for p in state.iterdir()},{"terminal-"+str(epoch),"outbox-"+str(epoch)})

if __name__=="__main__":unittest.main()
