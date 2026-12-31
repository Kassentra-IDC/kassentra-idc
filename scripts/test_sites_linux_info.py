import os
import unittest
import json
import time
import uuid
import http.server
import ssl
import subprocess
import tempfile
import threading
from pathlib import Path
from sites_queue_transport import HTTPSQueue,FatalTransport
from sites_queue_bridge import Outbox
from test_sites_queue_e2e import Transport
from sites_queue_bridge import Bridge,POLL,BLOB
from sites_linux_info import SESSION_OPS
from sites_linux_info import minimize
from sites_linux_info import LinuxInfo,OP

class LinuxInfoTest(unittest.TestCase):
    def test_actual_agent_minimized_output(self):
        with LinuxInfo(os.environ["KASSENTRA_TEST_AGENT"]) as info:
            result=info(OP)
            self.assertEqual(result["os"],"linux")
            self.assertEqual(set(result),{"os","arch","cpu_count","memory_total_bytes","memory_available_bytes","uptime_secs"})
            self.assertGreater(result["cpu_count"],0)
            self.assertGreater(result["memory_total_bytes"],0)
            self.assertLessEqual(result["memory_available_bytes"],result["memory_total_bytes"])
            with self.assertRaises(ValueError):info("idc_run")
            with self.assertRaises(ValueError):info("idc_read_file")
    def test_real_agent_through_scoped_queue(self):
        t=Transport(self,"linux_read_stdio.mjs")
        device="11111111-1111-4111-8111-111111111111"
        token="1"*64
        until=t.receive(t.send(deadline=True))["until"]
        request={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":OP,"arguments":{"device_id":device}}}
        ident=t.send(path="/mcp",headers={"oai-authenticated-user-id":"fixture-owner","Idempotency-Key":str(uuid.uuid4())},body=request)
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory)
            cert,key=base/"cert",base/"key"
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
                    response=t.receive_raw(t.send(path=self.path,body=body))
                    raw=json.dumps(response["body"]).encode()
                    self.send_response(response["status"]);self.send_header("Content-Type","application/json")
                    self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)
            server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Handler)
            server.socket=server_ctx.wrap_socket(server.socket,server_side=True)
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                remote=HTTPSQueue("https://127.0.0.1:"+str(server.server_port),token,"fixture-service",context=client_ctx,device_id=device,grant_until=until)
                calls=[]
                with LinuxInfo(os.environ["KASSENTRA_TEST_AGENT"]) as agent, Outbox(base/"outbox","a"*64) as outbox:
                    def operation(op):
                        calls.append(op)
                        return agent(op)
                    bridge=Bridge(remote,operation,allowed_ops={OP},outbox=outbox)
                    for _ in range(100):
                        if bridge.step()=="accepted":break
                        time.sleep(.02)
                    else:self.fail("no result")
                response=t.receive(ident)
                self.assertEqual(t.receive(t.send(revoke=device)),{"revoked":True})
                with self.assertRaises(FatalTransport):remote(POLL,{})
            finally:
                server.shutdown();server.server_close();thread.join(2)
        result=json.loads(response["result"]["content"][0]["text"])
        self.assertEqual(calls,[OP])
        self.assertEqual(result["os"],"linux")
        self.assertEqual(set(result),{"os","arch","cpu_count","memory_total_bytes","memory_available_bytes","uptime_secs"})
        self.assertGreater(result["memory_total_bytes"],0)
    def test_actual_agent_processes_are_bounded_and_minimized(self):
        with LinuxInfo(os.environ["KASSENTRA_TEST_AGENT"]) as info:
            result=info("idc_list_processes")
        self.assertEqual(set(result),{"processes"})
        self.assertGreater(len(result["processes"]),0)
        self.assertLessEqual(len(result["processes"]),20)
        for row in result["processes"]:
            self.assertEqual(set(row),{"pid","name","memory_bytes"})
            self.assertGreater(row["pid"],0)
            self.assertLessEqual(len(row["name"]),64)
            self.assertGreaterEqual(row["memory_bytes"],0)
    def test_workspace_root_listing_real_agent_opt_in_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/"workspace";root.mkdir()
            (root/"readme.txt").write_text("not returned")
            (root/"src").mkdir()
            (root/".secret").write_text("not returned")
            (root/"link").symlink_to("/etc")
            with LinuxInfo(os.environ["KASSENTRA_TEST_AGENT"]) as info:
                with self.assertRaises(ValueError):info("idc_list_dir")
            with LinuxInfo(os.environ["KASSENTRA_TEST_AGENT"],workspace_root=root) as info:
                result=info("idc_list_dir")
                self.assertEqual(result,{"entries":[{"name":"readme.txt","type":"file"},{"name":"src","type":"dir"}],"truncated":False})
                for op in ("idc_system_info","idc_list_processes","idc_read_file","idc_start_process"):
                    with self.assertRaises(ValueError):info(op)
    def test_workspace_document_read_real_agent_and_path_bound(self):
        import base64
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/"workspace";root.mkdir()
            content=b"A"*1024+b"END"
            (root/"README.md").write_bytes(content)
            (root/"private.txt").write_text("not authorized")
            (root/"canonical.md").symlink_to("/etc/passwd")
            with LinuxInfo(os.environ["KASSENTRA_TEST_AGENT"],workspace_root=root) as info:
                with self.assertRaises(ValueError):info("idc_read_file",{"path":"README.md","offset_bytes":0})
            with LinuxInfo(os.environ["KASSENTRA_TEST_AGENT"],workspace_root=root,workspace_read=True) as info:
                result=info("idc_read_file",{"path":"README.md","offset_bytes":0})
                self.assertEqual(base64.b64decode(result["data"]),content[:1024])
                self.assertEqual(result["next_offset"],1024)
                tail=info("idc_read_file",{"path":"README.md","offset_bytes":1024})
                self.assertEqual(base64.b64decode(tail["data"]),b"END")
                for path in ("private.txt","../README.md","/etc/passwd"):
                    with self.assertRaises(ValueError):info("idc_read_file",{"path":path,"offset_bytes":0})
                with self.assertRaises(RuntimeError):info("idc_read_file",{"path":"canonical.md","offset_bytes":0})
                from unittest.mock import patch
                with patch.dict(os.environ,{"KASSENTRA_TEST_SCOPE":"workspace-read"}):
                    transport=Transport(self,"linux_read_stdio.mjs")
                until=transport.receive(transport.send(deadline=True))["until"]
                device="11111111-1111-4111-8111-111111111111"
                request={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"idc_read_file","arguments":{"device_id":device,"path":"README.md","offset_bytes":1024}}}
                ident=transport.send(path="/mcp",headers={"oai-authenticated-user-id":"fixture-owner","Idempotency-Key":str(uuid.uuid4())},body=request)
                def remote(path,body):
                    return transport.request("/device-agent/poll" if path==POLL else "/device-agent/result", {**body,"device_id":device,"token":"1"*64,"grant_until":until})
                with Outbox(Path(directory)/"outbox","b"*64) as outbox:
                    bridge=Bridge(remote,info,allowed_ops={"idc_read_file"},outbox=outbox)
                    for _ in range(100):
                        if bridge.step()=="accepted":break
                        time.sleep(.02)
                    else:self.fail("no file result")
                response=transport.receive(ident)
                page=json.loads(response["result"]["content"][0]["text"])
                self.assertEqual(base64.b64decode(page["data"]),b"END")
                self.assertEqual(page["next_offset"],1027)
    def test_terminal_git_status_only_with_persistent_audit(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/"workspace";root.mkdir()
            data=Path(directory)/"terminal-data";data.mkdir(mode=0o700)
            subprocess.run(["git","init","-q",str(root)],check=True)
            (root/"tracked.txt").write_text("fixture")
            subprocess.run(["git","-C",str(root),"add","tracked.txt"],check=True)
            before=(root/".git"/"index").read_bytes()
            with LinuxInfo(os.environ["KASSENTRA_TEST_AGENT"],workspace_root=root,terminal_data=data) as info:
                for args in (None,{"command":"git status; id"},{"command":"git status","cwd":"/etc"},{"command":"git diff"}):
                    with self.assertRaises(ValueError):info("idc_run",args)
                with self.assertRaises(ValueError):info("idc_read_file",{"path":"README.md","offset_bytes":0})
                self.assertFalse((data/"audit.jsonl").exists())
                result=info("idc_run",{"command":"git status"})
            self.assertEqual(result["exit_code"],0)
            self.assertIn("tracked.txt",result["output"])
            self.assertFalse(result["truncated"])
            self.assertEqual((root/".git"/"index").read_bytes(),before)
            audit=[json.loads(line) for line in (data/"audit.jsonl").read_text().splitlines()]
            events=[e for e in audit if e["tool"]=="idc_run"]
            self.assertEqual([e["phase"] for e in events],["intent","result"])
            self.assertEqual(events[-1]["status"],"ok")
            self.assertTrue(all(e.get("full_text") is None for e in events))
    def test_terminal_scoped_worker_through_real_agent(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/"workspace";root.mkdir()
            data=Path(directory)/"terminal-data";data.mkdir(mode=0o700)
            subprocess.run(["git","init","-q",str(root)],check=True)
            (root/"fixture.txt").write_text("fixture")
            subprocess.run(["git","-C",str(root),"add","fixture.txt"],check=True)
            with patch.dict(os.environ,{"KASSENTRA_TEST_SCOPE":"terminal-status"}):
                transport=Transport(self,"linux_read_stdio.mjs")
            until=transport.receive(transport.send(deadline=True))["until"]
            device="11111111-1111-4111-8111-111111111111"
            request={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"idc_run","arguments":{"device_id":device,"command":"git status"}}}
            ident=transport.send(path="/mcp",headers={"oai-authenticated-user-id":"fixture-owner","Idempotency-Key":str(uuid.uuid4())},body=request)
            calls=[]
            def remote(path,body):
                return transport.request("/device-agent/poll" if path==POLL else "/device-agent/result",{**body,"device_id":device,"token":"1"*64,"grant_until":until})
            with LinuxInfo(os.environ["KASSENTRA_TEST_AGENT"],workspace_root=root,terminal_data=data) as agent, Outbox(Path(directory)/"outbox","c"*64) as outbox:
                def operation(op,args):
                    calls.append((op,args))
                    return agent(op,args)
                b=Bridge(remote,operation,allowed_ops={"idc_run"},outbox=outbox)
                for _ in range(100):
                    if b.step()=="accepted":break
                    time.sleep(.02)
                else:self.fail("no terminal result")
                self.assertEqual(b.step(),"idle")
                bad={"id":str(uuid.uuid4()),"lease":str(uuid.uuid4()),"expires":int(time.time()*1000)+30000,"op":"idc_run","args":{"command":"git status; id"}}
                unsafe=Bridge(lambda path,*_:{"job":bad} if path==POLL else self.fail("invalid lease reached START"),operation,allowed_ops={"idc_run"})
                with self.assertRaises(ValueError):unsafe.step()
            response=transport.receive(ident)
            result=json.loads(response["result"]["content"][0]["text"])
            self.assertEqual(result["exit_code"],0)
            self.assertIn("fixture.txt",result["output"])
            self.assertEqual(calls,[("idc_run",{"command":"git status"})])
            self.assertEqual(len([e for line in (data/"audit.jsonl").read_text().splitlines() if (e:=json.loads(line))["tool"]=="idc_run"]),2)
    def test_owner_command_digest_binds_exact_local_shell(self):
        import hashlib
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/"workspace";root.mkdir()
            data=Path(directory)/"terminal-data";data.mkdir(mode=0o700)
            command="printf '%s' 'IDC_OWNER_FIXTURE' > marker.txt; printf '%s' 'IDC_RESULT'; exit 7"
            digest=hashlib.sha256(command.encode()).hexdigest()
            with self.assertRaises(ValueError):
                LinuxInfo(os.environ["KASSENTRA_TEST_AGENT"],workspace_root=root,terminal_command_hash=digest)
            with LinuxInfo(os.environ["KASSENTRA_TEST_AGENT"],workspace_root=root,terminal_data=data,terminal_command_hash=digest) as agent:
                for args in ({"command":command+" "},{"command":"git status"},{"command":command,"cwd":"/etc"},{"command":command,"shell":"/bin/bash"}):
                    with self.assertRaises(ValueError):agent("idc_run",args)
                self.assertFalse((root/"marker.txt").exists())
                self.assertFalse((data/"audit.jsonl").exists())
                result=agent("idc_run",{"command":command})
            self.assertEqual(result,{"exit_code":7,"output":"IDC_RESULT","stderr":"","truncated":False})
            self.assertEqual((root/"marker.txt").read_text(),"IDC_OWNER_FIXTURE")
            audit_text=(data/"audit.jsonl").read_text()
            events=[e for line in audit_text.splitlines() if (e:=json.loads(line))["tool"]=="idc_run"]
            self.assertEqual([e["phase"] for e in events],["intent","result"])
            self.assertTrue(all(e.get("full_text") is None for e in events))
            self.assertNotIn(command,audit_text)
    def test_general_terminal_through_one_use_scoped_queue(self):
        import hashlib
        from unittest.mock import patch
        command="grep -q '^NoNewPrivs:[[:space:]]*1$' /proc/self/status || exit 99; printf '%s' 'IDC_GENERAL'; exit 7"
        digest=hashlib.sha256(command.encode()).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/"workspace";root.mkdir()
            data=Path(directory)/"terminal-data";data.mkdir(mode=0o700)
            with patch.dict(os.environ,{"KASSENTRA_TEST_SCOPE":"terminal-command","KASSENTRA_TEST_COMMAND":command}):
                transport=Transport(self,"linux_read_stdio.mjs")
            until=transport.receive(transport.send(deadline=True))["until"]
            device="11111111-1111-4111-8111-111111111111"
            request={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"idc_run","arguments":{"device_id":device,"command":command}}}
            ident=transport.send(path="/mcp",headers={"oai-authenticated-user-id":"fixture-owner","Idempotency-Key":str(uuid.uuid4())},body=request)
            calls=[]
            def remote(path,body):
                return transport.request("/device-agent/poll" if path==POLL else "/device-agent/result",{**body,"device_id":device,"token":"1"*64,"grant_until":until})
            def operation(op,args,approved_hash):
                calls.append((op,approved_hash))
                with LinuxInfo(os.environ["KASSENTRA_TEST_AGENT"],workspace_root=root,terminal_data=data,terminal_command_hash=approved_hash) as agent:
                    return agent(op,args)
            with Outbox(Path(directory)/"outbox","d"*64) as outbox:
                b=Bridge(remote,operation,allowed_ops={"idc_run"},outbox=outbox,terminal_command=True)
                for _ in range(100):
                    if b.step()=="accepted":break
                    time.sleep(.02)
                else:self.fail("no terminal result")
                self.assertEqual(b.step(),"idle")
            self.assertEqual(json.loads(transport.receive(ident)["result"]["content"][0]["text"]),{"exit_code":7,"output":"IDC_GENERAL","stderr":"","truncated":False})
            self.assertEqual(calls,[("idc_run",digest)])
            bad={"id":str(uuid.uuid4()),"lease":str(uuid.uuid4()),"expires":int(time.time()*1000)+30000,"op":"idc_run","args":{"command":command+" "}}
            unsafe=Bridge(lambda path,*_:{"job":bad,"command_hash":digest} if path==POLL else self.fail("unapproved command reached START"),operation,allowed_ops={"idc_run"},terminal_command=True)
            with self.assertRaises(ValueError):unsafe.step()
            self.assertEqual(len([e for line in (data/"audit.jsonl").read_text().splitlines() if (e:=json.loads(line))["tool"]=="idc_run"]),2)
    def test_time_bounded_session_runs_distinct_commands_through_rust(self):
        import hashlib
        from unittest.mock import patch
        commands=["printf '%s' 'IDC_SESSION_1' > one.txt; printf one","grep -q '^NoNewPrivs:[[:space:]]*1$' /proc/self/status || exit 99; cat one.txt; exit 5"]
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/"workspace";root.mkdir()
            data=Path(directory)/"terminal-data";data.mkdir(mode=0o700)
            with patch.dict(os.environ,{"KASSENTRA_TEST_SCOPE":"terminal-session"}):
                transport=Transport(self,"linux_read_stdio.mjs")
            until=transport.receive(transport.send(deadline=True))["until"]
            device="11111111-1111-4111-8111-111111111111"
            calls=[]
            def remote(path,body):
                return transport.request("/device-agent/poll" if path==POLL else "/device-agent/result",{**body,"device_id":device,"token":"1"*64,"grant_until":until})
            def operation(op,args,approved_hash):
                calls.append(approved_hash)
                with LinuxInfo(os.environ["KASSENTRA_TEST_AGENT"],workspace_root=root,terminal_data=data,terminal_command_hash=approved_hash) as agent:
                    return agent(op,args)
            results=[]
            with Outbox(Path(directory)/"outbox","e"*64) as outbox:
                b=Bridge(remote,operation,allowed_ops={"idc_run"},outbox=outbox,terminal_command=True)
                for command in commands:
                    request={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"idc_run","arguments":{"device_id":device,"command":command}}}
                    ident=transport.send(path="/mcp",headers={"oai-authenticated-user-id":"fixture-owner","Idempotency-Key":str(uuid.uuid4())},body=request)
                    for _ in range(100):
                        if b.step()=="accepted":break
                        time.sleep(.02)
                    else:self.fail("no session result")
                    results.append(json.loads(transport.receive(ident)["result"]["content"][0]["text"]))
                self.assertEqual(b.step(),"idle")
            self.assertEqual(results,[{"exit_code":0,"output":"one","stderr":"","truncated":False},{"exit_code":5,"output":"IDC_SESSION_1","stderr":"","truncated":False}])
            self.assertEqual(calls,[hashlib.sha256(c.encode()).hexdigest() for c in commands])
            events=[e for line in (data/"audit.jsonl").read_text().splitlines() if (e:=json.loads(line))["tool"]=="idc_run"]
            self.assertEqual([e["phase"] for e in events],["intent","result","intent","result"])
    def test_background_session_output_input_kill_through_persistent_rust(self):
        from unittest.mock import patch
        from sites_linux_info import TerminalAgent
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/"workspace";root.mkdir()
            data=Path(directory)/"terminal-data";data.mkdir(mode=0o700)
            with patch.dict(os.environ,{"KASSENTRA_TEST_SCOPE":"terminal-session"}):
                transport=Transport(self,"linux_read_stdio.mjs")
            until=transport.receive(transport.send(deadline=True))["until"]
            device="11111111-1111-4111-8111-111111111111"
            def remote(path,body):
                return transport.request("/device-agent/poll" if path==POLL else "/device-agent/result",{**body,"device_id":device,"token":"1"*64,"grant_until":until})
            with TerminalAgent(os.environ["KASSENTRA_TEST_AGENT"],workspace_root=root,terminal_data=data) as agent, Outbox(Path(directory)/"outbox","f"*64) as outbox:
                b=Bridge(remote,agent,allowed_ops={"idc_run","idc_process_output","idc_process_input","idc_kill"},outbox=outbox,terminal_command=True,terminal_session=True)
                def invoke(name,arguments):
                    request={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":{"device_id":device,**arguments}}}
                    ident=transport.send(path="/mcp",headers={"oai-authenticated-user-id":"fixture-owner","Idempotency-Key":str(uuid.uuid4())},body=request)
                    for _ in range(150):
                        if b.step()=="accepted":break
                        time.sleep(.02)
                    else:self.fail("no result for "+name)
                    result=transport.receive(ident)["result"]
                    self.assertFalse(result.get("isError"),name)
                    return json.loads(result["content"][0]["text"])
                def read_until(sid,needle,offset=0):
                    text=""
                    for _ in range(40):
                        page=invoke("idc_process_output",{"session_id":sid,"stream":"stdout","offset_bytes":offset})
                        text+=page["data"];offset=page["next_offset"]
                        if needle in text:return text,offset
                        time.sleep(.05)
                    self.fail("output missing "+needle)
                started=invoke("idc_run",{"command":"printf 'ready\\n'; while read l; do printf 'got:%s\\n' \"$l\"; done","background":True})
                self.assertTrue(started["running"]);self.assertIsNone(started["exit_code"])
                sid=started["session_id"]
                text,offset=read_until(sid,"ready")
                self.assertEqual(invoke("idc_process_input",{"session_id":sid,"data":"hello","add_newline":True}),{"bytes_written":6})
                text,offset=read_until(sid,"got:hello",offset)
                self.assertNotIn("ready",text)
                self.assertTrue(invoke("idc_kill",{"session_id":sid})["stopped"])
                self.assertFalse(invoke("idc_process_output",{"session_id":sid,"stream":"stdout","offset_bytes":offset})["running"])
                orphan=invoke("idc_run",{"command":"echo $$ > bg.pid; exec sleep 300","background":True})
                for _ in range(50):
                    if (root/"bg.pid").exists() and (root/"bg.pid").read_text().strip():break
                    time.sleep(.05)
                pid=int((root/"bg.pid").read_text())
                self.assertTrue(Path("/proc/%d"%pid).exists())
                self.assertEqual(b.step(),"idle")
            for _ in range(100):
                if not Path("/proc/%d"%pid).exists():break
                time.sleep(.05)
            self.assertFalse(Path("/proc/%d"%pid).exists(),"background session outlived runner agent")
    def test_workspace_file_operations_through_persistent_rust_guard(self):
        import base64,hashlib
        from sites_linux_info import TerminalAgent
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/"workspace";root.mkdir()
            data=Path(directory)/"terminal-data";data.mkdir(mode=0o700)
            outside=Path(directory)/"outside.txt";outside.write_text("SECRET")
            (root/"link.txt").symlink_to(outside)
            with TerminalAgent(os.environ["KASSENTRA_TEST_AGENT"],workspace_root=root,terminal_data=data) as agent:
                text="строка один\nline two\n"
                w=agent("idc_write_file",{"path":"notes/a.txt","content":text,"create_dirs":True})
                self.assertEqual(w,{"bytes_written":len(text.encode()),"sha256":hashlib.sha256(text.encode()).hexdigest()})
                e=agent("idc_edit_file",{"path":"notes/a.txt","old_string":"two","new_string":"2","expected_replacements":1})
                self.assertEqual(e["replacements"],1)
                with self.assertRaises(RuntimeError):agent("idc_edit_file",{"path":"notes/a.txt","old_string":"absent","new_string":"z","expected_replacements":1})
                page=agent("idc_file_read",{"path":"notes/a.txt","offset_bytes":0})
                self.assertEqual(base64.b64decode(page["data"]).decode(),"строка один\nline 2\n")
                self.assertEqual(page["next_offset"],page["total_bytes"])
                info=agent("idc_file_info",{"path":"notes/a.txt"})
                self.assertTrue(info["is_file"]);self.assertEqual(info["size"],page["total_bytes"])
                self.assertEqual(agent("idc_move",{"from":"notes/a.txt","to":"notes/b.txt","overwrite":False}),{"moved":True})
                self.assertFalse((root/"notes/a.txt").exists());self.assertTrue((root/"notes/b.txt").exists())
                for op,args in (("idc_file_read",{"path":"link.txt","offset_bytes":0}),("idc_file_info",{"path":"link.txt"})):
                    with self.assertRaises(RuntimeError):agent(op,args)
                # Atomic write replaces the link entry itself inside the root; never follows it outside.
                agent("idc_write_file",{"path":"link.txt","content":"x","create_dirs":False})
                self.assertFalse((root/"link.txt").is_symlink());self.assertEqual((root/"link.txt").read_text(),"x")
                for bad in ("../outside.txt","/etc/passwd","a/../b"):
                    with self.assertRaises(ValueError):agent("idc_file_info",{"path":bad})
            self.assertEqual(outside.read_text(),"SECRET")
            events=[json.loads(l) for l in (data/"audit.jsonl").read_text().splitlines()]
            self.assertTrue(all(e.get("full_text") is None for e in events))
            self.assertNotIn("строка",(data/"audit.jsonl").read_text())
            self.assertEqual({e["tool"] for e in events if e["phase"]=="intent"}>={"idc_write_file","idc_edit_file","idc_move"},True)
    def test_device_service_serves_signed_shift_and_kills_sessions_on_revoke(self):
        import importlib.util
        from unittest.mock import patch
        from sites_queue_transport import FatalTransport
        spec=importlib.util.spec_from_file_location("idc_device",Path(__file__).with_name("idc-device.py"))
        dev=importlib.util.module_from_spec(spec);spec.loader.exec_module(dev)
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/"workspace";root.mkdir()
            state=Path(directory)/"state";state.mkdir(mode=0o700)
            with patch.dict(os.environ,{"KASSENTRA_TEST_SCOPE":"terminal-session","KASSENTRA_TEST_RELEASE":"1"}):
                transport=Transport(self,"linux_read_stdio.mjs")
            device="11111111-1111-4111-8111-111111111111"
            def call(path,body):
                r=transport.receive_raw(transport.send(path=path,body=body))
                if r["status"]!=200:raise FatalTransport("HTTP %d"%r["status"])
                return r["body"]
            grant=lambda:call("/device-agent/grant",{"device_id":device,"token":"1"*64})["grant_until"]
            remote_for=lambda until:(lambda path,body:call("/device-agent/poll" if path==POLL else "/device-agent/result",{**body,"device_id":device,"token":"1"*64,"grant_until":until}))
            events=[];step={"n":0,"ident":None,"pid":None}
            def sleep(_):
                # Scripted owner/client actions, executed between service iterations (single thread).
                if step["n"]==0 and any(e.startswith("SHIFT_ACTIVE") for e in events):
                    step["ident"]=transport.send(path="/mcp",headers={"oai-authenticated-user-id":"fixture-owner","Idempotency-Key":str(uuid.uuid4())},body={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"idc_run","arguments":{"device_id":device,"command":"echo $$ > bg.pid; exec sleep 300","background":True}}})
                    step["n"]=1
                elif step["n"]==1 and "TASK accepted" in events and (root/"bg.pid").exists() and (root/"bg.pid").read_text().strip():
                    step["pid"]=int((root/"bg.pid").read_text())
                    self.assertTrue(Path("/proc/%d"%step["pid"]).exists())
                    # Read the reply before revoking: a closed shift hides even finished results.
                    step["reply"]=transport.receive(step["ident"])["result"]
                    self.assertTrue(transport.receive(transport.send(revoke_grant=True))["revoked"])
                    step["n"]=2
                time.sleep(.02)
            stop=lambda:"WAIT_OWNER_GRANT" in events and "SHIFT_CLOSED" in events
            dev.serve(grant,remote_for,os.environ["KASSENTRA_TEST_AGENT"],root,state,"seed",events.append,stop=stop,sleep=sleep)
            self.assertEqual(step["n"],2)
            reply=step["reply"]
            self.assertFalse(reply.get("isError"),reply["content"][0]["text"])
            started=json.loads(reply["content"][0]["text"])
            self.assertTrue(started["running"])
            self.assertFalse(Path("/proc/%d"%step["pid"]).exists(),"background session outlived the closed shift")
            self.assertEqual([e.split()[0] for e in events if not e.startswith(("TASK","RETRY"))],["SHIFT_ACTIVE","SHIFT_CLOSED","WAIT_OWNER_GRANT"])
    def test_adb_operations_through_persistent_agent_with_fake_adb(self):
        from sites_linux_info import TerminalAgent
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/"workspace";root.mkdir()
            data=Path(directory)/"terminal-data";data.mkdir(mode=0o700)
            phone=Path(directory)/"phone";phone.mkdir()
            adb=Path(directory)/"bin"/"adb";adb.parent.mkdir()
            # Fake adb: same argv shape as platform-tools; "phone" filesystem is a local dir.
            adb.write_text("""#!/bin/sh
P=%s
if [ "$1" = devices ]; then printf 'List of devices attached\\nemulator-5554          device product:sdk model:Pixel_7 device:emu transport_id:1\\n'; exit 0; fi
if [ "$1" = mdns ]; then printf 'List of discovered mdns services\\nadb-R58M-x\\t_adb-tls-connect._tcp\\t192.168.1.20:41234\\nadb-EVIL\\t_adb-tls-connect._tcp\\t8.8.8.8:5555\\n'; exit 0; fi
if [ "$1" = connect ]; then echo "connected to $2" >> "$P/connects.log"; echo "connected to $2"; exit 0; fi
if [ "$1" = pair ]; then [ "$3" = 482913 ] && echo "Successfully paired to $2" && exit 0; echo "Failed: Wrong password"; exit 1; fi
[ "$1" = -s ] || exit 9; shift 2
case "$1" in
 shell) shift; exec /bin/sh -c "$1";;
 push) cp "$2" "$P$3" && echo "1 file pushed";;
 pull) cp "$P$2" "$3" && echo "1 file pulled";;
 install) [ "$2" = -r ] && [ -f "$3" ] && echo Success;;
 *) exit 8;;
esac
""" % str(phone))
            adb.chmod(0o700)
            (root/"app").mkdir();(root/"app/a.txt").write_text("hello phone")
            (root/"build").mkdir();(root/"build/app.apk").write_bytes(b"PK")
            outside=Path(directory)/"outside";outside.mkdir();(root/"escape").symlink_to(outside)
            with TerminalAgent(os.environ["KASSENTRA_TEST_AGENT"],workspace_root=root,terminal_data=data,adb=adb) as agent:
                self.assertEqual(agent("idc_adb_devices",{}),{"devices":[{"serial":"emulator-5554","state":"device","model":"Pixel_7"}]})
                self.assertEqual(agent("idc_adb_pair",{"address":"192.168.1.20:37000","code":"482913"})["exit_code"],0)
                self.assertEqual(agent("idc_adb_pair",{"address":"192.168.1.20:37000","code":"000000"})["exit_code"],1)
                found=agent("idc_adb_connect",{})
                self.assertEqual(found["exit_code"],0);self.assertIn("connected to 192.168.1.20:41234",found["output"])
                self.assertEqual((phone/"connects.log").read_text(),"connected to 192.168.1.20:41234\n")
                self.assertIn("connected to 10.0.0.31:5555",agent("idc_adb_connect",{"address":"10.0.0.31:5555"})["output"])
                for bad in ({"address":"8.8.8.8:5555"},{"address":"192.168.1.20"}):
                    with self.assertRaises(ValueError):agent("idc_adb_connect",bad)
                r=agent("idc_adb_shell",{"serial":"emulator-5554","command":"printf 'model:%s' Pixel_7; exit 3"})
                self.assertEqual((r["exit_code"],r["output"]),(3,"model:Pixel_7"))
                bg=agent("idc_adb_shell",{"serial":"emulator-5554","command":"sleep 30","background":True})
                self.assertTrue(bg["running"])
                self.assertTrue(agent("idc_kill",{"session_id":bg["session_id"]})["stopped"])
                def finish(started):
                    for _ in range(60):
                        page=agent("idc_process_output",{"session_id":started["session_id"],"stream":"stdout","offset_bytes":0})
                        if not page["running"]:return page
                        time.sleep(.05)
                    self.fail("adb session did not finish")
                self.assertEqual(finish(agent("idc_adb_push",{"serial":"emulator-5554","local":"app/a.txt","remote":"/a.txt"}))["exit_code"],0)
                self.assertEqual((phone/"a.txt").read_text(),"hello phone")
                self.assertEqual(finish(agent("idc_adb_pull",{"serial":"emulator-5554","remote":"/a.txt","local":"pulled.txt"}))["exit_code"],0)
                self.assertEqual((root/"pulled.txt").read_text(),"hello phone")
                inst=finish(agent("idc_adb_install",{"serial":"emulator-5554","apk":"build/app.apk"}))
                self.assertEqual(inst["exit_code"],0);self.assertIn("Success",inst["data"])
                for op,args in (("idc_adb_pull",{"serial":"emulator-5554","remote":"/a.txt","local":"escape/stolen.txt"}),("idc_adb_push",{"serial":"emulator-5554","local":"escape","remote":"/x"})):
                    with self.assertRaises(PermissionError):agent(op,args)
                for bad in ({"serial":"a b","command":"id"},{"serial":"S","command":"id","background":False}):
                    with self.assertRaises(ValueError):agent("idc_adb_shell",bad)
            self.assertFalse((outside/"stolen.txt").exists())
            events=[json.loads(l) for l in (data/"audit.jsonl").read_text().splitlines()]
            self.assertTrue(all(e.get("full_text") is None for e in events))
    def test_phone_screenshot_end_to_end_as_mcp_image(self):
        import base64,io
        from unittest.mock import patch
        from PIL import Image
        from sites_linux_info import TerminalAgent
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/"workspace";root.mkdir()
            data=Path(directory)/"terminal-data";data.mkdir(mode=0o700)
            screen=Path(directory)/"screen.png";Image.new("RGB",(1080,2400),(10,120,200)).save(screen)
            adb=Path(directory)/"adb"
            adb.write_text('#!/bin/sh\n[ "$1" = -s ] && [ "$3" = exec-out ] && [ "$4" = screencap ] && [ "$5" = -p ] && exec cat %s\nexit 7\n' % str(screen));adb.chmod(0o700)
            with patch.dict(os.environ,{"KASSENTRA_TEST_SCOPE":"terminal-session-android"}):
                transport=Transport(self,"linux_read_stdio.mjs")
            until=transport.receive(transport.send(deadline=True))["until"]
            device="11111111-1111-4111-8111-111111111111"
            paths={POLL:"/device-agent/poll",BLOB:"/device-agent/blob"}
            def remote(path,body):
                return transport.request(paths.get(path,"/device-agent/result"),{**body,"device_id":device,"token":"1"*64,"grant_until":until})
            with TerminalAgent(os.environ["KASSENTRA_TEST_AGENT"],workspace_root=root,terminal_data=data,adb=adb) as agent:
                b=Bridge(remote,agent,allowed_ops={"idc_run"}|SESSION_OPS,terminal_command=True,terminal_session=True)
                ident=transport.send(path="/mcp",headers={"oai-authenticated-user-id":"fixture-owner","Idempotency-Key":str(uuid.uuid4())},body={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"idc_adb_screenshot","arguments":{"device_id":device,"serial":"emulator-5554"}}})
                for _ in range(150):
                    if b.step()=="accepted":break
                    time.sleep(.02)
                else:self.fail("no screenshot result")
            result=transport.receive(ident)["result"]
            self.assertFalse(result.get("isError"))
            self.assertEqual((result["content"][0]["type"],result["content"][0]["mimeType"]),("image","image/jpeg"))
            with Image.open(io.BytesIO(base64.b64decode(result["content"][0]["data"]))) as im:
                self.assertEqual((im.format,im.size),("JPEG",(720,1600)))
            self.assertEqual(json.loads(result["content"][1]["text"])["image"]["width"],720)
            self.assertEqual(list((data/"shots").iterdir()),[])
    def test_desktop_screenshot_and_input_through_persistent_agent(self):
        import base64,io,sys
        from unittest.mock import patch
        from PIL import Image
        from sites_linux_info import TerminalAgent
        with tempfile.TemporaryDirectory() as directory:
            d=Path(directory);root=d/"workspace";root.mkdir()
            data=d/"terminal-data";data.mkdir(mode=0o700);log=d/"input.log"
            def tool(name,body):
                f=d/name;f.write_text("#!"+sys.executable+"\nimport sys\nfrom PIL import Image\n"+body);f.chmod(0o700);return str(f)
            tools={"spectacle":tool("spectacle","Image.new('RGB',(1920,1080),(1,2,3)).save(sys.argv[sys.argv.index('-o')+1],'PNG')\n"),
                   "ffprobe":tool("ffprobe","im=Image.open(sys.argv[-1]);print('%d,%d'%im.size)\n"),
                   "ffmpeg":tool("ffmpeg","im=Image.open(sys.argv[sys.argv.index('-i')+1]);im.resize((1280,720)).save(sys.argv[-1],'JPEG')\n"),
                   "qdbus":tool("qdbus","open(%r,'a').write('clip '+sys.argv[-1]+'\\n')\n" % str(log)),
                   "uinput":tool("uinput","open(%r,'a').write(' '.join(sys.argv[1:])+'\\n')\n" % str(log))}
            with patch.dict(os.environ,{"KASSENTRA_TEST_SCOPE":"terminal-session"}):
                transport=Transport(self,"linux_read_stdio.mjs")
            until=transport.receive(transport.send(deadline=True))["until"]
            device="11111111-1111-4111-8111-111111111111"
            paths={POLL:"/device-agent/poll",BLOB:"/device-agent/blob"}
            def remote(path,body):
                return transport.request(paths.get(path,"/device-agent/result"),{**body,"device_id":device,"token":"1"*64,"grant_until":until})
            def call(agent_bridge,name,arguments):
                ident=transport.send(path="/mcp",headers={"oai-authenticated-user-id":"fixture-owner","Idempotency-Key":str(uuid.uuid4())},body={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":{"device_id":device,**arguments}}})
                for _ in range(150):
                    if agent_bridge.step()=="accepted":break
                    time.sleep(.02)
                else:self.fail("no result for "+name)
                return transport.receive(ident)["result"]
            with TerminalAgent(os.environ["KASSENTRA_TEST_AGENT"],workspace_root=root,terminal_data=data,gui_env={"WAYLAND_DISPLAY":"wayland-0","XDG_RUNTIME_DIR":"/run/user/1000"},gui_tools={**tools,"locked":False,"human_last":lambda:None}) as agent:
                b=Bridge(remote,agent,allowed_ops={"idc_run"}|SESSION_OPS,terminal_command=True,terminal_session=True)
                with patch.object(agent,"_launch",return_value={"pid":42,"window":None}):
                    app=call(b,"idc_app_launch",{"app":"kate"})
                    self.assertEqual(json.loads(app["content"][0]["text"]),{"pid":42,"window":None})
                failed=call(b,"idc_screen_batch",{"actions":[{"action":"wait","ms":0},{"action":"click","x":1,"y":1},{"action":"keys","keys":"enter"}],"screenshot":False})
                self.assertTrue(failed["isError"])
                self.assertEqual(json.loads(failed["content"][0]["text"])["index"],1)
                early=call(b,"idc_screen_input",{"action":"click","x":10,"y":10})
                self.assertIn("IDC_NEED_SCREENSHOT",early["content"][0]["text"],early)
                batch=call(b,"idc_screen_batch",{"actions":[{"action":"wait","ms":1}],"screenshot":True})
                self.assertEqual(batch["content"][0]["type"],"image",batch)
                shot=call(b,"idc_screen_screenshot",{})
                self.assertFalse(shot.get("isError"),shot)
                self.assertEqual((shot["content"][0]["type"],shot["content"][0]["mimeType"]),("image","image/jpeg"))
                with Image.open(io.BytesIO(base64.b64decode(shot["content"][0]["data"]))) as im:self.assertEqual(im.size,(1280,720))
                for args in ({"action":"click","x":640,"y":360},{"action":"right_click","x":0,"y":0},{"action":"scroll","x":1279,"y":719,"amount":-3},
                             {"action":"drag","x":0,"y":0,"x2":1279,"y2":719},{"action":"keys","keys":"ctrl+alt+t"},{"action":"text","text":"Привет, мир"}):
                    r=call(b,"idc_screen_input",args);self.assertFalse(r.get("isError"),(args,r))
                bad=transport.receive(transport.send(path="/mcp",headers={"oai-authenticated-user-id":"fixture-owner","Idempotency-Key":str(uuid.uuid4())},body={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"idc_screen_input","arguments":{"device_id":device,"action":"keys","keys":"ctrl+alt+delete; rm"}}}))
                self.assertTrue(bad["result"].get("isError"))
            self.assertEqual(log.read_text().splitlines(),["click 16396 16406","click 0 0 right","scroll 32767 32767 -3","drag 0 0 32767 32767","keys ctrl+alt+t","clip org.kde.klipper.klipper.getClipboardContents","clip Привет, мир","keys ctrl+v","clip org.kde.klipper.klipper.clearClipboardContents"])
            self.assertEqual(list((data/"shots").iterdir()),[])
    def test_phone_input_logcat_and_android_build_through_persistent_agent(self):
        from sites_linux_info import TerminalAgent
        with tempfile.TemporaryDirectory() as directory:
            d=Path(directory);root=d/"workspace";root.mkdir()
            data=d/"terminal-data";data.mkdir(mode=0o700)
            log=d/"adb.log"
            adb=d/"sdk"/"platform-tools"/"adb";adb.parent.mkdir(parents=True)
            adb.write_text("""#!/bin/sh
[ "$1" = -s ] || exit 9; shift 2; [ "$1" = shell ] || exit 8; shift
case "$1" in
 "wm size") echo "Physical size: 1080x2400";;
 logcat*) echo "$1" >> %s; while true; do echo "W/App: tick"; sleep 0.2; done;;
 *) echo "$1" >> %s;;
esac
""" % (log,log));adb.chmod(0o700)
            jdk=d/"jdk";(jdk/"bin").mkdir(parents=True);(jdk/"bin"/"java").write_text("");(jdk/"bin"/"java").chmod(0o700)
            gradle=d/"gradle";gradle.write_text('#!/bin/sh\necho "JAVA_HOME=$JAVA_HOME task=$3 offline=$1"\nmkdir -p app/build/outputs/apk/debug && echo APK > app/build/outputs/apk/debug/app-debug.apk\necho "BUILD SUCCESSFUL"\n');gradle.chmod(0o700)
            proj=root/"apps"/"demo";proj.mkdir(parents=True);(proj/"settings.gradle.kts").write_text("")
            (root/"apps"/"empty").mkdir()
            with TerminalAgent(os.environ["KASSENTRA_TEST_AGENT"],workspace_root=root,terminal_data=data,adb=adb,gradle=str(gradle),java_home=str(jdk)) as agent:
                S="emulator-5554"
                self.assertEqual(agent("idc_adb_input",{"serial":S,"action":"tap","x":360,"y":800})["exit_code"],0)
                agent("idc_adb_input",{"serial":S,"action":"swipe","x":100,"y":1000,"x2":100,"y2":200,"duration_ms":300})
                agent("idc_adb_input",{"serial":S,"action":"text","text":"hello world"})
                agent("idc_adb_input",{"serial":S,"action":"key","key":"HOME"})
                self.assertEqual(log.read_text().splitlines(),["input tap 540 1200","input swipe 150 1500 150 300 300","input text hello%sworld","input keyevent KEYCODE_HOME"])
                lc=agent("idc_adb_logcat",{"serial":S,"level":"W","package":"com.nova.terminal"})
                self.assertTrue(lc["running"]);time.sleep(.5)
                page=agent("idc_process_output",{"session_id":lc["session_id"],"stream":"stdout","offset_bytes":0})
                self.assertIn("W/App: tick",page["data"])
                self.assertTrue(agent("idc_kill",{"session_id":lc["session_id"]})["stopped"])
                self.assertIn("logcat -v time --pid=$(pidof -s com.nova.terminal) *:W",log.read_text())
                b=agent("idc_android_build",{"project":"apps/demo","task":"assembleDebug"})
                for _ in range(100):
                    out=agent("idc_process_output",{"session_id":b["session_id"],"stream":"stdout","offset_bytes":0})
                    if not out["running"]:break
                    time.sleep(.05)
                self.assertEqual(out["exit_code"],0);self.assertIn("BUILD SUCCESSFUL",out["data"]);self.assertIn("offline=--offline",out["data"])
                self.assertTrue((proj/"app/build/outputs/apk/debug/app-debug.apk").exists())
                with self.assertRaises(PermissionError):agent("idc_android_build",{"project":"apps/empty","task":"assembleDebug"})
                for bad in ({"project":"../x","task":"assembleDebug"},{"project":"apps/demo","task":"publish"}):
                    with self.assertRaises(ValueError):agent("idc_android_build",bad)
                for bad in ({"serial":S,"action":"text","text":"привет"},{"serial":S,"action":"key","key":"REBOOT"},{"serial":S,"action":"tap","x":1}):
                    with self.assertRaises(ValueError):agent("idc_adb_input",bad)
    def test_phone_dedupe_awake_restore_and_launch(self):
        from sites_linux_info import TerminalAgent
        with tempfile.TemporaryDirectory() as directory:
            d=Path(directory);root=d/"workspace";root.mkdir()
            data=d/"terminal-data";data.mkdir(mode=0o700);log=d/"adb.log"
            adb=d/"adb";adb.write_text("""#!/bin/sh
echo "$*" >> %s
case "$*" in
 "devices -l") printf 'List of devices attached\\nadb-R5CX-abc._adb-tls-connect._tcp device product:x model:SM_A55 transport_id:1\\n10.0.0.5:37379 device product:x model:SM_A55 transport_id:2\\nemulator-5554 device model:sdk\\n';;
 devices) printf 'List of devices attached\\nadb-R5CX-abc._adb-tls-connect._tcp\\tdevice\\n10.0.0.5:37379\\tdevice\\nemulator-5554\\tdevice\\n';;
 *get-serialno) echo "$2";;
 *"getprop ro.serialno") cat >/dev/null; case "$2" in emulator*) echo EMU1;; *) echo R5CX;; esac;;
 *"settings get system screen_off_timeout") echo 30000;;
esac
""" % log);adb.chmod(0o700)
            S="10.0.0.5:37379"
            with TerminalAgent(os.environ["KASSENTRA_TEST_AGENT"],workspace_root=root,terminal_data=data,adb=adb) as agent:
                self.assertEqual([x["serial"] for x in agent("idc_adb_devices",{})["devices"]],[S,"emulator-5554"])
                self.assertEqual(agent("idc_adb_awake",{"serial":S,"on":True})["exit_code"],0)
                agent("idc_adb_awake",{"serial":S,"on":True})
                self.assertEqual(agent("idc_adb_launch",{"serial":S,"package":"com.nova.terminal"})["exit_code"],0)
                for op,bad in (("idc_adb_launch",{"serial":S,"package":"x; reboot"}),("idc_adb_awake",{"serial":S,"on":"yes"})):
                    with self.assertRaises(ValueError):agent(op,bad)
            lines=log.read_text().splitlines()
            self.assertEqual(lines.count("-s "+S+" shell settings get system screen_off_timeout"),1)
            self.assertIn("-s "+S+" shell input keyevent KEYCODE_WAKEUP; settings put system screen_off_timeout 2147483647",lines)
            self.assertIn("-s "+S+" shell monkey -p com.nova.terminal -c android.intent.category.LAUNCHER 1",lines)
            self.assertEqual(lines[-1],"-s "+S+" shell settings put system screen_off_timeout 30000")
    def test_phone_reconnect_on_new_port_listed_once(self):
        from sites_linux_info import TerminalAgent
        with tempfile.TemporaryDirectory() as directory:
            d=Path(directory);root=d/"workspace";root.mkdir()
            data=d/"terminal-data";data.mkdir(mode=0o700);log=d/"adb.log"
            adb=d/"adb";adb.write_text("""#!/bin/sh
echo "$*" >> %s
case "$*" in
 "devices -l") printf 'List of devices attached\\n10.0.0.5:37379 offline transport_id:1\\nadb-R5CX-abc._adb-tls-connect._tcp device product:x model:SM_A55 transport_id:2\\n10.0.0.5:41000 device product:x model:SM_A55 transport_id:3\\n';;
 devices) printf 'List of devices attached\\n10.0.0.5:37379\\toffline\\nadb-R5CX-abc._adb-tls-connect._tcp\\tdevice\\n10.0.0.5:41000\\tdevice\\n';;
 "mdns services") printf 'List of discovered mdns services\\nadb-R5CX-abc\\t_adb-tls-connect._tcp\\t10.0.0.5:41000\\nadb-Z9-q\\t_adb-tls-connect._tcp\\t10.0.0.9:5555\\nadb-P1-w\\t_adb-tls-connect._tcp\\t8.8.8.8:5555\\n';;
 *get-serialno) echo "$2";;
 *"getprop ro.serialno") cat >/dev/null; echo R5CX;;
esac
""" % log);adb.chmod(0o700)
            with TerminalAgent(os.environ["KASSENTRA_TEST_AGENT"],workspace_root=root,terminal_data=data,adb=adb) as agent:
                self.assertEqual([x["serial"] for x in agent("idc_adb_devices",{})["devices"]],["10.0.0.5:41000"])
                self.assertEqual(agent("idc_adb_connect",{})["exit_code"],0)
            lines=log.read_text().splitlines()
            self.assertIn("disconnect 10.0.0.5:37379",lines)
            self.assertIn("connect 10.0.0.9:5555",lines)
            self.assertNotIn("connect 10.0.0.5:41000",lines)
            self.assertNotIn("connect 8.8.8.8:5555",lines)
    def test_system_health_snapshot_through_persistent_agent(self):
        from sites_linux_info import TerminalAgent
        with tempfile.TemporaryDirectory() as directory:
            d=Path(directory);root=d/"workspace";root.mkdir();data=d/"terminal-data";data.mkdir(mode=0o700)
            with TerminalAgent(os.environ["KASSENTRA_TEST_AGENT"],workspace_root=root,terminal_data=data) as agent:
                r=agent("idc_system_health",{})
                with self.assertRaises(ValueError):agent("idc_system_health",{"path":"/"})
            self.assertEqual(r["exit_code"],0,r.get("stderr"))
            h=json.loads(r["output"])
            for key in ("os","cpu","temperatures","filesystems","failed_services","limits"):self.assertIn(key,h)
            self.assertTrue(h["os"]["kernel"])
    def test_agent_runtime_list_start_modes_and_workdir(self):
        from sites_linux_info import TerminalAgent
        with tempfile.TemporaryDirectory() as directory:
            d=Path(directory);root=d/"workspace";(root/"proj").mkdir(parents=True);data=d/"terminal-data";data.mkdir(mode=0o700)
            bins=d/"bin";bins.mkdir()
            for name in ("codex","claude"):
                f=bins/name;f.write_text('#!/bin/sh\n[ "$1" = --version ] && { echo "'+name+' 9.9"; exit 0; }\necho "ARGS:$*"; echo "CWD:$(pwd)"; cat >/dev/null; echo "STDIN_CLOSED"\n');f.chmod(0o700)
            with TerminalAgent(os.environ["KASSENTRA_TEST_AGENT"],workspace_root=root,terminal_data=data,gui_tools={"agent_bin_dir":str(bins)}) as agent:
                lst=agent("idc_agent_list",{})
                self.assertIn("codex codex 9.9",lst["output"]);self.assertIn("claude claude 9.9",lst["output"])
                def finish(r):
                    for _ in range(100):
                        o=agent("idc_process_output",{"session_id":r["session_id"],"stream":"stdout","offset_bytes":0})
                        if not o["running"]:return o["data"]
                        time.sleep(.05)
                out=finish(agent("idc_agent_start",{"agent":"codex","prompt":"list files; $(id)","workdir":"proj"}))
                self.assertIn("exec --skip-git-repo-check -s read-only -C "+str((root/"proj").resolve())+" list files; $(id)",out)
                out=finish(agent("idc_agent_start",{"agent":"claude","prompt":"fix it","mode":"edit","resume":True}))
                self.assertIn("ARGS:-p fix it --permission-mode acceptEdits --continue",out);self.assertIn("STDIN_CLOSED",out);self.assertIn("CWD:"+str(root.resolve()),out)
                for bad in ({"agent":"gemini","prompt":"x"},{"agent":"codex","prompt":"x","mode":"yolo"},{"agent":"codex","prompt":"x","workdir":"../etc"},{"agent":"codex"}):
                    with self.assertRaises((ValueError,PermissionError)):agent("idc_agent_start",bad)
    def test_desktop_windows_and_clipboard_through_persistent_agent(self):
        from sites_linux_info import TerminalAgent
        with tempfile.TemporaryDirectory() as directory:
            d=Path(directory);root=d/"workspace";root.mkdir();data=d/"terminal-data";data.mkdir(mode=0o700);log=d/"desk.log"
            helper=d/"desk.py";helper.write_text("""import sys,json
a=sys.argv[1:];open(%r,'a').write(' '.join(a)+(' <'+sys.stdin.read()+'>' if a==['clip-set'] else '')+'\\n')
if a==['windows']:print(json.dumps({'screen':{'logical_width':1422,'logical_height':800},'windows':[{'id':'{04334360-c28a-4460-97a1-4558dc3c8569}','title':'Kate','app':'kate','x':246,'y':74,'width':929,'height':601,'minimized':False}]}))
elif a==['clip-get']:print(json.dumps({'text':'hi','truncated':False}))
else:print('OK')
""" % str(log))
            with TerminalAgent(os.environ["KASSENTRA_TEST_AGENT"],workspace_root=root,terminal_data=data,gui_env={"WAYLAND_DISPLAY":"wayland-0"},gui_tools={"desktop":str(helper),"locked":False,"human_last":lambda:None}) as agent:
                agent.screen=(1920,1080,1280,720)
                w=json.loads(agent("idc_window_list",{})["output"])["windows"][0]
                self.assertEqual(w["image_rect"],[221,67,836,541])
                self.assertEqual(agent("idc_window_activate",{"window_id":w["id"]})["exit_code"],0)
                self.assertEqual(json.loads(agent("idc_clipboard_get",{})["output"])["text"],"hi")
                self.assertEqual(agent("idc_clipboard_set",{"text":"Привет $(id)"})["exit_code"],0)
                for op,bad in (("idc_window_activate",{"window_id":"x; rm -rf /"}),("idc_clipboard_set",{"text":"x"*1001}),("idc_window_list",{"a":1})):
                    with self.assertRaises(ValueError):agent(op,bad)
            self.assertEqual(log.read_text().splitlines(),["windows","activate {04334360-c28a-4460-97a1-4558dc3c8569}","clip-get","clip-set <Привет $(id)>"])
    def test_a11y_tree_and_act_through_persistent_agent(self):
        from sites_linux_info import TerminalAgent
        with tempfile.TemporaryDirectory() as directory:
            d=Path(directory);root=d/"workspace";root.mkdir();data=d/"terminal-data";data.mkdir(mode=0o700);log=d/"desk.log"
            helper=d/"desk.py";helper.write_text("""import sys,json
a=sys.argv[1:];open(%r,'a').write(' '.join(a)+(' <'+sys.stdin.read()+'>' if a[:1]==['a11y-act'] else '')+'\\n')
if a[:1]==['a11y-tree']:print(json.dumps({'app':'konsole','nodes':[{'p':'0/1/3/0','r':'page tab','n':'tab','a':['Press']}]}))
else:print('OK Press')
""" % str(log))
            state={"locked":False}
            with TerminalAgent(os.environ["KASSENTRA_TEST_AGENT"],workspace_root=root,terminal_data=data,gui_env={"WAYLAND_DISPLAY":"wayland-0"},gui_tools={"desktop":str(helper),"locked":lambda:state["locked"],"human_last":lambda:None}) as agent:
                n=json.loads(agent("idc_a11y_tree",{"app":"konsole"})["output"])["nodes"][0]
                self.assertEqual(agent("idc_a11y_act",{"app":"konsole","path":n["p"],"action":"press","name":"tab $(id)"})["output"],"OK Press\n")
                self.assertEqual(agent("idc_a11y_act",{"app":"kate","path":"0/2","action":"set_text","text":"Привет $(id)"})["exit_code"],0)
                state["locked"]=True
                self.assertEqual(agent("idc_a11y_act",{"app":"konsole","path":"0","action":"focus"})["exit_code"],75)
                self.assertEqual(agent("idc_a11y_tree",{})["exit_code"],0,"reading is allowed on a locked screen")
                for bad in ({"app":"x;id","path":"0","action":"press"},{"app":"k","path":"../0","action":"press"},{"app":"k","path":"0","action":"kill"},
                            {"app":"k","path":"0","action":"press","text":"x"},{"app":"k","path":"0","action":"set_text"}):
                    with self.assertRaises(ValueError):agent("idc_a11y_act",bad)
            self.assertEqual(log.read_text().splitlines(),["a11y-tree konsole","a11y-act konsole 0/1/3/0 press tab $(id) <>","a11y-act kate 0/2 set_text <Привет $(id)>","a11y-tree"])
    def test_ai_input_pauses_on_lock_and_while_the_owner_uses_the_computer(self):
        from sites_linux_info import TerminalAgent,HUMAN_PAUSE_S
        with tempfile.TemporaryDirectory() as directory:
            d=Path(directory);root=d/"workspace";root.mkdir();data=d/"terminal-data";data.mkdir(mode=0o700);log=d/"in.log"
            uin=d/"uin.py";uin.write_text("import sys;open(%r,'a').write(' '.join(sys.argv[1:])+'\\n')" % str(log))
            state={"locked":True,"last":None}
            with TerminalAgent(os.environ["KASSENTRA_TEST_AGENT"],workspace_root=root,terminal_data=data,gui_env={"WAYLAND_DISPLAY":"wayland-0"},
                               gui_tools={"uinput":str(uin),"locked":lambda:state["locked"],"human_last":lambda:state["last"]}) as agent:
                r=agent("idc_screen_input",{"action":"keys","keys":"enter"})
                self.assertEqual((r["exit_code"],r["stderr"]),(75,"IDC_PAUSED: screen locked"))
                state["locked"]=False;state["last"]=time.monotonic()
                r=agent("idc_screen_input",{"action":"keys","keys":"enter"})
                self.assertEqual(r["exit_code"],75);self.assertIn("owner is using the computer",r["stderr"])
                state["last"]=time.monotonic()-HUMAN_PAUSE_S-1
                self.assertEqual(agent("idc_screen_input",{"action":"keys","keys":"enter"})["exit_code"],0)
            self.assertEqual(log.read_text().splitlines(),["keys enter"],"nothing was typed while locked or in use")
    def test_reject_untrusted_shape(self):
        good={"profile":"restricted","os":"linux","arch":"x86_64","cpu_count":4,"memory_total_bytes":1024,"memory_available_bytes":512,"uptime_secs":1,"hostname":"private","roots":["/private"]}
        self.assertNotIn("hostname",minimize(good))
        for extra in ({"profile":"trusted"},{"cpu_count":True},{"arch":"private"},{"memory_available_bytes":2048},{"uptime_secs":-1}):
            with self.assertRaises(ValueError):minimize({**good,**extra})


class DesktopBatchTests(unittest.TestCase):
    def test_batch_stop(self):
        from sites_linux_info import TerminalAgent,session_args
        from unittest.mock import Mock
        t=object.__new__(TerminalAgent)
        t.apps_lock=threading.Lock();t.apps={}
        t._stop_generation=lambda:b""
        t.generation=b""
        t.active=Mock(side_effect=[True,False])
        t._desktop_input=Mock(return_value={"exit_code":0})
        args={"actions":[{"action":"keys","keys":"enter"}]*2,"screenshot":True}
        self.assertEqual(t._batch(session_args("idc_screen_batch",args))["index"],1)
        t._desktop_input.assert_called_once()
        for actions in ([],[{"action":"wait","ms":True}],args["actions"]*11):
            with self.assertRaises(ValueError):
                session_args("idc_screen_batch",dict(args,actions=actions))
        with self.assertRaises(ValueError):
            session_args("idc_app_launch",{"app":"cmd","args":[]})

    def test_shift_app_lifetime(self):
        from sites_linux_info import TerminalAgent
        with tempfile.TemporaryDirectory() as directory:
            d=Path(directory)
            app=d/"test program"
            app.write_text("#!/bin/sh\nexec /bin/sleep 60\n")
            app.chmod(0o700)
            root=d/"workspace";root.mkdir();data=d/"data";data.mkdir(mode=0o700)
            with TerminalAgent(os.environ["KASSENTRA_TEST_AGENT"],workspace_root=root,terminal_data=data,
                               gui_env={"DISPLAY":":fake"},gui_tools={"locked":False,"human_last":lambda:None}) as t:
                helper=d/"windows.py"
                helper.write_text("import json\nprint(json.dumps({'windows':[{'pid':41,'id':'other'},{'pid':42,'id':'found'}]}))\n")
                t.gui_tools["desktop"]=str(helper)
                self.assertEqual(t._find_window(42),"found")
                t._find_window=lambda pid:None
                def launch():
                    pid=t("idc_app_launch",{"app":str(app)})["pid"]
                    self.assertEqual(os.getsid(pid),pid)
                    return t.apps[pid]
                first=launch()
                t.active=lambda:False
                self.assertFalse(t._authorized())
                self.assertIsNotNone(first.returncode)
                t.active=lambda:True
                second=launch()
                t.gui_tools["locked"]=True
                self.assertEqual(t("idc_app_launch",{"app":str(app)})["exit_code"],75)
            self.assertIsNotNone(second.returncode)


class WindowsAgentTest(unittest.TestCase):
    def test_windows_dispatch(self):
        from unittest.mock import Mock, patch
        from sites_linux_info import TerminalAgent, session_args
        args = dict(agent="mcode", mode="edit", prompt="task")
        with patch("sites_linux_info.P.IS_WIN", False), self.assertRaises(ValueError):
            session_args("idc_agent_start", args)
        with patch("sites_linux_info.P.IS_WIN", True):
            agent = object.__new__(TerminalAgent)
            agent.proc = Mock()
            agent.proc.poll.return_value = None
            agent._win_agent_start = Mock()
            agent._run = Mock()
            agent("idc_agent_start", args)
            agent._win_agent_start.assert_called_once_with(args)
            agent("idc_agent_list", {})
            self.assertIn("idc_health_probe_win.py agents", agent._run.call_args.args[0])
            for bad in (dict(args, mode="read"), dict(args, resume=True)):
                with self.assertRaises(ValueError):
                    session_args("idc_agent_start", bad)

if __name__=="__main__":unittest.main()
