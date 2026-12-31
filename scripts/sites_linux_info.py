"""Local-only candidate for minimized Linux system information via existing Rust MCP."""
import base64
import hashlib
import unicodedata
import glob
import json
import os
import re
from pathlib import Path
import select
import stat
import subprocess
import tempfile
import threading
import time
import sys
import idc_platform as P

OP = "idc_system_info"
PROCESS_OP = "idc_list_processes"
WORKSPACE_OP = "idc_list_dir"
FILE_OP = "idc_read_file"
RUN_OP = "idc_run"
GIT_STATUS = "/usr/bin/git --no-optional-locks -c core.fsmonitor=false -c core.untrackedCache=false status --short --branch --untracked-files=no --ignore-submodules=all"
WORKSPACE_FILES = frozenset({"README.md","MCP_TOOLS.md","canonical.md","chronology.md"})
def _owner_path(name, default):
    # C396: owner paths come from ~/.config/kassentra-idc/<name> (absolute, existing), as in the Rust service.
    try:
        v = (Path.home()/".config/kassentra-idc"/name).read_text().strip()
        if v.startswith("/") and Path(v).exists(): return v
    except OSError: pass
    return default
WORKSPACE_ROOT = Path(_owner_path("workspace", str(Path.home()/"idc-workspace")))
OPS = frozenset({OP,PROCESS_OP})
# The upload limit of a screenshot: 64 chunks of 49152 base64 characters (sites_queue_bridge.upload).
WINDOWS_BLOB_LIMIT = (64 * 49152) * 3 // 4
FIELDS = ("os", "arch", "cpu_count", "memory_total_bytes", "memory_available_bytes", "uptime_secs")
ARCH = {"x86_64", "aarch64", "x86", "arm", "riscv64"}

def command_hash(command):
    if not isinstance(command,str) or not command.strip() or any(unicodedata.category(c) in {"Cc","Cf","Cs"} and c not in "\n\t" for c in command):
        raise ValueError("terminal command denied")
    encoded=command.encode("utf-8")
    if len(encoded)>1024:raise ValueError("terminal command too large")
    return hashlib.sha256(encoded).hexdigest()

def minimize(data):
    if data.get("profile") != "restricted" or data.get("os") != "linux" or data.get("arch") not in ARCH:
        raise ValueError("unsupported agent")
    result = {key: data[key] for key in FIELDS}
    for key in FIELDS[2:]:
        if type(result[key]) is not int or not 0 <= result[key] <= 2**53-1:
            raise ValueError("invalid metric")
    if not 1 <= result["cpu_count"] <= 65536 or not 0 < result["memory_total_bytes"] or result["memory_available_bytes"] > result["memory_total_bytes"]:
        raise ValueError("invalid metric")
    return result

def minimize_processes(data):
    if not isinstance(data,dict) or set(data)!={"processes"} or not isinstance(data["processes"],list) or len(data["processes"])>20:
        raise ValueError("invalid process list")
    result=[]
    for row in data["processes"]:
        if not isinstance(row,dict) or set(row)!={"pid","name","memory_bytes"}:
            raise ValueError("invalid process row")
        pid,name,memory=row["pid"],row["name"],row["memory_bytes"]
        if type(pid) is not int or not 0<pid<=2**53-1 or type(memory) is not int or not 0<=memory<=2**53-1 or not isinstance(name,str):
            raise ValueError("invalid process metric")
        # A process can set its own comm; don't forward paths or control characters.
        if not re.fullmatch(r"[a-zA-Z0-9_.+ -]{1,64}",name):name="redacted"
        result.append({"pid":pid,"name":name,"memory_bytes":memory})
    return {"processes":result}

def minimize_workspace(data):
    if not isinstance(data,dict) or set(data)!={"entries","truncated"} or type(data["truncated"]) is not bool or not isinstance(data["entries"],list) or len(data["entries"])>64:
        raise ValueError("invalid directory list")
    entries=[]
    for row in data["entries"]:
        if not isinstance(row,dict) or set(row)!={"name","path","type"} or not isinstance(row["name"],str) or row["type"] not in {"file","dir","symlink"}:
            raise ValueError("invalid directory row")
        name=row["name"]
        if row["type"]=="symlink" or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+ -]{0,63}",name):
            continue
        entries.append({"name":name,"type":row["type"]})
    return {"entries":entries[:32],"truncated":data["truncated"] or len(entries)>32}

class LinuxInfo:
    def __init__(self, agent, *, workspace_root=None, workspace_read=False, terminal_data=None, terminal_command_hash=None):
        self.agent = str(Path(agent).resolve(strict=True))
        self.workspace_root=Path(workspace_root) if workspace_root is not None else None
        self.workspace_read=workspace_read
        self.terminal_data=Path(terminal_data) if terminal_data is not None else None
        self.terminal_command_hash=terminal_command_hash
        if terminal_command_hash is not None and (self.terminal_data is None or not isinstance(terminal_command_hash,str) or not re.fullmatch(r"[0-9a-f]{64}",terminal_command_hash)):
            raise ValueError("terminal authorization hash denied")
        if self.terminal_data is not None:
            if self.workspace_root is None or workspace_read or not self.terminal_data.is_absolute():
                raise ValueError("terminal requires separate explicit scope and data root")
            info=self.terminal_data.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077:
                raise PermissionError("terminal data directory must be private")
        if workspace_read and self.workspace_root is None:raise ValueError("workspace required")
        if self.workspace_root is not None and not self.workspace_root.is_absolute():
            raise ValueError("absolute workspace root required")
    def __enter__(self):
        return self
    def __exit__(self, *_):
        pass
    def __call__(self, op, args=None):
        allowed_ops={RUN_OP} if self.terminal_data is not None else ({WORKSPACE_OP,FILE_OP} if self.workspace_read else {WORKSPACE_OP}) if self.workspace_root is not None else OPS
        if op not in allowed_ops:
            raise ValueError("operation denied")
        if op==RUN_OP:
            if not isinstance(args,dict) or set(args)!={"command"}:raise ValueError("terminal arguments denied")
            if self.terminal_command_hash is None:
                if args!={"command":"git status"}:raise ValueError("terminal arguments denied")
            elif command_hash(args["command"])!=self.terminal_command_hash:
                raise ValueError("command does not match approval")
        elif op==FILE_OP:
            if not isinstance(args,dict) or set(args)!={"path","offset_bytes"} or not isinstance(args["path"],str) or args["path"] not in WORKSPACE_FILES or type(args["offset_bytes"]) is not int or not 0<=args["offset_bytes"]<=2**31-1:
                raise ValueError("file arguments denied")
        elif args is not None:
            raise ValueError("unexpected arguments")
        with tempfile.TemporaryDirectory(prefix="kassentra-linux-info-") as directory:
            base = Path(directory)
            root = self.workspace_root if self.workspace_root is not None else base/"empty"
            if self.workspace_root is None:root.mkdir(mode=0o700)
            cfg = base/"config.toml"
            allowed='idc_list_dir = "allow"\n' if self.workspace_root is not None else 'idc_system_info = "allow"\nidc_list_processes = "allow"\n'
            if self.workspace_read:allowed+='idc_read_file = "allow"\n'
            profile='profile = "restricted"\n'
            if op==RUN_OP:
                profile='profile = "trusted"\nshell_enabled = true\nremote_shell_enabled = true\n'
                allowed='idc_run = "allow"\n'
            cfg.write_text(profile+'roots = ['+json.dumps(str(root))+']\npolicy_default = "deny"\n[policy.tools]\n'+allowed)
            cfg.chmod(0o600)
            data_dir=self.terminal_data if op==RUN_OP else base/"data"
            env = {"HOME": directory, "PATH": os.defpath, "IDC_DATA_DIR": str(data_dir), "IDC_STATE_DIR": str(data_dir/"state"), "IDC_SPOOL_DIR": str(data_dir/"spool")}
            if op==RUN_OP:env.update(GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL="/dev/null")
            argv=[self.agent, "mcp", "--config", str(cfg)]
            if op==RUN_OP and self.terminal_command_hash is not None:
                if os.geteuid()==0:raise PermissionError("terminal must run as ordinary user")
                # Linux no_new_privs prevents acquiring elevated privileges on exec.
                # Missing setpriv fails closed; this is not a filesystem sandbox.
                argv=["/usr/bin/setpriv","--no-new-privs","--",*argv]
            proc = subprocess.Popen(argv, stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
            deadline = time.monotonic()+5
            buffered = b""
            def send(method, params, ident=None):
                msg = {"jsonrpc":"2.0","method":method,"params":params}
                if ident is not None: msg["id"]=ident
                proc.stdin.write(json.dumps(msg).encode()+b"\n")
                proc.stdin.flush()
            def receive(ident):
                nonlocal buffered
                while b"\n" not in buffered:
                    left = deadline-time.monotonic()
                    if left <= 0 or not select.select([proc.stdout],[],[],left)[0]:
                        raise TimeoutError("agent response")
                    part = os.read(proc.stdout.fileno(),4096)
                    if not part or len(buffered)+len(part)>65536:
                        raise RuntimeError("agent response")
                    buffered += part
                line,buffered=buffered.split(b"\n",1)
                msg=json.loads(line)
                if msg.get("id")!=ident or "error" in msg or msg.get("jsonrpc")!="2.0":
                    raise RuntimeError("agent response")
                return msg["result"]
            try:
                send("initialize",{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"kassentra-linux-info","version":"1"}},1)
                if receive(1).get("protocolVersion")!="2025-11-25":
                    raise RuntimeError("agent protocol")
                send("notifications/initialized",{})
                call_args={"path":str(root/args["path"]),"encoding":"base64","offset_bytes":args["offset_bytes"],"max_bytes":1024} if op==FILE_OP else {"path":str(root),"depth":1,"max_entries":64} if op==WORKSPACE_OP else {"limit":20} if op==PROCESS_OP else {}
                if op==RUN_OP:
                    call_args={"command":GIT_STATUS if self.terminal_command_hash is None else args["command"],"cwd":str(root),"shell":"/bin/sh","timeout_ms":2500,"background":False}
                send("tools/call",{"name":op,"arguments":call_args},2)
                result=receive(2)
                if result.get("isError") or len(result.get("content",[]))!=1 or result["content"][0].get("type")!="text":
                    raise RuntimeError("agent denied")
                data=json.loads(result["content"][0]["text"])
                if op==RUN_OP:
                    if not isinstance(data,dict) or set(data)!={"session_id","exit_code","running","output","stderr","next_offset","truncated"} or data["running"] is not False or type(data["exit_code"]) is not int or not -2147483648<=data["exit_code"]<=2147483647 or type(data["truncated"]) is not bool or not isinstance(data["output"],str) or not isinstance(data["stderr"],str):
                        raise RuntimeError("terminal result not final")
                    out,err=(data[k].encode("utf-8") for k in ("output","stderr"))
                    value={"exit_code":data["exit_code"],"output":out[:2048].decode("utf-8","ignore"),"stderr":err[:2048].decode("utf-8","ignore"),"truncated":data["truncated"] or len(out)>2048 or len(err)>2048}
                    # Preserve room for the authenticated HTTPS result envelope (4096 bytes).
                    while len(json.dumps(value,ensure_ascii=True).encode())>3000:
                        key=max(("output","stderr"),key=lambda k:len(json.dumps(value[k])))
                        value[key]=value[key][:len(value[key])//2]
                        value["truncated"]=True
                    return value
                if op==FILE_OP:
                    if not isinstance(data,dict) or set(data)!={"data","next_offset","total_bytes"} or not isinstance(data["data"],str) or len(data["data"])>1368:
                        raise ValueError("invalid file page")
                    raw=base64.b64decode(data["data"],validate=True)
                    offset=args["offset_bytes"]
                    total=data["total_bytes"]
                    if type(total) is not int or not 0<=total<=2**53-1 or type(data["next_offset"]) is not int or data["next_offset"]!=offset+len(raw) or len(raw)>min(1024,max(0,total-offset)):
                        raise ValueError("invalid file page")
                    return data
                return minimize_workspace(data) if op==WORKSPACE_OP else minimize_processes(data) if op==PROCESS_OP else minimize(data)
            finally:
                proc.stdin.close()
                try: proc.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=1)
                proc.stdout.close()

SESSION_OPS = frozenset({"idc_process_output","idc_process_input","idc_kill","idc_file_read","idc_file_info","idc_write_file","idc_edit_file","idc_move"})
FILE_SESSION_OPS = frozenset({"idc_file_read","idc_file_info","idc_write_file","idc_edit_file","idc_move"})
ADB_OPS = frozenset({"idc_adb_devices","idc_adb_shell","idc_adb_push","idc_adb_pull","idc_adb_install","idc_adb_connect","idc_adb_pair","idc_adb_screenshot","idc_adb_input","idc_adb_logcat","idc_adb_awake","idc_adb_launch"})
ANDROID_KEYS = frozenset({"HOME","BACK","APP_SWITCH","ENTER","DEL","TAB","ESCAPE","MENU","POWER","WAKEUP","SLEEP","VOLUME_UP","VOLUME_DOWN","DPAD_UP","DPAD_DOWN","DPAD_LEFT","DPAD_RIGHT","DPAD_CENTER","PAGE_UP","PAGE_DOWN","MOVE_HOME","MOVE_END"})
BUILD_TASKS = frozenset({"assembleDebug","testDebugUnitTest","lintDebug","clean"})
PACKAGE = re.compile(r"[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+")
SESSION_OPS = SESSION_OPS | {"idc_android_build","idc_screen_screenshot","idc_screen_input","idc_screen_batch","idc_app_launch","idc_system_health","idc_agent_list","idc_agent_start","idc_window_list","idc_window_activate","idc_clipboard_get","idc_clipboard_set","idc_a11y_tree","idc_a11y_act"}
SCREEN_KEYS = re.compile(r"((ctrl|shift|alt|super)\+){0,3}([a-z0-9]|esc|enter|backspace|tab|space|delete|up|down|left|right|home|end|pageup|pagedown|insert|print|f([1-9]|1[0-2])|ctrl|shift|alt|super)")
GUI_VARS = ("WAYLAND_DISPLAY","DISPLAY","XDG_RUNTIME_DIR","DBUS_SESSION_BUS_ADDRESS","XAUTHORITY","XDG_SESSION_TYPE")
LAN_ADDRESS = re.compile(r"(10\.\d{1,3}|172\.(1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}:\d{1,5}")

def lan_address(value):
    if not isinstance(value,str) or not LAN_ADDRESS.fullmatch(value) or any(int(n)>255 for n in value.split(":")[0].split(".")) or not 1<=int(value.split(":")[1])<=65535:
        raise ValueError("private LAN address required")
    return value
SESSION_OPS = SESSION_OPS | ADB_OPS
SERIAL = re.compile(r"[A-Za-z0-9._:-]{1,64}")
DEFAULT_ADB = _owner_path("adb", "/usr/bin/adb")

def android_path(value):
    if not isinstance(value,str) or not value.startswith("/") or "\n" in value or "\t" in value or ".." in value.split("/"):
        raise ValueError("android path denied")
    return _text(value,512)

def rel_path(value):
    if not isinstance(value,str) or not value or value.startswith("/") or "\n" in value or "\t" in value or any(p in {"",".",".."} for p in value.split("/")):
        raise ValueError("workspace path denied")
    return _text(value,512)
SESSION_ID = re.compile(r"s-[0-9a-f]{32}")

def _text(value,limit):
    if not isinstance(value,str) or len(value.encode("utf-8"))>limit or any(unicodedata.category(c) in {"Cc","Cf","Cs"} and c not in "\n\t" for c in value):
        raise ValueError("text denied")
    return value

def session_args(op,args):
    """Exact queued argument shapes for terminal-session operations."""
    if not isinstance(args,dict):raise ValueError("session arguments denied")
    if op==RUN_OP:
        if set(args) not in ({"command"},{"command","background"}) or args.get("background",True) is not True:
            raise ValueError("terminal arguments denied")
        command_hash(args["command"])
        return dict(args)
    if op in ADB_OPS:
        if op=="idc_adb_devices":
            if args:raise ValueError("adb arguments denied")
            return {}
        if op=="idc_adb_connect":
            if set(args) not in (set(),{"address"}):raise ValueError("adb arguments denied")
            if args:lan_address(args["address"])
            return dict(args)
        if op=="idc_adb_pair":
            if set(args)!={"address","code"} or not isinstance(args["code"],str) or not re.fullmatch(r"\d{6}",args["code"]):raise ValueError("adb arguments denied")
            lan_address(args["address"]);return dict(args)
        if not isinstance(args.get("serial"),str) or not SERIAL.fullmatch(args["serial"]):raise ValueError("adb serial denied")
        if op=="idc_adb_screenshot":
            if set(args)!={"serial"}:raise ValueError("adb arguments denied")
            return dict(args)
        if op=="idc_adb_input":
            coord=lambda v:type(v) is int and 0<=v<=4096
            a=args.get("action")
            ok=(a=="tap" and set(args)=={"serial","action","x","y"} and coord(args["x"]) and coord(args["y"])) or \
               (a=="swipe" and set(args)=={"serial","action","x","y","x2","y2","duration_ms"} and all(coord(args[k]) for k in ("x","y","x2","y2")) and type(args["duration_ms"]) is int and 50<=args["duration_ms"]<=5000) or \
               (a=="text" and set(args)=={"serial","action","text"} and isinstance(args["text"],str) and re.fullmatch(r"[\x20-\x7e]{1,200}",args["text"]) is not None) or \
               (a=="key" and set(args)=={"serial","action","key"} and args["key"] in ANDROID_KEYS)
            if not ok:raise ValueError("input arguments denied")
            return dict(args)
        if op=="idc_adb_awake":
            if set(args)!={"serial","on"} or type(args["on"]) is not bool:raise ValueError("adb arguments denied")
            return dict(args)
        if op=="idc_adb_launch":
            if set(args)!={"serial","package"} or not isinstance(args["package"],str) or len(args["package"])>128 or not PACKAGE.fullmatch(args["package"]):raise ValueError("adb arguments denied")
            return dict(args)
        if op=="idc_adb_logcat":
            if not set(args)<={"serial","level","package"} or ("level" in args and args["level"] not in {"V","D","I","W","E"}) or ("package" in args and (not isinstance(args["package"],str) or len(args["package"])>128 or not PACKAGE.fullmatch(args["package"]))):
                raise ValueError("logcat arguments denied")
            return dict(args)
        shapes={"idc_adb_shell":({"serial","command"},{"serial","command","background"}),"idc_adb_push":({"serial","local","remote"},),"idc_adb_pull":({"serial","local","remote"},),"idc_adb_install":({"serial","apk"},)}
        if set(args) not in shapes[op]:raise ValueError("adb arguments denied")
        if op=="idc_adb_shell":
            if args.get("background",True) is not True:raise ValueError("adb arguments denied")
            command_hash(args["command"])
        if op in ("idc_adb_push","idc_adb_pull"):rel_path(args["local"]);android_path(args["remote"])
        if op=="idc_adb_install" and (not rel_path(args["apk"]).endswith(".apk")):raise ValueError("apk path denied")
        return dict(args)
    if op=="idc_window_activate":
        if set(args)!={"window_id"} or not isinstance(args["window_id"],str) or not re.fullmatch(r"\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}",args["window_id"]):raise ValueError("window arguments denied")
        return dict(args)
    if op=="idc_a11y_tree":
        if set(args)-{"app"} or ("app" in args and not (isinstance(args["app"],str) and re.fullmatch(r"[\w .+-]{1,64}",args["app"]))):raise ValueError("a11y arguments denied")
        return dict(args)
    if op=="idc_a11y_act":
        ok=set(args)<= {"app","path","action","name","text"} and isinstance(args.get("app"),str) and re.fullmatch(r"[\w .+-]{1,64}",args["app"]) \
           and isinstance(args.get("path"),str) and re.fullmatch(r"\d{1,3}(/\d{1,3}){0,40}",args["path"]) and args.get("action") in ("press","focus","set_text") \
           and ("name" not in args or (isinstance(args["name"],str) and _text(args["name"],200) is not None)) \
           and ((args["action"]=="set_text")==isinstance(args.get("text"),str)) and ("text" not in args or _text(args["text"],1000) is not None)
        if not ok:raise ValueError("a11y arguments denied")
        return dict(args)
    if op=="idc_clipboard_set":
        if set(args)!={"text"} or not isinstance(args["text"],str) or _text(args["text"],1000) is None:raise ValueError("clipboard arguments denied")
        return dict(args)
    if op in ("idc_screen_screenshot","idc_system_health","idc_agent_list","idc_window_list","idc_clipboard_get"):
        if args:raise ValueError("arguments denied")
        return {}
    if op=="idc_agent_start":
        keys=set(args)
        if not {"agent","prompt"}<=keys<={"agent","prompt","mode","resume","workdir"}:raise ValueError("agent arguments denied")
        mcode=P.IS_WIN and args["agent"]=="mcode" and args.get("mode")=="edit" and not args.get("resume")
        if (not mcode and args["agent"] not in ("codex","claude")) or not isinstance(args["prompt"],str) or not args["prompt"].strip() or _text(args["prompt"],8000) is None:raise ValueError("agent arguments denied")
        if args.get("mode","read") not in ("read","edit") or ("resume" in args and type(args["resume"]) is not bool):raise ValueError("agent arguments denied")
        if "workdir" in args:rel_path(args["workdir"])
        return dict(args)
    if op=="idc_app_launch":
        app=args.get("app")
        if set(args)!={"app"} or not isinstance(app,str) or not app.strip() or len(app)>512 or re.search(r"[\x00-\x1f\x7f]",app):
            raise ValueError("invalid program")
        return dict(args)
    if op=="idc_screen_batch":
        actions=args.get("actions")
        if set(args)!={"actions","screenshot"} or type(args["screenshot"]) is not bool or not isinstance(actions,list) or not 1<=len(actions)<=20:
            raise ValueError("invalid batch")
        for item in actions:
            if isinstance(item,dict) and item.get("action")=="wait":
                if set(item)!={"action","ms"} or type(item["ms"]) is not int or not 0<=item["ms"]<=2000:
                    raise ValueError("invalid wait")
            else:session_args("idc_screen_input",item)
        return dict(args)
    if op=="idc_screen_input":
        c=lambda v:type(v) is int and 0<=v<=8192
        a=args.get("action");keys=set(args)
        ok=(a in ("move","click","double_click","right_click") and keys=={"action","x","y"} and c(args["x"]) and c(args["y"])) or \
           (a=="scroll" and keys=={"action","x","y","amount"} and c(args["x"]) and c(args["y"]) and type(args["amount"]) is int and args["amount"]!=0 and abs(args["amount"])<=20) or \
           (a=="drag" and keys=={"action","x","y","x2","y2"} and all(c(args[k]) for k in ("x","y","x2","y2"))) or \
           (a=="keys" and keys=={"action","keys"} and isinstance(args["keys"],str) and SCREEN_KEYS.fullmatch(args["keys"]) is not None) or \
           (a=="text" and keys=={"action","text"} and isinstance(args["text"],str) and args["text"]!="" and _text(args["text"],1000) is not None)
        if not ok:raise ValueError("screen input denied")
        return dict(args)
    if op=="idc_android_build":
        if set(args)!={"project","task"} or args["task"] not in BUILD_TASKS:raise ValueError("build arguments denied")
        rel_path(args["project"]);return dict(args)
    if op in FILE_SESSION_OPS:
        shapes={"idc_file_read":{"path","offset_bytes"},"idc_file_info":{"path"},"idc_write_file":{"path","content","create_dirs"},"idc_edit_file":{"path","old_string","new_string","expected_replacements"},"idc_move":{"from","to","overwrite"}}
        if set(args)!=shapes[op]:raise ValueError("file arguments denied")
        for key in ("path","from","to"):
            if key in args:rel_path(args[key])
        if op=="idc_file_read" and (type(args["offset_bytes"]) is not int or not 0<=args["offset_bytes"]<=2**53-1):raise ValueError("file arguments denied")
        if op=="idc_write_file" and (not isinstance(args["content"],str) or len(args["content"].encode("utf-8"))>8192 or type(args["create_dirs"]) is not bool):raise ValueError("file arguments denied")
        if op=="idc_edit_file" and (not isinstance(args["old_string"],str) or not args["old_string"] or not isinstance(args["new_string"],str) or len((args["old_string"]+args["new_string"]).encode("utf-8"))>8192 or type(args["expected_replacements"]) is not int or not 1<=args["expected_replacements"]<=1000):raise ValueError("file arguments denied")
        if op=="idc_move" and type(args["overwrite"]) is not bool:raise ValueError("file arguments denied")
        return dict(args)
    if "session_id" not in args or not isinstance(args["session_id"],str) or not SESSION_ID.fullmatch(args["session_id"]):
        raise ValueError("session id denied")
    if op=="idc_process_output":
        if set(args)!={"session_id","stream","offset_bytes"} or args["stream"] not in {"stdout","stderr"} or type(args["offset_bytes"]) is not int or not 0<=args["offset_bytes"]<=2**53-1:
            raise ValueError("output arguments denied")
    elif op=="idc_process_input":
        if set(args)!={"session_id","data","add_newline"} or type(args["add_newline"]) is not bool:
            raise ValueError("input arguments denied")
        _text(args["data"],1024)
    elif op=="idc_kill":
        if set(args)!={"session_id"}:raise ValueError("kill arguments denied")
    else:
        raise ValueError("operation denied")
    return dict(args)

def _bounded(value,keys):
    # Leave room for the authenticated HTTPS result envelope (4096 bytes).
    while len(json.dumps(value,ensure_ascii=True).encode())>3000:
        key=max(keys,key=lambda k:len(json.dumps(value[k])))
        value[key]=value[key][:len(value[key])//2]
        value["truncated"]=True
    return value

HUMAN_PAUSE_S = 10
class HumanWatch:
    """Records only the time of the last physical keyboard/mouse/touch event (evdev, seat ACL, no grab).
    Key codes are read and discarded; nothing is stored or sent. The IDC virtual device is ignored."""
    SKIP=("kassentra idc virtual input","power button","sleep button","lid switch","video bus","pc speaker","hda ","hd-audio")
    def __init__(self):
        self.last=None;self.fds={}
    def start(self):
        import threading
        threading.Thread(target=self._loop,daemon=True,name="idc-human-watch").start()
    def _scan(self):
        for dev in glob.glob("/dev/input/event*"):
            if dev in self.fds:continue
            name=(Path("/sys/class/input")/Path(dev).name/"device/name")
            try:n=name.read_text().strip().lower()
            except OSError:continue
            if any(k in n for k in self.SKIP):continue
            try:self.fds[dev]=os.open(dev,os.O_RDONLY|os.O_NONBLOCK)
            except OSError:continue
    def _loop(self):
        import select as sel
        next_scan=0
        while True:
            if time.monotonic()>=next_scan:self._scan();next_scan=time.monotonic()+10
            fds=list(self.fds.items())
            if not fds:time.sleep(5);continue
            try:ready,_,_=sel.select([fd for _,fd in fds],[],[],5)
            except OSError:ready=[]
            for dev,fd in fds:
                if fd not in ready:continue
                try:data=os.read(fd,24*64)
                except OSError:
                    os.close(fd);self.fds.pop(dev,None);continue
                for i in range(0,len(data)-23,24):
                    if int.from_bytes(data[i+16:i+18],"little") in (1,2,3):self.last=time.monotonic();break

class TerminalAgent:
    """One persistent Rust agent for an owner-approved terminal-session epoch.

    Background sessions live exactly as long as this agent; closing stdin makes the
    agent kill every remaining session (idc-agent kill_all). Trusted shell with
    no_new_privs, ordinary user, fixed cwd and /bin/sh: NOT a sandbox.
    """
    def __init__(self,agent,*,workspace_root,terminal_data,adb=None,user_env=False,gradle=None,java_home=None,gui_env=None,gui_tools=None):
        self.agent=str(Path(agent).resolve(strict=True))
        # Release service: commands see the user's real HOME and a normal PATH (Gradle caches,
        # git config, SDK). QA/tests keep the isolated temporary HOME.
        self.user_env=user_env;self.gradle=gradle;self.java_home=java_home;self.sizes={}
        self.gui_env=gui_env;self.gui_tools=dict(gui_tools or {})
        if "agent_bin_dir" not in self.gui_tools and os.environ.get("IDC_AGENT_BIN_DIR"):self.gui_tools["agent_bin_dir"]=os.environ["IDC_AGENT_BIN_DIR"]  # e.g. ~/.local/node24/bin for codex on SteamOS
        self.screen=None;self.awake={};self.watch=None;self.win_origin=(0,0)
        self.adb=str(Path(adb).resolve(strict=True)) if adb else None
        self.root=Path(workspace_root);self.data=Path(terminal_data)
        if not self.root.is_absolute() or not self.data.is_absolute():raise ValueError("absolute paths required")
        info=self.data.lstat()
        if not P.is_private(info):
            raise PermissionError("terminal data directory must be private")
        if not P.ordinary_user():raise PermissionError("terminal must run as ordinary user")
        self.apps={};self.active=lambda:True
        self.apps_lock=threading.Lock()
        self.closing=threading.Event()
        self.monitor=None
        self.generation=None
        self.proc=None;self.buffered=b"";self.ident=1
    def __enter__(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="kassentra-terminal-")
        base=Path(self.tmp.name);cfg=base/"config.toml"
        cfg.write_text('profile = "trusted"\nshell_enabled = true\nremote_shell_enabled = true\nroots = ['+json.dumps(str(self.root))+']\npolicy_default = "deny"\n[policy.tools]\n'+
            "".join(f'{t} = "allow"\n' for t in ("idc_run","idc_process_output","idc_process_input","idc_kill","idc_read_file","idc_file_info","idc_write_file","idc_edit_file","idc_move")))
        cfg.chmod(0o600)
        env={"HOME":self.tmp.name,"PATH":os.defpath,"IDC_DATA_DIR":str(self.data),"IDC_STATE_DIR":str(self.data/"state"),"IDC_SPOOL_DIR":str(self.data/"spool"),"GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null"}
        if self.user_env:
            home=str(Path.home())
            extra=[home+"/.local/bin"]+([str(Path(self.adb).parent)] if self.adb else [])
            env={"HOME":home,"PATH":":".join(extra+["/usr/local/bin","/usr/bin","/bin"]),"LANG":os.environ.get("LANG","C.UTF-8"),"IDC_DATA_DIR":str(self.data),"IDC_STATE_DIR":str(self.data/"state"),"IDC_SPOOL_DIR":str(self.data/"spool")}
            if self.java_home:env["JAVA_HOME"]=self.java_home
            sdk=Path(self.adb).parent.parent if self.adb else None
            if sdk and (sdk/"platform-tools").is_dir():env["ANDROID_HOME"]=str(sdk)
        # The agent is a console program: without the flag it would open a console window
        # (Windows Terminal) and take the focus from the window of the owner (C219).
        self.desktop_env=P.agent_env(env,self.user_env)
        self.proc=subprocess.Popen(P.agent_argv(self.agent,cfg),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=self.desktop_env,creationflags=P.NO_WINDOW_FLAGS)
        self.reader=P.PipeReader(self.proc.stdout)
        try:
            if self._rpc("initialize",{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"kassentra-terminal","version":"1"}}).get("protocolVersion")!="2025-11-25":
                raise RuntimeError("agent protocol")
            self._send("notifications/initialized",{})
        except BaseException:
            self.__exit__();raise
        return self
    def __exit__(self,*_):
        self.closing.set()
        self._close_apps()
        # Shift end: give the phones their screen timeout back before the agent closes.
        for serial,old in list(getattr(self,"awake",{}).items()):
            try:self._run(__import__("shlex").quote(self.adb)+" -s "+__import__("shlex").quote(serial)+" shell settings put system screen_off_timeout "+old,False,6000)
            except Exception:pass
        if getattr(self,"awake",None):self.awake.clear()
        if self.proc is not None:
            try:self.proc.stdin.close()
            except OSError:pass
            try:self.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.proc.kill();self.proc.wait(timeout=2)
            self.proc.stdout.close();self.proc=None
        self.tmp.cleanup()
    def _send(self,method,params,ident=None):
        msg={"jsonrpc":"2.0","method":method,"params":params}
        if ident is not None:msg["id"]=ident
        self.proc.stdin.write(json.dumps(msg).encode()+b"\n");self.proc.stdin.flush()
    def _rpc(self,method,params,wait=5):
        self.ident+=1;ident=self.ident
        self._send(method,params,ident)
        deadline=time.monotonic()+wait
        while True:
            while b"\n" not in self.buffered:
                left=deadline-time.monotonic()
                part=self.reader.read(left)
                if part is None:raise TimeoutError("agent response")
                if not part or len(self.buffered)+len(part)>4*1024*1024:raise RuntimeError("agent response")
                self.buffered+=part
            line,self.buffered=self.buffered.split(b"\n",1)
            msg=json.loads(line)
            if msg.get("id") is None:continue
            if msg.get("id")!=ident or "error" in msg or msg.get("jsonrpc")!="2.0":raise RuntimeError("agent response")
            return msg["result"]
    def _inside(self,rel,parent_only=False):
        # adb reads/writes the host file itself (no Rust Guard): resolve and pin to the root.
        root=self.root.resolve(strict=True)
        target=(self.root/rel)
        check=(target.parent if parent_only else target).resolve(strict=True)
        if check!=root and root not in check.parents:raise PermissionError("path outside workspace")
        if not parent_only and (target.is_symlink() or not target.is_file()):raise PermissionError("regular workspace file required")
        if parent_only and target.is_symlink():raise PermissionError("symlink target denied")
        return str(target)
    def _run(self,command,background,timeout_ms=2500,cwd=None):
        data=self._tool(RUN_OP,{"command":command,"cwd":str(cwd or self.root),"shell":P.SHELL,"timeout_ms":timeout_ms,"background":background})
        if not isinstance(data,dict) or not SESSION_ID.fullmatch(str(data.get("session_id"))) or type(data.get("running")) is not bool:
            raise RuntimeError("adb result invalid")
        if not background and data["running"]:
            self._tool("idc_kill",{"session_id":data["session_id"],"grace_ms":500})
            raise RuntimeError("adb command not final")
        out,err=(data[k].encode("utf-8") for k in ("output","stderr"))
        value={"exit_code":data["exit_code"],"output":out[:2048].decode("utf-8","ignore"),"stderr":err[:2048].decode("utf-8","ignore"),"truncated":data["truncated"] or len(out)>2048 or len(err)>2048}
        if background:value={"session_id":data["session_id"],"running":data["running"],**value}
        return _bounded(value,("output","stderr"))
    def _screenshot(self,dev):
        import io,shlex,uuid
        from PIL import Image
        shots=self.data/"shots";shots.mkdir(mode=0o700,exist_ok=True)
        png=shots/(uuid.uuid4().hex+".png")
        try:
            value=self._run(dev+" exec-out screencap -p > "+shlex.quote(str(png)),False,8000)
            if value["exit_code"]!=0:
                # e.g. "adb: device offline": tell the AI why instead of a generic failure.
                return {"exit_code":value["exit_code"],"output":"","stderr":("IDC_ADB_SCREENSHOT_FAILED: "+(value.get("stderr") or "").strip())[:500],"truncated":False}
            if not png.is_file() or png.stat().st_size>32*1024*1024:raise RuntimeError("screencap failed")
            with Image.open(png) as im:
                im.load();ow,oh=im.size;im=im.convert("RGB")
                if im.width>720:im=im.resize((720,max(1,round(im.height*720/im.width))))
                for quality in (70,55,40,30):
                    buf=io.BytesIO();im.save(buf,"JPEG",quality=quality,optimize=True)
                    if buf.tell()<=1800*1024:break
                raw=buf.getvalue()
            return {"_blob":raw,"meta":{"mime":"image/jpeg","width":im.width,"height":im.height}}
        finally:
            png.unlink(missing_ok=True)
    def _gui(self):
        """Shell prefix with the environment of the device user's graphical session."""
        import shlex
        env=self._gui_env()
        return "env "+" ".join(shlex.quote(k+"="+v) for k,v in sorted(env.items()) if k in GUI_VARS)+" "
    def _gui_env(self):
        """Environment of the device user's graphical session (found from its compositor/shell process)."""
        env=self.gui_env
        if env is None:
            env={}
            for pid in (p for p in os.listdir("/proc") if p.isdigit()):
                try:
                    if os.stat("/proc/"+pid).st_uid!=os.getuid():continue
                    name=Path("/proc/"+pid+"/comm").read_text().strip()
                    if name not in ("plasmashell","kwin_wayland","gnome-shell","kwin_x11","xfce4-session"):continue
                    raw=Path("/proc/"+pid+"/environ").read_bytes().split(b"\0")
                    env={k:v for k,v in (x.decode("utf-8","replace").split("=",1) for x in raw if b"=" in x) if k in GUI_VARS}
                    if env.get("WAYLAND_DISPLAY") or env.get("DISPLAY"):break
                except OSError:continue
        if not (env.get("WAYLAND_DISPLAY") or env.get("DISPLAY")):raise RuntimeError("no graphical session for this user")
        return env
    def _guard(self):
        """Stage C safety: the AI does not act on a locked screen or while the owner is using the computer.
        Returns a refusal result (exit 75, IDC_PAUSED) or None."""
        locked=self.gui_tools.get("locked")
        if locked is None:
            try:
                r=subprocess.run(["busctl","--user","--json=short","call","org.freedesktop.ScreenSaver","/ScreenSaver","org.freedesktop.ScreenSaver","GetActive"],
                                 capture_output=True,text=True,timeout=4,env={**os.environ,**self._gui_env()})
                locked=bool(json.loads(r.stdout)["data"][0]) if r.returncode==0 else False
            except OSError:locked=True  # C421: no way to ask about the screen lock is not "unlocked"
            except subprocess.TimeoutExpired:locked=True
            except (ValueError,KeyError,IndexError):locked=False
        elif callable(locked):locked=locked()
        if locked:return {"exit_code":75,"output":"","stderr":"IDC_PAUSED: screen locked","truncated":False}
        last=self.gui_tools.get("human_last")
        if last is None:
            if self.watch is None:self.watch=HumanWatch();self.watch.start()
            last=self.watch.last
        elif callable(last):last=last()
        if last is not None and time.monotonic()-last<HUMAN_PAUSE_S:
            return {"exit_code":75,"output":"","stderr":"IDC_PAUSED: owner is using the computer (paused %d s after the last human input)"%HUMAN_PAUSE_S,"truncated":False}
        return None
    def _tool_path(self,name):
        import shutil
        path=self.gui_tools.get(name) or shutil.which(name,path="/usr/local/bin:/usr/bin:/bin")
        if not path:raise RuntimeError(name+" not available")
        return path
    def _desktop_shot(self):
        import shlex,uuid
        q=shlex.quote;shots=self.data/"shots";shots.mkdir(mode=0o700,exist_ok=True)
        png=shots/(uuid.uuid4().hex+".png");jpg=png.with_suffix(".jpg")
        try:
            probe=q(self._tool_path("ffprobe"))+" -v error -show_entries stream=width,height -of csv=p=0 "
            value=self._run(self._gui()+q(self._tool_path("spectacle"))+" -b -n -f -o "+q(str(png))+" && "+probe+q(str(png))+" && "+
                            q(self._tool_path("ffmpeg"))+" -loglevel error -y -i "+q(str(png))+" -vf 'scale=min(1280\\,iw):-2' -q:v 5 "+q(str(jpg))+" && "+probe+q(str(jpg)),False,8000)
            sizes=re.findall(r"(\d+),(\d+)",value["output"])
            if value["exit_code"]!=0 or len(sizes)<2 or not jpg.is_file():raise RuntimeError("desktop screenshot failed")
            (ow,oh),(w,h)=[(int(a),int(b)) for a,b in sizes[:2]]
            raw=jpg.read_bytes()
            if not raw or len(raw)>1800*1024:raise RuntimeError("screenshot too large")
            self.screen=(ow,oh,w,h)
            return {"_blob":raw,"meta":{"mime":"image/jpeg","width":w,"height":h}}
        finally:
            png.unlink(missing_ok=True);jpg.unlink(missing_ok=True)
    def _stop_generation(self):
        state=self.data/"state"
        try:(state/"STOP").lstat()
        except FileNotFoundError:pass
        else:raise RuntimeError("IDC_STOPPED")
        try:
            with open(state/"STOP_GEN","rb",opener=lambda path,flags:os.open(path,flags|P.O_NOFOLLOW|P.O_NONBLOCK)) as f:
                value=f.read(21)
            if not value.isdigit() or len(value)>20:raise ValueError("invalid STOP generation")
            return value
        except FileNotFoundError:return b""

    def _authorized(self):
        try:
            if self.active() and self._stop_generation()==self.generation:return True
        except Exception:
            pass
        self._close_apps()
        return False

    def _watch_apps(self):
        # The queue can be blocked in another command or in retry backoff at STOP.
        while not self.closing.wait(2):
            if not self._authorized():return

    def _close_apps(self):
        import signal
        with self.apps_lock:
            apps,self.apps=self.apps,{}
        while apps:
            pid,proc=apps.popitem()
            if P.IS_WIN:
                proc.close()
            else:
                # Keep the leader unreaped until signalling its group, so its PID cannot be reused.
                try:os.killpg(pid,signal.SIGKILL)
                except ProcessLookupError:pass
                proc.wait(timeout=2)

    def _intent(self,op):
        # No action arguments, executable paths or typed text in the audit.
        with open(self.data/"desktop-intent.jsonl","a",encoding="ascii",opener=lambda path,flags:os.open(path,flags|P.O_NOFOLLOW,0o600)) as log:
            log.write(json.dumps({"at":time.time_ns(),"op":op})+"\n")
            log.flush();os.fsync(log.fileno())

    def _batch(self,args):
        actions=args["actions"]
        index=0
        try:
            if P.IS_WIN:
                import idc_desktop_win as win
                mapped=[]
                for index,action in enumerate(actions):
                    if "x" in action and self.screen is None:break
                    mapped.append(win.batch_action(action,self.screen,self.win_origin))
                if not mapped:return {"index":0,"error":"IDC_NEED_SCREENSHOT"}
                path=self._win_file("json",json.dumps({"actions":mapped}))
                try:
                    result=win.run_batch(self.agent,path,len(mapped),self._authorized,self.desktop_env)
                finally:path.unlink(missing_ok=True)
                if "error" in result:return {"index":result["index"],"error":result["error"][:200]}
                if len(mapped)<len(actions):return {"index":len(mapped),"error":"IDC_NEED_SCREENSHOT"}
            else:
                for index,action in enumerate(actions):
                    if not self._authorized():return {"index":index,"error":"IDC_STOPPED"}
                    if action["action"]=="wait":
                        value=self._guard()
                        if not value:time.sleep(action["ms"]/1000)
                    else:value=self._desktop_input(action)
                    if value and value.get("exit_code")!=0:
                        return {"index":index,"error":(value.get("stderr") or "")[:200] or "IDC_INPUT_FAILED"}
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
            return {"index":index,"error":"IDC_NEED_SCREENSHOT" if str(exc)=="IDC_NEED_SCREENSHOT" else "IDC_BATCH_FAILED"}
        if args["screenshot"]:
            if not self._authorized():return {"index":len(actions)-1,"error":"IDC_STOPPED"}
            return self._win_shot() if P.IS_WIN else self._desktop_shot()
        return {"completed":len(actions)}

    def _find_window(self,pid):
        helper=self._win_helper() if P.IS_WIN else self.gui_tools.get("desktop") or Path(__file__).with_name("idc_desktop.py")
        env=self.desktop_env if P.IS_WIN else {**os.environ,**self._gui_env()}
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            try:
                result=subprocess.run([self.gui_tools.get("python") or sys.executable,str(helper),"windows",*([str(pid)] if P.IS_WIN else [])],
                    env=env,stdin=subprocess.DEVNULL,capture_output=True,creationflags=P.NO_WINDOW_FLAGS,
                    timeout=max(0.01,deadline-time.monotonic()))
                for row in json.loads(result.stdout)["windows"]:
                    if row.get("pid")==pid:return row["id"]
            except (OSError,KeyError,ValueError,subprocess.SubprocessError):break
            time.sleep(min(0.2,max(0,deadline-time.monotonic())))
        return None

    def _launch(self,app):
        import shutil
        def failure(reason,code=1):
            return {"exit_code":code,"output":"","stderr":reason,"truncated":False}
        if not self._authorized():return failure("IDC_STOPPED")
        if P.IS_WIN:
            import idc_desktop_win as win
            r=subprocess.run([self.agent,"desktop","guard"],env=self.desktop_env,
                capture_output=True,creationflags=P.NO_WINDOW_FLAGS,timeout=6)
            if r.returncode:return failure("IDC_PAUSED" if r.returncode==3 else "IDC_GUARD_FAILED",75 if r.returncode==3 else 1)
            if app.startswith(("\\\\","//")) or ":" in app[2:]:return failure("IDC_LOCAL_PROGRAM_REQUIRED")
        else:
            paused=self._guard()
            if paused:return paused
        if os.path.dirname(app) and not os.path.isabs(app):return failure("IDC_ABSOLUTE_PATH_REQUIRED")
        search=os.environ.get("PATH",os.defpath)
        if not P.IS_WIN:search=str(Path.home()/".local/bin")+":"+search
        search=os.pathsep.join(p for p in search.split(os.pathsep) if os.path.isabs(p))
        # Resolve names only against absolute PATH entries. In particular, never
        # let Windows insert the service working directory ahead of PATH.
        if P.IS_WIN and not os.path.dirname(app):
            name=app if app.lower().endswith(".exe") else app+".exe"
            exe=next((os.path.join(d,name) for d in search.split(os.pathsep)
                      if d and os.path.isfile(os.path.join(d,name))),None)
        else:exe=shutil.which(app,path=search)
        if not exe or (P.IS_WIN and (not os.path.splitdrive(exe)[0] or not exe.lower().endswith(".exe"))):return failure("IDC_PROGRAM_NOT_FOUND")
        try:
            if P.IS_WIN:proc=win.LaunchJob(exe,self.desktop_env)
            else:
                proc=subprocess.Popen(["/usr/bin/setpriv","--no-new-privs","--",exe],
                    stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                    start_new_session=True,cwd=Path.home(),env={**os.environ,**self._gui_env()})
        except OSError:return failure("IDC_LAUNCH_FAILED")
        with self.apps_lock:
            self.apps[proc.pid]=proc
            if self.monitor is None or not self.monitor.is_alive():
                self.monitor=threading.Thread(target=self._watch_apps,daemon=True)
                self.monitor.start()
        window=self._find_window(proc.pid)
        if not self._authorized():return failure("IDC_STOPPED")
        return {"pid":proc.pid,"window":window}

    def _desktop_input(self,args):
        paused=self._guard()
        if paused:return paused
        import shlex
        q=shlex.quote;a=args["action"]
        helper=self.gui_tools.get("uinput") or str(Path(__file__).resolve().with_name("idc_uinput.py"))
        py=q(self.gui_tools.get("python") or sys.executable)
        if a=="text":
            # C421: the owner's clipboard comes back after the paste; the typed text does not stay in it.
            clip=self._gui()+q(self._tool_path("qdbus"))+" org.kde.klipper /klipper org.kde.klipper.klipper."
            cmd=("old=$("+clip+"getClipboardContents); "+clip+"setClipboardContents "+q(args["text"])+" >/dev/null && "+py+" "+q(helper)+" keys ctrl+v; r=$?; sleep 0.3; "
                 "if [ -n \"$old\" ]; then "+clip+"setClipboardContents \"$old\"; else "+clip+"clearClipboardContents; fi >/dev/null; exit $r")
            return self._run(cmd,False,6000)
        if a=="keys":
            return self._run(py+" "+q(helper)+" keys "+q(args["keys"]),False,6000)
        if self.screen is None:return {"exit_code":64,"output":"","stderr":"IDC_NEED_SCREENSHOT: take idc_screen_screenshot first (coordinates are image pixels)","truncated":False}
        _,_,w,h=self.screen
        n=lambda v,size:str(min(32767,max(0,round(v*32767/max(1,size-1)))))
        X,Y=n(args["x"],w),n(args["y"],h)
        verb={"move":"move","click":"click","double_click":"double","right_click":"click","scroll":"scroll","drag":"drag"}[a]
        extra=" right" if a=="right_click" else " "+str(args["amount"]) if a=="scroll" else " "+n(args["x2"],w)+" "+n(args["y2"],h) if a=="drag" else ""
        return self._run(py+" "+q(helper)+" "+verb+" "+X+" "+Y+extra,False,6000)
    def _desktop(self,op,args):
        """Stage C via the session D-Bus (scripts/idc_desktop.py); window geometry mapped to screenshot pixels."""
        import shlex
        q=shlex.quote
        if op in ("idc_window_activate","idc_clipboard_get","idc_clipboard_set","idc_a11y_act"):
            paused=self._guard()
            if paused:return paused
        helper=self.gui_tools.get("desktop") or str(Path(__file__).resolve().with_name("idc_desktop.py"))
        py=q(self.gui_tools.get("python") or sys.executable)+" "+q(helper)
        cmd={"idc_window_list":py+" windows","idc_clipboard_get":py+" clip-get",
             "idc_window_activate":py+" activate "+q(args.get("window_id","")),
             "idc_clipboard_set":"printf %s "+q(args.get("text",""))+" | "+py+" clip-set",
             "idc_a11y_tree":py+" a11y-tree"+(" "+q(args["app"]) if args.get("app") else "")+" 2>/dev/null",
             "idc_a11y_act":"printf %s "+q(args.get("text",""))+" | "+py+" a11y-act "+q(args.get("app",""))+" "+q(args.get("path",""))+" "+q(args.get("action",""))+(" "+q(args["name"]) if "name" in args else "")}[op]
        value=self._run(self._gui()+"sh -c "+q(cmd),False,10000)
        if op=="idc_window_list" and value.get("exit_code")==0 and self.screen:
            try:
                d=json.loads(value["output"]);lw=(d.get("screen") or {}).get("logical_width");lh=(d.get("screen") or {}).get("logical_height")
                _,_,w,h=self.screen
                if lw and lh:
                    for win in d["windows"]:
                        win["image_rect"]=[round(win["x"]*w/lw),round(win["y"]*h/lh),round(win["width"]*w/lw),round(win["height"]*h/lh)]
                value=dict(value,output=json.dumps(d,ensure_ascii=False,separators=(",",":")))
            except (ValueError,KeyError,TypeError):pass
        return value
    def _win_helper(self):
        """Windows desktop helper (scripts/idc_desktop_win.py): the agent does the capture and the input,
        PowerShell/.NET does the windows and the clipboard. No extra packages, no admin."""
        return self.gui_tools.get("desktop_win") or str(Path(__file__).resolve().with_name("idc_desktop_win.py"))
    def _win_cmd(self,*args):
        """Command line for the helper under cmd.exe: list2cmdline quoting, never shlex.
        The path of the agent goes to the helper: the capture and the input are done by the agent."""
        py=self.gui_tools.get("python") or sys.executable
        return subprocess.list2cmdline([py,self._win_helper(),"--agent",self.agent,*[str(a) for a in args]])
    def _win_file(self,suffix,data):
        """Private file for a payload that must not travel through the command line (prompt, text)."""
        import uuid
        folder=self.data/"win";folder.mkdir(mode=0o700,exist_ok=True)
        path=folder/(uuid.uuid4().hex+"."+suffix)
        path.write_text(data,encoding="utf-8")
        return path
    def _win_check(self,value):
        """A pause (exit 75) of the helper is a refusal, exactly like the Linux guard.

        Exit 4: Windows dropped the synthetic input. The reason (the diagnostics of the agent)
        must reach the AI: the stderr of the helper carries it.
        """
        if value.get("exit_code")==75 and (value.get("stderr") or "").startswith("IDC_PAUSED"):
            return {"exit_code":75,"output":"","stderr":value["stderr"].strip()[:300],"truncated":False}
        if value.get("exit_code")==4:
            return {"exit_code":4,"output":"","stderr":(value.get("stderr") or "IDC_INPUT_DROPPED").strip()[:1800],"truncated":False}
        return value
    def _win_shot(self):
        """Screenshot of the Windows desktop: the agent captures the screen (GDI), the helper builds a PNG.
        The same _blob/meta result as on Linux."""
        import uuid
        shots=self.data/"shots";shots.mkdir(mode=0o700,exist_ok=True)
        out=shots/(uuid.uuid4().hex+".png")
        try:
            value=self._run(self._win_cmd("shot",str(out)),False,30000)
            if value.get("exit_code")!=0:
                return {"exit_code":value.get("exit_code") or 1,"output":"","stderr":("IDC_SCREENSHOT_FAILED: "+(value.get("stderr") or "").strip())[:500],"truncated":False}
            try:info=json.loads(value["output"])
            except ValueError:raise RuntimeError("desktop screenshot failed")
            raw=out.read_bytes()
            if not raw or len(raw)>WINDOWS_BLOB_LIMIT:raise RuntimeError("screenshot too large")
            self.screen=(info["original_width"],info["original_height"],info["width"],info["height"])
            self.win_origin=(info.get("origin_x",0),info.get("origin_y",0))
            return {"_blob":raw,"meta":{"mime":info["mime"],"width":info["width"],"height":info["height"]}}
        finally:
            out.unlink(missing_ok=True)
    def _win_input(self,args):
        """Mouse/keyboard on the Windows desktop. Coordinates are pixels of the last screenshot, as on Linux."""
        a=args["action"]
        if a=="keys":
            return self._win_check(self._run(self._win_cmd("input","keys",args["keys"]),False,30000))
        if a=="text":
            path=self._win_file("txt",args["text"])
            try:return self._win_check(self._run(self._win_cmd("input","text",str(path)),False,30000))
            finally:path.unlink(missing_ok=True)
        if self.screen is None:
            return {"exit_code":64,"output":"","stderr":"IDC_NEED_SCREENSHOT: take idc_screen_screenshot first (coordinates are image pixels)","truncated":False}
        ow,oh,w,h=self.screen;ox,oy=self.win_origin
        # Same convention as Linux: the first and the last pixel of the image are the first and the last pixel of the screen.
        sx=max(1,w-1);sy=max(1,h-1)
        X=ox+round(args["x"]*(ow-1)/sx);Y=oy+round(args["y"]*(oh-1)/sy)
        if a in ("move","click","double_click","right_click"):
            command=self._win_cmd("input",a,X,Y)
        elif a=="scroll":
            command=self._win_cmd("input","scroll",X,Y,args["amount"])
        else:
            command=self._win_cmd("input","drag",X,Y,ox+round(args["x2"]*(ow-1)/sx),oy+round(args["y2"]*(oh-1)/sy))
        return self._win_check(self._run(command,False,30000))
    def _win_desktop(self,op,args):
        """Windows windows and clipboard (PowerShell): the result format is the same as on Linux."""
        if op=="idc_window_list":
            value=self._run(self._win_cmd("windows"),False,20000)
            if value.get("exit_code")==0 and self.screen:
                try:
                    d=json.loads(value["output"]);ow,oh,w,h=self.screen;ox,oy=self.win_origin
                    for win in d.get("windows",[]):
                        win["image_rect"]=[round((win["x"]-ox)*w/max(1,ow)),round((win["y"]-oy)*h/max(1,oh)),round(win["width"]*w/max(1,ow)),round(win["height"]*h/max(1,oh))]
                    value=dict(value,output=json.dumps(d,ensure_ascii=False,separators=(",",":")))
                except (ValueError,KeyError,TypeError):pass
            return value
        if op=="idc_window_activate":
            return self._win_check(self._run(self._win_cmd("activate",args["window_id"]),False,20000))
        if op=="idc_clipboard_get":
            return self._run(self._win_cmd("clip-get"),False,20000)
        path=self._win_file("txt",args["text"])
        try:return self._win_check(self._run(self._win_cmd("clip-set",str(path)),False,20000))
        finally:path.unlink(missing_ok=True)
    def _win_agent_start(self,args):
        """Windows: the coding agent runs as a background task in the task folder; the prompt never touches the command line."""
        base=self.root.resolve()
        cwd=(base/args["workdir"]).resolve() if "workdir" in args else base
        if cwd!=base and base not in cwd.parents:raise PermissionError("workdir outside the workspace")
        if not cwd.is_dir():raise FileNotFoundError("workdir not found")
        run_cwd=self.root/args["workdir"] if "workdir" in args else self.root
        cfg=self._win_file("json",json.dumps({"agent":args["agent"],"prompt":args["prompt"],"mode":args.get("mode","read"),"resume":bool(args.get("resume")),"cwd":str(cwd)}))
        return self._run(self._win_cmd("agent",str(cfg)),True,cwd=str(run_cwd))
    def _desktop_win(self,op,args):
        """Stage C on Windows: the agent does the capture and the input, PowerShell/.NET the windows and
        the clipboard. The same result format as the Linux path."""
        if op=="idc_screen_screenshot":return self._win_shot()
        if op=="idc_screen_input":return self._win_input(args)
        if op=="idc_agent_start":return self._win_agent_start(args)
        if op in ("idc_a11y_tree","idc_a11y_act"):return {"error":True}
        return self._win_desktop(op,args)
    def _agent_start(self,args):
        """AI coding agent under its own login/approval policy, in the background (follow with process ops).
        stdin is closed: non-interactive agents (codex exec) otherwise wait for more input forever (C165)."""
        import shlex
        q=shlex.quote;edit=args.get("mode","read")=="edit"
        base=self.root.resolve()
        cwd=(base/args["workdir"]).resolve() if "workdir" in args else base
        if cwd!=base and base not in cwd.parents:raise PermissionError("workdir outside the workspace")
        if not cwd.is_dir():raise FileNotFoundError("workdir not found")
        extra=self.gui_tools.get("agent_bin_dir")
        find='PATH="'+(extra+":" if extra else "")+'$HOME/.local/bin:$PATH"; '
        if args["agent"]=="codex":
            cmd=find+"exec codex exec --skip-git-repo-check -s "+("workspace-write" if edit else "read-only")+" -C "+q(str(cwd))+(" resume --last" if args.get("resume") else "")+" "+q(args["prompt"]) +" </dev/null"
        else:
            cmd=find+"cd "+q(str(cwd))+" && exec claude -p "+q(args["prompt"])+" --permission-mode "+("acceptEdits" if edit else "plan")+(" --continue" if args.get("resume") else "") +" </dev/null"
        return self._run(cmd,True)
    def _build(self,args):
        import shlex
        if not self.gradle or not self.java_home:raise RuntimeError("gradle not configured")
        project=Path(self._inside(args["project"],parent_only=True))
        root=self.root.resolve(strict=True);real=project.resolve(strict=True)
        if root not in real.parents or not real.is_dir() or not any((real/n).is_file() for n in ("settings.gradle","settings.gradle.kts")):
            raise PermissionError("gradle project inside workspace required")
        q=shlex.quote
        command="cd "+q(str(real))+" && JAVA_HOME="+q(self.java_home)+" "+q(self.gradle)+" --offline --console=plain "+q(args["task"])
        return self._run(command,True)
    def _display(self,dev):
        if dev not in self.sizes:
            out=self._run(dev+" shell 'wm size'",False)["output"]
            sizes=re.findall(r"(\d+)x(\d+)",out)
            if not sizes:raise RuntimeError("display size unknown")
            self.sizes[dev]=tuple(int(v) for v in sizes[-1])
        return self.sizes[dev]
    def _input(self,dev,args):
        import shlex
        q=shlex.quote
        if args["action"] in ("tap","swipe"):
            w,_=self._display(dev);f=w/min(720,w)
            s=lambda v:str(round(args[v]*f))
            rc="input tap "+s("x")+" "+s("y") if args["action"]=="tap" else "input swipe "+" ".join(s(k) for k in ("x","y","x2","y2"))+" "+str(args["duration_ms"])
        elif args["action"]=="text":
            rc="input text "+q(args["text"].replace(" ","%s"))
        else:
            rc="input keyevent KEYCODE_"+args["key"]
        return self._run(dev+" shell "+q(rc),False)
    def _adb(self,op,args):
        import shlex
        if self.adb is None:raise RuntimeError("adb not configured")
        q=shlex.quote;base=q(self.adb)
        if op=="idc_adb_devices":
            # One phone reachable both as ip:port and as its mDNS name is listed once (same hardware serial; ip:port preferred).
            value=self._run(base+" devices -l; "+base+" devices | awk 'NR>1 && $2==\"device\" {print $1}' | while read s; do echo \"HW $s $("+base+" -s \"$s\" shell getprop ro.serialno 2>/dev/null </dev/null)\"; done",False,8000)
            hw={};devices=[]
            for line in value["output"].splitlines():
                parts=line.split()
                if len(parts)==3 and parts[0]=="HW" and SERIAL.fullmatch(parts[1]):hw[parts[1]]=parts[2]
            seen={}
            for line in value["output"].splitlines()[1:]:
                parts=line.split()
                if len(parts)<2 or parts[0]=="HW" or not SERIAL.fullmatch(parts[0]):continue
                key=hw.get(parts[0])
                if key:
                    if key in seen:
                        if ":" in parts[0] and ":" not in seen[key]["serial"]:seen[key]["serial"]=parts[0]
                        continue
                model=next((p[6:] for p in parts[2:] if p.startswith("model:")),None)
                entry={"serial":parts[0],"state":parts[1] if re.fullmatch(r"[a-z-]{1,24}",parts[1]) else "unknown","model":model if model and re.fullmatch(r"[A-Za-z0-9._-]{1,64}",model) else None}
                if key:seen[key]=entry
                devices.append(entry)
            # After Wireless debugging is toggled the phone gets a new port; the dead old ip:port stays "offline". Hide it when the same IP is online.
            live={e["serial"].rsplit(":",1)[0] for e in devices if e["state"]=="device" and ":" in e["serial"]}
            devices=[e for e in devices if e["state"]=="device" or ":" not in e["serial"] or e["serial"].rsplit(":",1)[0] not in live]
            return {"devices":devices[:16]}
        if op=="idc_adb_screenshot":
            return self._screenshot(base+" -s "+q(args["serial"]))
        if op=="idc_adb_input":
            return self._input(base+" -s "+q(args["serial"]),args)
        if op=="idc_adb_awake":
            dev=base+" -s "+q(args["serial"])
            if args["on"]:
                if args["serial"] not in self.awake:
                    old=self._run(dev+" shell settings get system screen_off_timeout",False,6000)
                    m=re.fullmatch(r"\s*(\d{1,10})\s*",old["output"]) if old["exit_code"]==0 else None
                    if not m:raise RuntimeError("cannot read screen timeout")
                    self.awake[args["serial"]]=m.group(1)
                return self._run(dev+" shell 'input keyevent KEYCODE_WAKEUP; settings put system screen_off_timeout 2147483647'",False,6000)
            old=self.awake.pop(args["serial"],None)
            if old is None:return self._run("true",False)
            return self._run(dev+" shell settings put system screen_off_timeout "+q(old),False,6000)
        if op=="idc_adb_launch":
            return self._run(base+" -s "+q(args["serial"])+" shell monkey -p "+q(args["package"])+" -c android.intent.category.LAUNCHER 1",False,10000)
        if op=="idc_adb_logcat":
            rc="logcat -v time"
            if "package" in args:rc+=" --pid=$(pidof -s "+q(args["package"])+")"
            rc+=" *:"+args.get("level","V")
            return self._run(base+" -s "+q(args["serial"])+" shell "+q(rc),True)
        if op=="idc_adb_pair":
            return self._run(base+" pair "+q(args["address"])+" "+q(args["code"]),False,6000)
        if op=="idc_adb_connect":
            if "address" in args:
                return self._run(base+" connect "+q(args["address"]),False,6000)
            # Discover Wireless-debugging phones on the LAN (adb mDNS) and connect each, private addresses only.
            # First drop dead (offline) LAN transports left from an old port; skip phones already attached by their mDNS name
            # (otherwise the same phone appears twice: ip:port and the mDNS name).
            priv="(10\\.[0-9]+|172\\.(1[6-9]|2[0-9]|3[01])|192\\.168)\\.[0-9]+\\.[0-9]+:[0-9]+"
            script=(base+" devices | awk 'NR>1 && $2==\"offline\" {print $1}' | grep -E '^"+priv+"$' | "
                    "while read s; do "+base+" disconnect \"$s\"; done; "
                    +base+" mdns services 2>/dev/null | awk '/_adb-tls-connect/ {print $1, $NF}' | "
                    "grep -E ' "+priv+"$' | head -n 4 | "
                    "while read n a; do "+base+" devices | awk -v s=\"$n._adb-tls-connect._tcp\" '$1==s && $2==\"device\" {f=1} END {exit !f}' && continue; "
                    +base+" connect \"$a\"; done; "+base+" devices -l")
            return self._run(script,False,6000)
        dev=base+" -s "+q(args["serial"])
        if op=="idc_adb_shell":
            return self._run(dev+" shell "+q(args["command"]),args.get("background",False))
        if op=="idc_adb_push":
            return self._run(dev+" push "+q(self._inside(args["local"]))+" "+q(args["remote"]),True)
        if op=="idc_adb_pull":
            return self._run(dev+" pull "+q(args["remote"])+" "+q(self._inside(args["local"],parent_only=True)),True)
        return self._run(dev+" install -r "+q(self._inside(args["apk"])),True)
    def _tool(self,name,arguments):
        result=self._rpc("tools/call",{"name":name,"arguments":arguments},wait=8)
        if result.get("isError") or len(result.get("content",[]))!=1 or result["content"][0].get("type")!="text":
            raise RuntimeError("agent denied")
        return json.loads(result["content"][0]["text"])
    def __call__(self,op,args,approved_hash=None):
        if self.proc is None or self.proc.poll() is not None:raise RuntimeError("terminal agent stopped")
        args=session_args(op,args)
        if op==RUN_OP:
            if approved_hash is None or command_hash(args["command"])!=approved_hash:raise ValueError("command does not match approval")
            background=args.get("background",False)
            data=self._tool(RUN_OP,{"command":args["command"],"cwd":str(self.root),"shell":P.SHELL,"timeout_ms":2500,"background":background})
            if not isinstance(data,dict) or not SESSION_ID.fullmatch(str(data.get("session_id"))) or type(data.get("running")) is not bool or (data["exit_code"] is not None and type(data["exit_code"]) is not int):
                raise RuntimeError("terminal result invalid")
            if not background and data["running"]:
                # Foreground keeps the one-shot contract: never leave a hidden runaway.
                self._tool("idc_kill",{"session_id":data["session_id"],"grace_ms":500})
                raise RuntimeError("terminal result not final")
            out,err=(data[k].encode("utf-8") for k in ("output","stderr"))
            value={"exit_code":data["exit_code"],"output":out[:2048].decode("utf-8","ignore"),"stderr":err[:2048].decode("utf-8","ignore"),"truncated":data["truncated"] or len(out)>2048 or len(err)>2048}
            if background:value={"session_id":data["session_id"],"running":data["running"],**value}
            return _bounded(value,("output","stderr"))
        if op=="idc_process_output":
            data=self._tool(op,{"session_id":args["session_id"],"stream":args["stream"],"offset":args["offset_bytes"],"max_bytes":1024})
            raw=data["data"].encode("utf-8")
            value={"data":raw[:2048].decode("utf-8","ignore"),"next_offset":data["next_offset"],"dropped":data.get("dropped_from") is not None,"running":data["running"],"exit_code":data["exit_code"],"truncated":False}
            if type(value["next_offset"]) is not int or value["next_offset"]<args["offset_bytes"] and not value["dropped"] or type(value["running"]) is not bool:
                raise RuntimeError("output result invalid")
            value=_bounded(value,("data",))
            if value["truncated"]:
                # Shortened page: the client resumes from the bytes actually returned.
                value["next_offset"]=(data["dropped_to"] if value["dropped"] and isinstance(data.get("dropped_to"),int) else args["offset_bytes"])+len(value["data"].encode("utf-8"))
            return value
        if op in ADB_OPS:
            return self._adb(op,args)
        if op=="idc_android_build":
            return self._build(args)
        if op in ("idc_screen_batch","idc_app_launch"):
            generation=self._stop_generation()
            if self.generation is not None and generation!=self.generation:self._close_apps()
            self.generation=generation
            self._intent(op)
            return self._batch(args) if op=="idc_screen_batch" else self._launch(args["app"])
        if P.IS_WIN and op in ("idc_screen_screenshot","idc_screen_input","idc_window_list","idc_window_activate","idc_clipboard_get","idc_clipboard_set","idc_a11y_tree","idc_a11y_act","idc_agent_start"):
            # Windows: PowerShell/.NET helpers (scripts/idc_desktop_win.py), same result format as Linux.
            return self._desktop_win(op,args)
        if op in ("idc_window_list","idc_window_activate","idc_clipboard_get","idc_clipboard_set","idc_a11y_tree","idc_a11y_act"):
            return self._desktop(op,args)
        if op=="idc_agent_list" and P.IS_WIN:
            probe=str(Path(__file__).resolve().with_name("idc_health_probe_win.py"))
            return self._run(subprocess.list2cmdline([sys.executable,probe,"agents"]),False,15000)
        if op=="idc_system_health" and P.IS_WIN:
            probe=str(Path(__file__).resolve().with_name("idc_health_probe_win.py"))
            return self._run(subprocess.list2cmdline([sys.executable,probe]),False,15000)
        if op=="idc_agent_list":
            import shlex
            extra=self.gui_tools.get("agent_bin_dir")
            return self._run("(PATH="+(shlex.quote(extra+":") if extra else "")+"\"$HOME/.local/bin:$PATH\"; for a in codex claude; do p=$(command -v $a) && echo \"$a $($p --version 2>/dev/null | head -n1)\"; done); true",False,15000)
        if op=="idc_agent_start":
            return self._agent_start(args)
        if op=="idc_system_health":
            import shlex
            probe=self.gui_tools.get("health") or str(Path(__file__).resolve().with_name("idc_health_probe.py"))
            return self._run(shlex.quote(self.gui_tools.get("python") or sys.executable)+" "+shlex.quote(probe),False,15000)
        if op=="idc_screen_screenshot":
            return self._desktop_shot()
        if op=="idc_screen_input":
            return self._desktop_input(args)
        if op in FILE_SESSION_OPS:
            path=lambda key:str(self.root/args[key])
            if op=="idc_file_read":
                data=self._tool("idc_read_file",{"path":path("path"),"encoding":"base64","offset_bytes":args["offset_bytes"],"max_bytes":1024})
                raw=base64.b64decode(data["data"],validate=True)
                if type(data.get("total_bytes")) is not int or data.get("next_offset")!=args["offset_bytes"]+len(raw) or len(raw)>1024:raise RuntimeError("file page invalid")
                return {"data":data["data"],"next_offset":data["next_offset"],"total_bytes":data["total_bytes"]}
            if op=="idc_file_info":
                data=self._tool(op,{"path":path("path")})
                return {k:data.get(k) for k in ("size","is_dir","is_file","is_symlink","modified_unix","readonly")}
            if op=="idc_write_file":
                data=self._tool(op,{"path":path("path"),"content":args["content"],"create_dirs":args["create_dirs"]})
                return {"bytes_written":data["bytes_written"],"sha256":data["sha256"]}
            if op=="idc_edit_file":
                data=self._tool(op,{"path":path("path"),"old_string":args["old_string"],"new_string":args["new_string"],"expected_replacements":args["expected_replacements"]})
                return {"replacements":data["replacements"],"bytes_written":data["bytes_written"],"sha256":data["sha256"]}
            self._tool(op,{"from":path("from"),"to":path("to"),"overwrite":args["overwrite"]})
            return {"moved":True}
        if op=="idc_process_input":
            data=self._tool(op,{"session_id":args["session_id"],"data":args["data"],"add_newline":args["add_newline"]})
            if type(data.get("bytes_written")) is not int:raise RuntimeError("input result invalid")
            return {"bytes_written":data["bytes_written"]}
        data=self._tool("idc_kill",{"session_id":args["session_id"],"grace_ms":2000})
        return {"stopped":data.get("stopped") is True,"exit_code":data.get("exit_code") if type(data.get("exit_code")) is int else None}
