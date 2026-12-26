#!/usr/bin/env python3
"""Kassentra IDC device service (release mode). Ordinary user, no root, no inbound ports.

Waits for an owner-signed work shift (1/8/12 h, set on the private owner page), serves
terminal-session tasks through ONE persistent Rust agent for that shift, and closes the
agent (killing background sessions) when the shift is revoked or expires. Then waits again.
"""
import argparse,hashlib,os,re,stat,sys,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from sites_device_pairing import load
from sites_owner_enrollment import verify_parent
from sites_linux_info import TerminalAgent,SESSION_OPS,RUN_OP,WORKSPACE_ROOT,DEFAULT_ADB
import glob
import idc_platform as P
from sites_queue_bridge import Bridge,Outbox
from sites_queue_transport import HTTPSQueue,FatalTransport,RetryableTransport

def now_ms():return int(time.time()*1000)

def private_dir(path):
    path.mkdir(mode=0o700,parents=True,exist_ok=True)
    if not P.is_private(path.lstat()):
        raise PermissionError("private directory required: "+str(path))
    return path

def run_shift(remote,until,agent,workspace,state_root,scope_seed,emit,*,clock=now_ms,sleep=time.sleep,adb=None,tooling=None):
    """Serve one signed shift. Returns 'closed' on revoke/expiry; raises other fatal errors."""
    epoch=getattr(remote,"shift_id",until)
    if type(epoch) is not int:epoch=until
    scope=hashlib.sha256(("kassentra-idc-shift-v1:"+scope_seed+":"+str(epoch)).encode()).hexdigest()
    data=private_dir(state_root/("terminal-"+str(epoch)))
    with Outbox(private_dir(state_root/("outbox-"+str(epoch))),scope) as outbox, \
         TerminalAgent(agent,workspace_root=workspace,terminal_data=data,adb=adb,**(tooling or {})) as terminal:
        # A pinned grant probe does not claim work or wait for the next shift.
        def refresh():
            nonlocal until
            end=remote.grant()
            if type(end) is not int or getattr(remote,"shift_id",end)!=epoch:return False
            until=end
            return clock()<until
        terminal.active=refresh
        bridge=Bridge(remote,terminal,outbox=outbox,allowed_ops={RUN_OP}|SESSION_OPS,terminal_command=True,terminal_session=True)
        delay=1
        while True:
            try:
                # Recheck at the boundary in case a poll timed out during extension.
                if clock()>=until and not refresh():break
                state=bridge.step()
                end=getattr(remote,"grant_until",None)
                if type(end) is int:until=end
            except RetryableTransport as exc:
                if clock()>=until:break
                emit("RETRY "+str(exc));sleep(min(delay,max(0,(until-clock())/1000)));delay=min(delay*2,8);continue
            except FatalTransport as exc:
                # Worker JSON 401/403: shift revoked or closed. Anything else is fatal.
                if str(exc) in ("HTTP 401","HTTP 403"):return "closed"
                raise
            delay=1
            if state!="idle":emit("TASK "+state)
            elif not getattr(remote,"poll_waited",False):sleep(min(1,max(0,(until-clock())/1000)))
    return "closed"

def serve(grant,remote_for,agent,workspace,state_root,scope_seed,emit,*,stop=lambda:False,clock=now_ms,sleep=time.sleep,adb=None,tooling=None):
    waiting=False
    while not stop():
        try:
            until=grant()
        except RetryableTransport as exc:
            emit("RETRY "+str(exc));sleep(5);continue
        if until is None or until<=clock():
            if not waiting:emit("WAIT_OWNER_GRANT");waiting=True
            sleep(3);continue
        waiting=False
        emit("SHIFT_ACTIVE "+str(until))
        run_shift(remote_for(until),until,agent,workspace,state_root,scope_seed,emit,clock=clock,sleep=sleep,adb=adb,tooling=tooling)
        emit("SHIFT_CLOSED")

def find_tooling(home):
    """Host Gradle/JDK already used by the project (offline caches under ~/.gradle)."""
    import re
    def version(path):
        m=re.search(r"gradle-(\d+)\.(\d+)(?:\.(\d+))?/bin/gradle$",path)
        return tuple(int(x or 0) for x in m.groups()) if m else (0,)
    gradles=sorted(glob.glob(str(home/".gradle/wrapper/dists/gradle-*-bin/*/gradle-*/bin/gradle")),key=version)
    # Android Gradle Plugin 8.x requires Gradle 8: prefer the newest 8.x, else the newest available.
    eight=[g for g in gradles if version(g)[0]==8]
    jdks=[d for pat in ("*21*","*17*") for d in sorted(glob.glob(str(home/".gradle/jdks"/pat))) if Path(d,"bin","java").is_file()]
    return {"user_env":True,"gradle":(eight or gradles or [None])[-1],"java_home":jdks[0] if jdks else None}

def server_origins(value,home):
    """IDC servers to serve at once: --server, else one https origin per line of
    ~/.config/kassentra-idc/server (e.g. the own server and Cloudflare). C396: no built-in server."""
    if value is None:
        f=P.app_dirs(home)[0]/"server"
        if not f.exists():raise SystemExit("no IDC server set: run Kassentra IDC Setup or write your server address to "+str(f))
        value=f.read_text()
    out=[]
    for line in value.split():
        if not re.fullmatch(r"https://[a-z0-9.-]{1,253}(:[0-9]{1,5})?",line):raise ValueError("invalid server origin")
        if line not in out:out.append(line)
    if not 1<=len(out)<=4:raise ValueError("1..4 servers")
    return out

def serve_forever(origin,run,emit,sleep=time.sleep):
    """One server's loop; a server that refuses the device (not paired yet) or is down only pauses itself."""
    while True:
        try:run()
        except FatalTransport as exc:emit("SERVER_REFUSED "+str(exc));sleep(60)
        except Exception as exc:emit("SERVER_ERROR "+type(exc).__name__);sleep(30)

def read_token(path):
    info=path.lstat()
    if not P.is_private(info,stat.S_ISREG):
        raise PermissionError("token file must be a private regular file (0600)")
    token=path.read_text().strip()
    if not 20<=len(token)<=8192:raise ValueError("invalid service token")
    return token

def store_token(path):
    private_dir(path.parent)
    token=sys.stdin.readline(8193).strip()
    if not 20<=len(token)<=8192:raise ValueError("invalid service token")
    tmp=path.with_name(path.name+".tmp")
    fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|P.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"w") as f:f.write(token+"\n");f.flush();os.fsync(f.fileno())
    os.replace(tmp,path)
    print("TOKEN_STORED",flush=True)

def main():
    home=Path.home()
    conf,state,lib=P.app_dirs(home)
    p=argparse.ArgumentParser(description=__doc__)
    # Device identity written by install.sh / sites_device_pairing.py (C146: the home server migrated here too).
    p.add_argument("--state",type=Path,default=conf/"identity.json")
    p.add_argument("--agent",default=str(P.agent_binary(lib)))
    p.add_argument("--workspace",type=Path,default=WORKSPACE_ROOT if WORKSPACE_ROOT.is_dir() else home/"idc-workspace")
    p.add_argument("--gradle",help="Gradle launcher for idc_android_build (default: newest 8.x under ~/.gradle)")
    p.add_argument("--java-home",help="JDK for idc_android_build (default: JDK 21/17 under ~/.gradle/jdks)")
    p.add_argument("--adb",default=DEFAULT_ADB if Path(DEFAULT_ADB).exists() else __import__("shutil").which("adb",path=str(home/"Android/Sdk/platform-tools")+":/usr/local/bin:/usr/bin:/bin"),help="adb binary for phone operations (used only in shifts with the phone option)")
    p.add_argument("--token-file",type=Path,default=conf/"service-token")
    p.add_argument("--state-dir",type=Path,default=state/"device")
    p.add_argument("--server",default=None,help="IDC server origin (default: ~/.config/kassentra-idc/server, else the legacy ChatGPT site)")
    p.add_argument("--store-token",action="store_true",help="Read the Sites service token from stdin into --token-file (0600) and exit")
    a=p.parse_args()
    os.umask(0o077)
    if a.store_token:return store_token(a.token_file)
    if not a.workspace.exists():a.workspace.mkdir(mode=0o700,parents=True)
    verify_parent(a.state)
    ident=load(a.state)
    origins=server_origins(a.server,home)
    def runner(origin,multi):
        # The site key is only needed by the legacy ChatGPT-hosted site; an IDC server authenticates devices itself.
        service=read_token(a.token_file) if a.token_file.exists() else ""
        state_root=private_dir(a.state_dir/hashlib.sha256(origin.encode()).hexdigest()[:12]) if multi else private_dir(a.state_dir)
        seed=origin+":"+ident["device_id"]+":"+hashlib.sha256(ident["credential"].encode()).hexdigest()
        discover=HTTPSQueue(origin,ident["credential"],service,device_id=ident["device_id"])
        remote_for=lambda until:HTTPSQueue(origin,ident["credential"],service,device_id=ident["device_id"],grant_until=until,shift_id=discover.shift_id)
        tag=("["+origin.split("//",1)[1]+"] ") if multi else ""
        emit=lambda s,tag=tag:print(tag+s,flush=True)
        return (lambda:serve(discover.grant,remote_for,a.agent,a.workspace,state_root,seed,emit,adb=a.adb,tooling={**find_tooling(home),**({'gradle':a.gradle} if a.gradle else {}),**({'java_home':a.java_home} if a.java_home else {})})),emit
    if len(origins)==1:
        run,_=runner(origins[0],False);run();return
    import threading
    threads=[]
    for o in origins:
        run,emit=runner(o,True)
        t=threading.Thread(target=serve_forever,args=(o,run,emit),daemon=True,name=o);t.start();threads.append(t)
    for t in threads:t.join()

if __name__=="__main__":
    try:main()
    except FatalTransport as exc:
        print("IDC_DEVICE_FATAL "+str(exc),file=sys.stderr);sys.exit(2)
    except Exception as exc:
        print("IDC_DEVICE_FAILED "+type(exc).__name__,file=sys.stderr);sys.exit(1)
