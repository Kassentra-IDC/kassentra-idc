"""Bounded, explicitly authorized Linux diagnostics pilot. No service installation."""
import argparse
import hashlib
import os
import stat
from pathlib import Path
import sys
import time
from sites_device_pairing import load
from sites_owner_enrollment import ORIGIN,verify_parent
from sites_linux_info import LinuxInfo,TerminalAgent,SESSION_OPS,OP,OPS,WORKSPACE_OP,WORKSPACE_ROOT,FILE_OP,RUN_OP
from sites_queue_bridge import Bridge,Outbox
from sites_queue_transport import HTTPSQueue,drive,FatalTransport,RetryableTransport

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--state",type=Path,required=True)
    p.add_argument("--agent",required=True)
    p.add_argument("--until",type=int,required=True,help="Approved capability deadline, Unix milliseconds")
    p.add_argument("--duration",type=int,default=60)
    mode=p.add_mutually_exclusive_group()
    mode.add_argument("--workspace-read",action="store_true",help="Allow only explicitly approved project document pages and root listing")
    mode.add_argument("--workspace-list",action="store_true",help="Allow only explicitly approved nonrecursive project root listing")
    mode.add_argument("--terminal-command",action="store_true",help="Allow exactly one separately owner-approved command hash")
    mode.add_argument("--terminal-session",action="store_true",help="Allow commands during an owner-approved time-bounded session; each task hash-verified")
    mode.add_argument("--terminal-status",action="store_true",help="Allow only separately owner-approved fixed git status")
    mode.add_argument("--diagnostics",action="store_true",help="Allow only the explicitly approved additional process diagnostics")
    p.add_argument("--await-grant",action="store_true",help="Wait for signed owner approval before any successful poll")
    a=p.parse_args()
    # Session and one-use command share per-task exact hash verification in Bridge and Rust.
    exact=a.terminal_command or a.terminal_session
    os.umask(0o077)
    verify_parent(a.state)
    remaining=(a.until-int(time.time()*1000))/1000
    if not 1<=a.duration<=3600 or not 0<remaining<=3600:
        raise ValueError("invalid pilot limits")
    state=load(a.state)
    print("SERVICE_INPUT_READY",flush=True)
    service=sys.stdin.readline(8193).strip()
    if not 20<=len(service)<=8192:
        raise ValueError("invalid service")
    # Scope independent from old contact/fixture outboxes, bound to exact grant.
    scope=hashlib.sha256(("kassentra-linux-read-v1:"+ORIGIN+":"+state["device_id"]+":"+state["credential"]+":"+str(a.until)).encode()).hexdigest()
    q=HTTPSQueue(ORIGIN,state["credential"],service,device_id=state["device_id"],grant_until=a.until)
    def check():
        if int(time.time()*1000)>=a.until:
            raise FatalTransport("capability expired")
    session=None
    def operation(op,args=None,approval_hash=None):
        check()
        if a.terminal_session:
            # One persistent agent: background sessions survive transport reconnects
            # for the whole epoch and are killed when the runner stops.
            return session(op,args,approval_hash)
        if exact:
            if approval_hash is None:raise ValueError("terminal approval missing")
            with LinuxInfo(a.agent,workspace_root=WORKSPACE_ROOT,terminal_data=terminal_data,terminal_command_hash=approval_hash) as authorized:
                return authorized(op,args)
        return local(op,args)
    contacted=False
    def remote(path,body):
        nonlocal contacted
        reply=q(path,body)
        contacted=True
        return reply
    end=time.monotonic()+min(a.duration,max(0,(a.until-int(time.time()*1000))/1000))
    with Outbox(a.state.parent/("linux-read-"+str(a.until)),scope) as outbox:
        terminal_data=None
        if a.terminal_status or exact:
            # Rust Guard refuses a data/state directory nested inside a workspace root.
            # Keep the existing private outbox in place; put the durable audit outside it.
            terminal_parent=Path.home()/".local/state/kassentra-idc"
            terminal_parent.mkdir(mode=0o700,exist_ok=True)
            Outbox.private(terminal_parent.lstat(),stat.S_ISDIR)
            terminal_data=terminal_parent/("terminal-"+str(a.until))
            terminal_data.mkdir(mode=0o700,exist_ok=True)
        if a.terminal_session:
            session=TerminalAgent(a.agent,workspace_root=WORKSPACE_ROOT,terminal_data=terminal_data).__enter__()
            session.active=lambda: time.monotonic()<end and q.grant()==a.until and time.monotonic()<end
        try:
          with LinuxInfo(a.agent,workspace_root=WORKSPACE_ROOT if (a.workspace_list or a.workspace_read or a.terminal_status or exact) else None,workspace_read=a.workspace_read,terminal_data=terminal_data) as local:
            bridge=Bridge(remote,operation,outbox=outbox,allowed_ops=({RUN_OP}|SESSION_OPS if a.terminal_session else {RUN_OP}) if (a.terminal_status or exact) else {WORKSPACE_OP,FILE_OP} if a.workspace_read else {WORKSPACE_OP} if a.workspace_list else OPS if a.diagnostics else {OP},terminal_command=exact,terminal_session=a.terminal_session)
            if a.await_grant:
                print("WAIT_OWNER_GRANT",flush=True)
                while not contacted and time.monotonic()<end and int(time.time()*1000)<a.until:
                    try:
                        state=bridge.step()
                    except FatalTransport as exc:
                        if contacted or str(exc)!="HTTP 401":raise
                        time.sleep(min(1.5,max(0,end-time.monotonic())))
                    except RetryableTransport:
                        time.sleep(min(1.5,max(0,end-time.monotonic())))
                    else:
                        print("GRANT_ACTIVE",flush=True)
                        if state!="idle":print("REVERSE_QUEUE "+state,flush=True)
                if not contacted:
                    print("WINDOW_EXPIRED_WITHOUT_GRANT",flush=True)
                    return
            drive(bridge,min(max(0,end-time.monotonic()),max(0,(a.until-int(time.time()*1000))/1000)),lambda s:print(s,flush=True),check=check)
        finally:
            if session is not None:session.__exit__()
    print("LINUX_READ_STOPPED",flush=True)

if __name__=="__main__":
    try:main()
    except Exception as exc:
        print("LINUX_READ_FAILED "+type(exc).__name__,file=sys.stderr)
        sys.exit(1)
