"""Owner-supervised isolated QA enrollment; no commands, jobs or real-file access."""
import argparse,http.client,json,os,stat,sys,time
from pathlib import Path
import idc_platform as P
from sites_device_pairing import prepare,load,payload
from sites_queue_transport import HTTPSQueue,FatalTransport,RetryableTransport
from sites_queue_bridge import POLL
HOST=""  # C396: legacy hosted-site enrollment; no built-in host
ORIGIN="https://"+HOST
def verify_parent(path):
    s=path.parent.lstat()
    if not P.is_private(s):
        raise PermissionError("private state directory required")
def request(state,service):
    c=http.client.HTTPSConnection(HOST,timeout=10)
    try:
        c.request("POST","/owner-enroll/request",json.dumps(payload(state)),{"OAI-Sites-Authorization":"Bearer "+service,"Content-Type":"application/json"})
        r=c.getresponse();data=r.read(4097)
        if len(data)>4096 or r.status!=202 or json.loads(data)!={"pending":True}:raise RuntimeError("request denied")
    finally:c.close()
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("prepare","request","contact"))
    p.add_argument("state",type=Path)
    p.add_argument("--duration",type=int,default=60)
    a=p.parse_args();os.umask(0o077);verify_parent(a.state)
    if a.action=="prepare":
        prepare(a.state);print(json.dumps(payload(load(a.state))),flush=True);return
    s=load(a.state);print("SERVICE_INPUT_READY",flush=True)
    service=sys.stdin.readline(8193).strip()
    if not 20<=len(service)<=8192:raise ValueError("service")
    if a.action=="request":
        request(s,service);print("OWNER_ENROLL_PENDING",flush=True);return
    if not 1<=a.duration<=600:raise ValueError("duration")
    q=HTTPSQueue(ORIGIN,s["credential"],service,device_id=s["device_id"])
    end=time.monotonic()+a.duration
    while time.monotonic()<end:
        try:
            if q(POLL,{})!={"job":None}:raise RuntimeError("unexpected job")
            print("CONTACT_OK",flush=True)
        except FatalTransport:
            print("CONTACT_DENIED",flush=True);raise
        except RetryableTransport:
            print("CONTACT_RETRY",flush=True)
        time.sleep(min(5,max(0,end-time.monotonic())))
    print("CONTACT_STOPPED",flush=True)
if __name__=="__main__":
    try:main()
    except Exception as exc:
        print("OWNER_ENROLL_FAILED "+type(exc).__name__,file=sys.stderr)
        sys.exit(1)
