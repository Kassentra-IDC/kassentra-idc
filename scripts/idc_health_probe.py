"""Read-only machine health snapshot for idc_system_health (Stage S1).

Runs as the ordinary device user through the IDC agent; prints one JSON object.
Only measurements are reported; what cannot be read without root is listed in "limits".
"""
import glob,json,os,platform,re,shutil,subprocess,time

def read(path,default=None):
    try:
        with open(path) as f:return f.read().strip()
    except OSError:return default

def run(argv,timeout=4):
    try:
        r=subprocess.run(argv,capture_output=True,text=True,timeout=timeout)
        return r.returncode,r.stdout,r.stderr
    except (OSError,subprocess.TimeoutExpired) as e:
        return None,"",type(e).__name__

out={"collected_at":int(time.time()),"limits":[]}
osr=dict(l.split("=",1) for l in (read("/etc/os-release","") or "").splitlines() if "=" in l)
up=float((read("/proc/uptime","0") or "0").split()[0])
out["os"]={"name":osr.get("PRETTY_NAME","").strip('"'),"kernel":platform.release(),"hostname":platform.node(),"uptime_hours":round(up/3600,1)}
cpu=read("/proc/cpuinfo","") or ""
models=re.findall(r"^model name\s*:\s*(.+)$",cpu,re.M)
load=(read("/proc/loadavg","0 0 0") or "0 0 0").split()[:3]
out["cpu"]={"model":models[0] if models else platform.machine(),"threads":os.cpu_count(),"load_1_5_15":[float(x) for x in load]}
mem={k:int(v.split()[0]) for k,v in (l.split(":",1) for l in (read("/proc/meminfo","") or "").splitlines() if ":" in l)}
if mem:
    out["memory"]={"total_gb":round(mem.get("MemTotal",0)/1048576,1),"available_gb":round(mem.get("MemAvailable",0)/1048576,1),
                   "swap_used_gb":round((mem.get("SwapTotal",0)-mem.get("SwapFree",0))/1048576,2)}

temps=[]
for hw in sorted(glob.glob("/sys/class/hwmon/hwmon*")):
    chip=read(hw+"/name","hwmon")
    for t in sorted(glob.glob(hw+"/temp*_input")):
        v=read(t)
        if not v or not v.lstrip("-").isdigit():continue
        base=t[:-6]
        temps.append({"sensor":chip,"label":read(base+"_label",os.path.basename(base)),"celsius":round(int(v)/1000,1),
                      **({"critical":round(int(read(base+"_crit"))/1000,1)} if (read(base+"_crit") or "").isdigit() else {})})
for tz in sorted(glob.glob("/sys/class/thermal/thermal_zone*")):
    v=read(tz+"/temp")
    if v and v.isdigit() and not temps:temps.append({"sensor":read(tz+"/type","zone"),"label":os.path.basename(tz),"celsius":round(int(v)/1000,1)})
out["temperatures"]=temps[:24]
if not temps:out["limits"].append("no temperature sensors visible to this user")
fans=[{"sensor":read(os.path.dirname(f)+"/name","hwmon"),"rpm":int(read(f))} for f in glob.glob("/sys/class/hwmon/hwmon*/fan*_input") if (read(f) or "").isdigit()]
if fans:out["fans"]=fans[:12]

disks=[]
rc,txt,_=run(["df","-PT","-x","tmpfs","-x","devtmpfs","-x","squashfs","-x","overlay","-x","efivarfs"])
for line in txt.splitlines()[1:]:
    p=line.split()
    if len(p)>=7 and p[0].startswith("/dev/"):
        total,used=int(p[2])*1024,int(p[3])*1024
        disks.append({"device":p[0],"fs":p[1],"mount":p[6],"size_gb":round(total/1e9,1),"used_pct":int(p[5].rstrip("%")) if p[5].rstrip("%").isdigit() else None})
out["filesystems"]=disks[:16]
blocks=[]
for b in sorted(glob.glob("/sys/block/*")):
    n=os.path.basename(b)
    if n.startswith(("loop","ram","zram","dm-")):continue
    blocks.append({"name":n,"model":read(b+"/device/model",""),"size_gb":round(int(read(b+"/size","0") or 0)*512/1e9,1),
                   "rotational":read(b+"/queue/rotational")=="1","state":read(b+"/device/state")})
out["block_devices"]=blocks
smart=shutil.which("smartctl")
if smart:
    for blk in blocks[:8]:
        rc,txt,err=run([smart,"-H","-j","/dev/"+blk["name"]])
        try:
            j=json.loads(txt);ok=j.get("smart_status",{}).get("passed")
            if ok is not None:blk["smart_passed"]=ok
            elif "Permission" in txt or "permission" in err or rc==2:raise ValueError
        except ValueError:
            if "smart needs root" not in out["limits"]:out["limits"].append("smart needs root")
else:out["limits"].append("smartctl not installed")

def failed(user):
    rc,txt,_=run(["systemctl"]+(["--user"] if user else [])+["--failed","--no-legend","--plain","--no-pager"])
    return [l.split()[0] for l in txt.splitlines() if l.strip()][:20] if rc is not None else None
out["failed_services"]={"system":failed(False),"user":failed(True)}
rc,txt,err=run(["journalctl","-p","3","-b","--no-pager","-o","short-iso","-n","15","-q"],6)
if rc==0:
    lines=[l[:200] for l in txt.splitlines() if l.strip()]
    out["journal_errors_this_boot"]=lines
    if not lines:out["limits"].append("journal: no errors visible (system journal may need the adm/systemd-journal group)")
else:out["limits"].append("journal not readable")

bats=[]
for ps in glob.glob("/sys/class/power_supply/*"):
    if read(ps+"/type")=="Battery":
        bats.append({"name":os.path.basename(ps),"capacity_pct":int(read(ps+"/capacity","0") or 0),"status":read(ps+"/status")})
if bats:out["batteries"]=bats
rc,txt,_=run(["lspci","-mm"]) if shutil.which("lspci") else (None,"",None)
gpus=[l.split('"')[5] for l in txt.splitlines() if re.search(r'"(VGA|3D|Display)',l) and len(l.split('"'))>5]
if gpus:out["gpus"]=gpus
print(json.dumps(out,ensure_ascii=False,separators=(",",":")))
