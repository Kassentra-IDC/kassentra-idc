"""KDE Plasma (Wayland/X11) desktop helpers for IDC Stage C, run in the user's graphical session.

  idc_desktop.py windows            -> JSON {"screen":{...},"windows":[...]} (KWin WindowsRunner + getWindowInfo)
  idc_desktop.py activate UUID      -> activates the window {uuid}
  idc_desktop.py clip-get           -> clipboard text (klipper)
  idc_desktop.py clip-set           -> sets clipboard from stdin (klipper)
  idc_desktop.py a11y-tree [APP]    -> JSON: apps, or the visible accessibility tree of APP (AT-SPI)
  idc_desktop.py a11y-act APP PATH press|focus|set_text [NAME]  -> acts on one element (set_text reads stdin)
Only the session D-Bus is used; no root, no extra packages (busctl from systemd).
"""
import json,os,re,subprocess,sys,warnings
warnings.filterwarnings("ignore",category=DeprecationWarning)
BUSCTL=os.environ.get("IDC_BUSCTL","busctl")
UUID=re.compile(r"\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}")

def call(*args,stdin=None):
    r=subprocess.run([BUSCTL,"--user","--json=short","call",*args],capture_output=True,text=True,timeout=8,input=stdin)
    if r.returncode!=0:raise RuntimeError((r.stderr or "busctl failed").strip()[:200])
    # Methods without a reply (Run, setClipboardContents) print nothing.
    return json.loads(r.stdout)["data"] if r.stdout.strip() else None

def single(data):
    return data[0] if isinstance(data,list) and len(data)==1 else data

def screen():
    try:
        r=subprocess.run(["kscreen-doctor","-j"],capture_output=True,text=True,timeout=8)
        outs=[o for o in json.loads(r.stdout).get("outputs",[]) if o.get("enabled")]
        o=outs[0];mode=next((m for m in o.get("modes",[]) if m.get("id")==o.get("currentModeId")),None)
        w,h=(mode or {}).get("size",{}).get("width"),(mode or {}).get("size",{}).get("height")
        s=float(o.get("scale",1) or 1)
        return {"outputs":len(outs),"physical_width":w,"physical_height":h,"scale":s,"logical_width":round(w/s) if w else None,"logical_height":round(h/s) if h else None}
    except Exception:
        return {"outputs":None}

def windows():
    matches=call("org.kde.KWin","/WindowsRunner","org.kde.krunner1","Match","s","")[0]
    seen,out=set(),[]
    for m in matches:
        u=UUID.search(m[0] or "")
        if not u or u.group(0) in seen:continue
        seen.add(u.group(0))
        info={k:v.get("data") for k,v in call("org.kde.KWin","/KWin","org.kde.KWin","getWindowInfo","s",u.group(0))[0].items()}
        if info.get("type") not in (0,None):continue          # normal windows only
        out.append({"pid":info.get("pid"),"id":u.group(0),"title":str(info.get("caption",m[1]))[:200],"app":str(info.get("resourceClass") or "")[:100],
                    "x":round(info.get("x",0)),"y":round(info.get("y",0)),"width":round(info.get("width",0)),"height":round(info.get("height",0)),
                    "minimized":bool(info.get("minimized")),"fullscreen":bool(info.get("fullscreen"))})
        if len(out)>=40:break
    return {"screen":screen(),"windows":out}

A11Y_MAX=400
KEEP_STATES=("focused","checked","selected","editable","expanded")
def a11y():
    """AT-SPI (python3-gi). Qt/KDE apps expose their tree only while the session flag is on; turn it on once."""
    try:
        if call("org.a11y.Bus","/org/a11y/bus","org.freedesktop.DBus.Properties","Get","ss","org.a11y.Status","IsEnabled")[0] in (False,{"type":"b","data":False}):
            call("org.a11y.Bus","/org/a11y/bus","org.freedesktop.DBus.Properties","Set","ssv","org.a11y.Status","IsEnabled","b","true")
            import time;time.sleep(1.5)
    except (RuntimeError,TypeError,IndexError):pass
    # libatspi prints a harmless dbind warning about a stale GTK bridge socket on first connect; keep it out of results.
    saved=os.dup(2);null=os.open(os.devnull,os.O_WRONLY);os.dup2(null,2)
    try:
        import gi
        gi.require_version("Atspi","2.0")
        from gi.repository import Atspi
        Atspi.get_desktop(0).get_child_count()
    finally:
        os.dup2(saved,2);os.close(saved);os.close(null)
    return Atspi
def a11y_app(At,name):
    d=At.get_desktop(0)
    for i in range(d.get_child_count()):
        a=d.get_child_at_index(i)
        if a is not None and a.get_name()==name:return a
    raise LookupError("no accessible application named "+name)
def a11y_node(At,o):
    ss=o.get_state_set();states=[x for x in KEEP_STATES if ss.contains(getattr(At.StateType,x.upper()))]
    if not ss.contains(At.StateType.ENABLED):states.append("disabled")
    n={"r":o.get_role_name(),"n":(o.get_name() or "")[:80]}
    if states:n["s"]=states
    try:
        ai=o.get_action_iface()
        acts=[ai.get_action_name(i) for i in range(ai.get_n_actions())] if ai else []
        if acts:n["a"]=acts[:6]
    except Exception:pass
    if "editable" in states or n["r"] in ("text","entry","password text","spin button"):
        try:
            if n["r"]!="password text":
                ti=o.get_text_iface()
                if ti:n["t"]=ti.get_text(0,min(ti.get_character_count(),200))
        except Exception:pass
    try:
        e=o.get_extents(At.CoordType.WINDOW)
        if e.width>0 and e.height>0:n["rect"]=[e.x,e.y,e.width,e.height]
    except Exception:pass
    return n
def a11y_tree(argv):
    At=a11y();d=At.get_desktop(0)
    if not argv:
        apps=[]
        for i in range(d.get_child_count()):
            a=d.get_child_at_index(i)
            if a is None or a.get_child_count()==0:continue
            wins=[(a.get_child_at_index(j).get_name() or "")[:80] for j in range(min(a.get_child_count(),10)) if a.get_child_at_index(j) is not None]
            apps.append({"app":a.get_name(),"windows":wins})
        return {"apps":apps,"coords":"none"}
    app=a11y_app(At,argv[0]);out=[];cut=[False]
    def walk(o,path,depth):
        if len(out)>=A11Y_MAX:cut[0]=True;return
        n=a11y_node(At,o);n["p"]=path;out.append(n)
        if depth>=30:return
        for i in range(min(o.get_child_count(),200)):
            c=o.get_child_at_index(i)
            if c is None:continue
            ss=c.get_state_set()
            if not ss.contains(At.StateType.SHOWING) and c.get_role_name() not in ("frame","window","dialog"):continue
            walk(c,path+"/"+str(i) if path else str(i),depth+1)
    for i in range(app.get_child_count()):
        c=app.get_child_at_index(i)
        if c is not None:walk(c,str(i),0)
    return {"app":argv[0],"nodes":out,"truncated":cut[0],"coords":"rect is relative to the window, not the screenshot; prefer idc_a11y_act"}
def a11y_act(argv):
    if len(argv) not in (3,4) or not re.fullmatch(r"\d{1,3}(/\d{1,3}){0,40}",argv[1]) or argv[2] not in ("press","focus","set_text"):raise ValueError("usage")
    At=a11y();o=a11y_app(At,argv[0])
    for i in argv[1].split("/"):
        o=o.get_child_at_index(int(i)) if o is not None and int(i)<o.get_child_count() else None
    if o is None:raise LookupError("element not found; read idc_a11y_tree again")
    if len(argv)==4 and (o.get_name() or "")!=argv[3]:raise LookupError("element changed (now "+repr((o.get_name() or "")[:80])+"); read idc_a11y_tree again")
    if argv[2]=="focus":
        ci=o.get_component_iface()
        if not ci or not ci.grab_focus():raise RuntimeError("element cannot take focus")
        return "OK"
    if argv[2]=="set_text":
        if o.get_role_name()=="password text" or o.get_role()==At.Role.PASSWORD_TEXT:
            raise RuntimeError("password field is read-only")
        t=sys.stdin.read()
        if len(t)>1000:raise ValueError("text too long")
        ei=o.get_editable_text_iface()
        if not ei or not ei.set_text_contents(t):raise RuntimeError("element is not editable text")
        return "OK"
    ai=o.get_action_iface();names=[ai.get_action_name(i) for i in range(ai.get_n_actions())] if ai else []
    if not names:raise RuntimeError("element has no action")
    pref=[i for i,x in enumerate(names) if x.lower() in ("press","click","activate","toggle","showmenu","jump")]
    if not ai.do_action(pref[0] if pref else 0):raise RuntimeError("action refused")
    return "OK "+names[pref[0] if pref else 0]
def main(argv):
    if argv[:1]==["a11y-tree"] and len(argv)<=2:print(json.dumps(a11y_tree(argv[1:]),ensure_ascii=False,separators=(",",":")));return
    if argv[:1]==["a11y-act"]:print(a11y_act(argv[1:]));return
    if argv==["windows"]:print(json.dumps(windows(),ensure_ascii=False,separators=(",",":")));return
    if len(argv)==2 and argv[0]=="activate" and UUID.fullmatch(argv[1]):
        call("org.kde.KWin","/WindowsRunner","org.kde.krunner1","Run","ss","0_"+argv[1],"");print("OK");return
    if argv==["clip-get"]:
        t=single(call("org.kde.klipper","/klipper","org.kde.klipper.klipper","getClipboardContents"))
        print(json.dumps({"text":t[:16384],"truncated":len(t)>16384},ensure_ascii=False));return
    if argv==["clip-set"]:
        t=sys.stdin.read()
        if len(t)>10000:raise ValueError("text too long")
        call("org.kde.klipper","/klipper","org.kde.klipper.klipper","setClipboardContents","s",t);print("OK");return
    raise ValueError("usage")

if __name__=="__main__":
    try:main(sys.argv[1:])
    except Exception as e:
        print("IDC_DESKTOP_FAILED "+type(e).__name__+": "+str(e)[:200],file=sys.stderr);sys.exit(2)
