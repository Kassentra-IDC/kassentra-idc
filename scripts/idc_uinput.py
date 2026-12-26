#!/usr/bin/env python3
"""One-shot virtual pointer/keyboard via /dev/uinput (ordinary user with seat ACL; works on Wayland/X11).

Usage (all coordinates normalized 0..32767 over the whole desktop):
  idc_uinput.py move X Y | click X Y [left|right|middle] | double X Y | scroll X Y AMOUNT
                drag X Y X2 Y2 | keys ctrl+shift+t
Creates a short-lived device, sends events, destroys it. No root, no daemon.
"""
import fcntl,os,struct,sys,time
UI_SET_EVBIT,UI_SET_KEYBIT,UI_SET_RELBIT,UI_SET_ABSBIT=0x40045564,0x40045565,0x40045566,0x40045567
UI_DEV_SETUP,UI_ABS_SETUP,UI_DEV_CREATE,UI_DEV_DESTROY=0x405c5503,0x401c5504,0x5501,0x5502
EV_SYN,EV_KEY,EV_REL,EV_ABS=0,1,2,3
BTN={"left":0x110,"right":0x111,"middle":0x112}
REL_WHEEL,ABS_X,ABS_Y=8,0,1
LETTERS=dict(zip("qwertyuiop",range(16,26)))|dict(zip("asdfghjkl",range(30,39)))|dict(zip("zxcvbnm",range(44,51)))
DIGITS={str((i+1)%10):i+2 for i in range(10)}
NAMED={"esc":1,"enter":28,"backspace":14,"tab":15,"space":57,"delete":111,"up":103,"down":108,"left":105,"right":106,
       "home":102,"end":107,"pageup":104,"pagedown":109,"insert":110,"print":99,
       **{f"f{i}":58+i for i in range(1,11)},"f11":87,"f12":88}
MODS={"ctrl":29,"shift":42,"alt":56,"super":125}
KEYS=LETTERS|DIGITS|NAMED|MODS
def keycodes(spec):
    parts=spec.lower().split("+")
    if not 1<=len(parts)<=4 or any(p not in KEYS for p in parts) or any(p not in MODS for p in parts[:-1]):
        raise ValueError("key combination denied")
    return [KEYS[p] for p in parts]
class Device:
    def __init__(self):
        self.fd=os.open("/dev/uinput",os.O_WRONLY|os.O_NONBLOCK)
        for ev in (EV_KEY,EV_REL,EV_ABS,EV_SYN):fcntl.ioctl(self.fd,UI_SET_EVBIT,ev)
        for code in list(BTN.values())+sorted(set(KEYS.values())):fcntl.ioctl(self.fd,UI_SET_KEYBIT,code)
        fcntl.ioctl(self.fd,UI_SET_RELBIT,REL_WHEEL)
        for axis in (ABS_X,ABS_Y):
            fcntl.ioctl(self.fd,UI_SET_ABSBIT,axis)
            fcntl.ioctl(self.fd,UI_ABS_SETUP,struct.pack("Hxxiiiiii",axis,0,0,32767,0,0,0))
        fcntl.ioctl(self.fd,UI_DEV_SETUP,struct.pack("HHHH80sI",0x03,0x0627,0x0001,1,b"Kassentra IDC virtual input",0))
        fcntl.ioctl(self.fd,UI_DEV_CREATE)
        time.sleep(0.4)  # let the compositor register the device
    def emit(self,t,c,v):os.write(self.fd,struct.pack("llHHi",0,0,t,c,v))
    def sync(self):self.emit(EV_SYN,0,0)
    def move(self,x,y):self.emit(EV_ABS,ABS_X,x);self.emit(EV_ABS,ABS_Y,y);self.sync();time.sleep(0.03)
    def button(self,code,down):self.emit(EV_KEY,code,1 if down else 0);self.sync();time.sleep(0.03)
    def close(self):
        time.sleep(0.15)
        try:fcntl.ioctl(self.fd,UI_DEV_DESTROY)
        finally:os.close(self.fd)
def norm(v):
    n=int(v)
    if not 0<=n<=32767:raise ValueError("coordinate out of range")
    return n
def main(argv):
    if not argv:raise ValueError("action required")
    action,args=argv[0],argv[1:]
    if action=="keys" and len(args)==1:codes=keycodes(args[0])
    d=Device()
    try:
        if action=="move" and len(args)==2:d.move(norm(args[0]),norm(args[1]))
        elif action in ("click","double") and len(args) in (2,3):
            b=BTN[args[2] if len(args)==3 else "left"];d.move(norm(args[0]),norm(args[1]))
            for _ in range(2 if action=="double" else 1):d.button(b,True);d.button(b,False)
        elif action=="scroll" and len(args)==3:
            d.move(norm(args[0]),norm(args[1]));amount=int(args[2])
            if not -20<=amount<=20:raise ValueError("scroll amount")
            for _ in range(abs(amount)):d.emit(EV_REL,REL_WHEEL,1 if amount>0 else -1);d.sync();time.sleep(0.03)
        elif action=="drag" and len(args)==4:
            x,y,x2,y2=map(norm,args);d.move(x,y);d.button(BTN["left"],True)
            for i in range(1,21):d.move(x+(x2-x)*i//20,y+(y2-y)*i//20)
            d.button(BTN["left"],False)
        elif action=="keys" and len(args)==1:
            for c in codes:d.button(c,True)
            for c in reversed(codes):d.button(c,False)
        else:raise ValueError("input arguments denied")
    finally:d.close()
    print("OK")
if __name__=="__main__":
    try:main(sys.argv[1:])
    except Exception as exc:
        print("UINPUT_FAILED "+type(exc).__name__+": "+str(exc),file=sys.stderr);sys.exit(2)
