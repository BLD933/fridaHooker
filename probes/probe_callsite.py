import os, re, sys, time
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
import predict_shot as P
from hooker import Hook
from hooker.watch import Chase, ChaseField
PKG="com.miniclip.eightballpool"
hook=Hook(PKG, serial="R9YRB07CKZH"); sh=hook.device.sh
pid=int(sh(f"pidof {PKG}").split()[0]); base=hook.device.engine_base(pid)
step,fetch=P.find_step_and_fetch(pid,base)
tids = P.renderer_tids(pid)
hit=sh(f"/data/local/tmp/tidscan {step:x} 3 {' '.join(tids)} 2>&1")
rows=[(int(t),int(h)) for t,h in re.findall(r"^TID (\d+) HITS (\d+)$",hit,re.M)]
tid=sorted((r for r in rows if r[1]>0),key=lambda x:-x[1])[0][0]
out=sh(f"timeout 20 /data/local/tmp/rdwatch {tid} {step:x} {(1<<1):#x} 15 1 2>&1")
X22=None
for l in out.splitlines():
    if "x1=" in l:
        X22=int(l.split("x1=")[1].split()[0],16); break
sh(f"nohup /data/local/tmp/holdbyte {pid} {X22:X} 01 120 >/data/local/tmp/hold.out 2>&1 &")
time.sleep(1.4)
try:
    # The `bl IntegrateBall` inside the step: Ghidra xref at 0x3b94f90 -> runtime
    # 0x3a94f90.  At that instruction x1 = the table and x2 = the ball.
    call = base + 0x3A94F90
    A = Chase("x1", [ChaseField(o,"f64") for o in range(0,0x80,8)])
    B = Chase("x2", [ChaseField(o,"f64") for o in range(0x00,0x50,8)])
    res = hook.watcher.bt_trap(tid, call, regs=["x0","x1","x2","x3","x4","sp"], secs=15,
                               n_want=1, depth=4, chase=[A,B], n_chase=1)
    print("traps", res.traps)
    for reg,ptr,fields in res.chase:
        print(f"--- {reg} = {ptr:#x} ---")
        for off,typ,val,via in fields:
            print(f"   +{off:#06x} {typ:4s} {val}")
finally:
    sh("pkill -9 -f holdbyte"); time.sleep(0.4)
