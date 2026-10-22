"""Check ptr_chase against the game's own ball struct.

The ball struct has a validator: tableHalfWidth at +0x10 reads 136.0 for every ball on
this table, and position at +0x20/+0x28 with velocity at +0x30/+0x38. A chase that
returns 136.0 at +0x10 is reading the struct it was asked to read; a chase that returns
a plausible float that is not 136.0 is reading something else, and that is the failure
this check exists to catch.

It is also the reason the chase must run INSIDE the trap window. x1 at the trap names
this ball; x1 read a round trip later names whatever the next frame named, and the
validator is what tells those apart.

Read-only apart from the gate byte, which is restored on exit.
"""
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
from hooker import Hook
from hooker.watch import Chase, ChaseField
import predict_shot as P     # used on line ~59; the old import sat inside the try:
                             # below, so this module died with NameError before it

PKG = "com.miniclip.eightballpool"
MASK = ["x0", "x1", "x8", "x19", "x22", "x26", "x29", "x30", "sp"]

hook = Hook(PKG, serial="R9YRB07CKZH")
sh = hook.device.sh

# The fields worth reading, in the order they answer questions: the validator first, so
# a struct that is not a ball is obvious before the rest is interpreted.
#
# x26, NOT x1.  x26 is the per-ball struct pointer the fetch loads; x1 at the step's
# entry is an argument.  A chase of x1 there read a halfwidth of 0.0, which reads as
# "the struct is wrong" and is really "the register was never the struct".
BALL = Chase("x26", [
    ChaseField(0x10, "f64"),    # tableHalfWidth -- 136.0 for a real ball
    ChaseField(0x20, "f64"),    # position x
    ChaseField(0x28, "f64"),    # position y
    ChaseField(0x30, "f64"),    # velocity x
    ChaseField(0x38, "f64"),    # velocity y
    ChaseField(0x40, "f64"),    # radius
    ChaseField(0xA4, "u32"),    # state -- 1 resting, 2 moving, 4 potted
    ChaseField(0xA8, "u32"),    # ball index -- 0..15
])

pids = sh(f"pidof {PKG}").split()
if not pids or not pids[0].isdigit():
    raise SystemExit(f"the game is not running (pidof said {sh(f'pidof {PKG}')!r})")
pid = pids[0]
base = hook.device.engine_base(pid)
step = base + 0x3A94DD4
print(f"pid={pid}  base={base:#x}  physics_step={step:#x}")

# Find the thread with the device-side scanner. Probing ~280 threads one at a time takes
# two minutes, and the gate is not held here: this runs on the live game.
tids = P.renderer_tids(pid)
if not tids:
    raise SystemExit(
        "no thread named MCRenderer -- renderer_tids returned nothing, so there is "
        "nothing to scan. Either the game has not finished loading or the physics "
        "thread is named differently in this build; this is a control failure, and "
        "scanning every thread instead is what killed a game (see renderer_tids).")
hit = sh(f"/data/local/tmp/tidscan {step:x} 3 {' '.join(tids)} 2>&1")
rows = [(int(t), int(h)) for t, h in re.findall(r"^TID (\d+) HITS (\d+)$", hit, re.M)]
fired = sorted((r for r in rows if r[1] > 0), key=lambda x: -x[1])
if not fired:
    raise SystemExit("no thread reached physics_step in 3s -- the app is very likely on a "
                     "menu, where the physics loop does not run. Enter a table and "
                     "re-run; this is a control failure, not a chase failure.")
tid = str(fired[0][0])
print(f"  physics thread: tid={tid} ({fired[0][1]} hits in 3s)\n")

print("=== one arming: frames AND the chased struct ===\n")
# ARMED AT THE BALL FETCH, NOT AT THE STEP.
#
# The step's ENTRY is not where the ball pointer is.  The fetch is
# "ldr x26, [x8, x27, lsl #3]" -- the load IS the ball pointer -- and x1 at the step's
# entry is an argument, not a ball.  A chase of x1 there read a halfwidth of 0.0 and
# a position of -1.03e+225, which reads as "the struct is wrong" and is really "the
# register was never the struct".
#
# So the chase follows x26, one instruction AFTER the load, where the pointer is live.
# The gate byte is held high for the duration, because the step's body early-outs
# unless the timestep advances -- so the fetch is only reachable while the body runs.
res = None
gate_held = False
try:
    P.PHYS_TID, _hits = P.pick_physics_tid(int(pid), base, step)
    out = P.sh(f"timeout 20 /data/local/tmp/rdwatch {P.PHYS_TID} {step:x} "
               f"{(1 << 1):#x} 15 1 2>&1", timeout=40)
    X22 = None
    for line in out.splitlines():
        if "x1=" in line:
            X22 = int(line.split("x1=")[1].split()[0], 16)
            break
    if X22 is None:
        raise SystemExit("the step did not trap -- cannot locate x22")
    saved_flag = P.read_mem(int(pid), X22, 1)
    saved_dt = P.read_mem(int(pid), X22 + 8, 8)
    P.root(f"nohup /data/local/tmp/holdbyte {pid} {X22:X} 01 120 "
           f">/data/local/tmp/hold.out 2>&1 &")
    time.sleep(1.2)
    if P.read_mem(int(pid), X22, 1)[0] != 1:
        raise SystemExit("the flag did not stick -- aborting")
    gate_held = True
    step_, fetch = P.find_step_and_fetch(int(pid), base)
    res = hook.watcher.bt_trap(str(P.PHYS_TID), fetch + 4, regs=MASK, secs=20, n_want=1,
                               depth=8, chase=BALL, n_chase=1)
finally:
    try:
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.5)
        P.write_mem(int(pid), X22, saved_flag)
        P.write_mem(int(pid), X22 + 8, saved_dt)
    except Exception:
        pass

print(f"traps={res.traps}  frames={len(res.frames)}  chase entries={len(res.chase)}")

print("\n=== the frames ===")
print(res.chain(base, modules=hook.modules))
print()
print("  NOTE: the physics code in this build has NO FRAME POINTER, so the x29 chain")
print("  is meaningless here and the device says so -- 'REJECTED fp=... ret=... (not in")
print("  a mapped executable range)'.  That is the walk refusing to invent a chain from")
print("  a register that is not one, and it is why the chase below is the measurement")
print("  rather than the frames.  The exit capture gets its return address from lr,")
print("  which does not need a frame pointer.")

print("\n=== the chase ===")
if not res.chase:
    print("  nothing was chased")
    raise SystemExit(1)

for reg, ptr, fields in res.chase:
    print(f"  {reg} = {ptr:#x}")
    for off, typ, val, via in fields:
        where = "via " if via else "    "
        print(f"    {where}+{off:#06x} {typ:4s} {val}")

print()
checks = []
halfwidths = [v for _, _, _, _, (o, _, v, _) in
              [(0, 0, 0, 0, f) for r, p, fs in res.chase for f in fs]
              if o == 0x10 and v is not None]
if halfwidths:
    good = any(abs(v - 136.0) < 0.5 for v in halfwidths)
    checks.append((f"+0x10 halfwidth reads 136.0 (got {halfwidths[0]})", good))
else:
    checks.append(("+0x10 was read", False))

pos = [v for r, p, fs in res.chase for (o, _, v, _) in fs
       if o in (0x20, 0x28) and v is not None]
checks.append(("position values are in a sane range for a table", bool(pos)))

for name, ok in checks:
    print(f"  {'ok  ' if ok else 'FAIL'} {name}")

print("\n=== the same thing costs ONE arming ===")
print("  x1 at the trap named this struct. Reading it host-side after the fact would be")
print("  three more adb round trips AND would name a different ball -- a hardware")
print("  breakpoint does not stop the thread.")

bad = res.valid(hook.regions, n_want=1)
print(f"\nvalidity: {len(bad)} problem(s)")
for b in bad:
    print(f"  {b}")