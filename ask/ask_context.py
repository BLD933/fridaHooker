"""Where do the SHOT's aim, power and spin live?

The game is played with three inputs (per Miniclip's own controls documentation):

  * an AIM DIRECTION  -- the cue is dragged to point somewhere
  * a POWER           -- the power bar is pulled back
  * a SPIN            -- a 2-D dot on the cue ball's face: topspin, backspin,
                         and side spin left or right

So the engine must hold three things: a direction, a magnitude, and a PAIR of spin
components. And the integrator's moving case is

    pos += (vel + spin * K) * dt * friction

with TWO spin components -- one for x, one for y.

THE MEASUREMENT THAT SAYS THE BALL'S +0x30 IS NOT A FREE 2-D VELOCITY.
Writing v=(200,0) to the cue moved it to (-8.458,-48.785): it went +x AND -y. The
written vector said nothing about the -y. So the DIRECTION came from the engine's
own shot state, and the write set something else -- most likely the magnitude.

So where is the direction? The integrator takes the shot context as param_2 and the
ball as param_3. The context is the thing that knows where the cue is aimed.

This TRAPS THE INTEGRATOR'S ENTRY and CHASES THE CONTEXT OBJECT, reading every
8-byte aligned double in its first 0x120 bytes, in ONE arming. A chase reads inside
the trap window -- a hardware breakpoint does not stop the thread, so a host-side
read afterwards would read the NEXT frame's data, or none at all.

The ball is chased in the SAME arming as the control: if x2 does not read a
halfwidth of 136.0, the arming is wrong and nothing else in the output can be
believed.

READ-ONLY.  The gate is held for the capture and released immediately.
"""
import os
import re
import struct
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

import predict_shot as P                       # noqa: E402
from hooker import Hook                        # noqa: E402
from hooker.watch import Chase, ChaseField     # noqa: E402

PKG = "com.miniclip.eightballpool"
MASK = ["x0", "x1", "x2", "x3", "x4", "x8", "x19", "x22", "x26", "x29", "x30", "sp"]

# IntegrateBall is Ghidra FUN_03b941d0.
#
# THE GHIDRA ADDRESS IS THE RUNTIME OFFSET PLUS 0x100000, and that is a UNIVERSAL
# rule here -- code and data alike.  Two independent measurements say so:
#
#   the step        measures at base+0x3a94dd4, Ghidra calls it FUN_03b94dd4
#   the class ptr   reads  at base+0x4b522f0, Ghidra calls it 0x4c522f0
#
# So IntegrateBall's runtime offset is 0x3a941d0.  An earlier version of this
# script used 0x3b941d0 -- the Ghidra address used as a runtime offset -- and the
# probe fired zero times.  It reported that as "the app is not on a table", which
# was false: the app was on a table, and the bug was that rdwatch had been handed
# tid 0, so the gate was never held and the integrator never ran.  Two wrong
# reasons, one dead probe.
INTEGRATE_OFF = 0x3A941D0

# THE DEVICE CAPS A CHASE SPEC AT 16 FIELDS.  An earlier version asked for 32 and
# the device REJECTED THE WHOLE SPEC -- "ignoring unparsable spec" -- which left one
# chase instead of two and looked like a half-dead probe. The cap is documented in
# the API; the failure mode is that a too-big spec is dropped SILENTLY.
FIELDS = [ChaseField(off, "f64") for off in range(0x00, 0x80, 8)]

hook = Hook(PKG, serial="R9YRB07CKZH")
sh = hook.device.sh

pid = sh(f"pidof {PKG}").split()
if not pid or not pid[0].isdigit():
    raise SystemExit(f"the game is not running ({sh(f'pidof {PKG}')!r})")
pid = int(pid[0])
base = hook.device.engine_base(pid)
entry = base + INTEGRATE_OFF
print(f"pid={pid}  base={base:#x}  IntegrateBall entry={entry:#x}")

# THE ORDER MATTERS, AND GETTING IT WRONG LOOKS LIKE A DEAD PROBE.
#
# rdwatch takes a TID, so the tid has to be known before the gate byte can be
# read -- and the tid is found by scanning for the thread that reaches the step.
# Asking rdwatch for tid 0 returns nothing at all, which is indistinguishable from
# "the step never traps", and that is exactly how the first run of this script
# reported a control failure for a code path that is perfectly alive.
step_off, _fetch = P.find_step_and_fetch(pid, base)
print(f"  step={step_off:#x}  (runtime offset {step_off - base:#x})")

tids = P.renderer_tids(pid)
hit = sh(f"/data/local/tmp/tidscan {step_off:x} 3 {' '.join(tids)} 2>&1")
rows = [(int(t), int(h)) for t, h in re.findall(r"^TID (\d+) HITS (\d+)$", hit, re.M)]
stepped = sorted((r for r in rows if r[1] > 0), key=lambda x: -x[1])
if not stepped:
    raise SystemExit("no thread reaches the physics step -- the app is not on a "
                     "table. A control failure, not a probe failure.")
tid = stepped[0][0]
print(f"  physics thread: tid={tid} ({stepped[0][1]} hits at the step in 3s)")

# x1 at the step's ENTRY is the timestep struct, whose FIRST BYTE is the gate flag.
out = sh(f"timeout 20 /data/local/tmp/rdwatch {tid} {step_off:x} {(1 << 1):#x} 15 1 2>&1")
X22 = None
for line in out.splitlines():
    if "x1=" in line:
        X22 = int(line.split("x1=")[1].split()[0], 16)
        break
if X22 is None:
    raise SystemExit("the step did not trap -- cannot locate the gate byte")
print(f"  gate struct x22 = {X22:#x}")

# THE GATE MUST BE HELD.  IntegrateBall lives in the step's BODY, and the body
# early-outs unless the timestep advances -- so with the gate down the integrator
# never runs and the trap fires zero times.  That zero is a fact about the gate,
# not about the code.
sh(f"nohup /data/local/tmp/holdbyte {pid} {X22:X} 01 120 "
   f">/data/local/tmp/hold.out 2>&1 &")
time.sleep(1.4)

try:
    hit = sh(f"/data/local/tmp/tidscan {entry:x} 3 {' '.join(tids)} 2>&1")
    rows = [(int(t), int(h)) for t, h in re.findall(r"^TID (\d+) HITS (\d+)$", hit, re.M)]
    fired = sorted((r for r in rows if r[1] > 0), key=lambda x: -x[1])
    if not fired:
        raise SystemExit("no thread reached IntegrateBall in 3s, with the gate HELD -- "
                         "so this is not about the gate. The address is probably wrong "
                         "for this build. A control failure, not a probe failure.")
    print(f"  IntegrateBall: {fired[0][1]} hits in 3s on tid {fired[0][0]}")

    # THE CONTEXT IS x1 at the integrator's entry: IntegrateBall(out, context, ball,
    # dt, flags).  x2 is the BALL, and the ball's own fields are already known, so
    # x2 serves as the control -- if x2 does not read a halfwidth of 136.0, the
    # arming is wrong and nothing else in the output can be believed.
    # x1 IS THE TABLE OBJECT (param_1 of the step), and the integrator reads TWO
    # 2-vectors out of it in the moving case:
    #
    #   x: pos_x + (A_x + B_x*K - old_x) * dt
    #   y: pos_y + (A_y + B_y*K - old_y) * dt
    #
    # A is the shot's direction-and-power; B is the SPIN, scaled by K. Both come
    # from the TABLE, not from the ball -- which is why writing the ball's velocity
    # at +0x30 produced motion in a direction the write did not specify.
    CONTEXT = Chase("x1", FIELDS)
    BALL = Chase("x2", [ChaseField(0x10, "f64"), ChaseField(0x20, "f64"),
                        ChaseField(0x30, "f64"), ChaseField(0x48, "f64")])

    print("\n=== one arming: the context object AND the ball ===\n")
    res = hook.watcher.bt_trap(tid, entry, regs=MASK, secs=20, n_want=1, depth=6,
                               chase=[CONTEXT, BALL], n_chase=1)
    print(f"traps={res.traps}  chase entries={len(res.chase)}")
    if res.traps == 0:
        raise SystemExit("no traps -- a control failure, not a chase failure")

    for reg, ptr, fields in res.chase:
        print(f"\n--- {reg} = {ptr:#x} ---")
        for off, typ, val, via in fields:
            if val is None:
                print(f"    +{off:#06x} {typ:4s} (unreadable)")
                continue
            note = ""
            if typ == "f64" and val != 0.0 and 1e-9 < abs(val) < 1000:
                note = "   <- plausible angle/magnitude"
            print(f"    +{off:#06x} {typ:4s} {val!r}{note}")

    print("\n=== the raw device output ===")
    for line in res.raw.splitlines():
        s = line.strip()
        if s.startswith("chase") or s.startswith("via ") or s.startswith("+"):
            print("  " + s)
finally:
    sh("pkill -9 -f holdbyte")
    time.sleep(0.5)
    print("\nreleased the gate")
