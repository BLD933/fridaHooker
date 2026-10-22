"""Read the live ball struct, byte for byte, and say what is where.

The plan's Unknown 2 is "is spin an INPUT", and the field the project calls spin is
+0x48. But the integrator uses TWO spin components -- `spin_x * K` and `spin_y * K` --
and the struct has one f64 at +0x48. So either the spin is a scalar, or +0x48 is only
half of it, and the second half is at +0x50 and has never been looked at.

This reads the cue's struct on a live table and prints every f64 from +0x40 to +0x70
with its offset, plus the raw bytes. It is READ-ONLY: the gate is held for the capture
and released immediately, and nothing in the table is written.

The gate has to be HELD for the fetch to trap -- the step's body early-outs unless the
timestep advances -- so the capture happens with the flag high. The flag is put back
to its saved value in the finally block, and the dt too.
"""
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
import predict_shot as P

pid = int(P.sh(f"pidof {P.PKG}").split()[0])
base = P.engine_base(pid)
step, fetch = P.find_step_and_fetch(pid, base)
P.PHYS_TID, hits = P.pick_physics_tid(pid, base, step)
print(f"pid={pid}  tid={P.PHYS_TID}  base={base:#x}  step={step:#x}  fetch={fetch:#x}")

out = P.sh(f"timeout 20 /data/local/tmp/rdwatch {P.PHYS_TID} {step:x} {(1 << 1):#x} 15 1 2>&1",
           timeout=40)
X22 = None
for line in out.splitlines():
    if "x1=" in line:
        X22 = int(line.split("x1=")[1].split()[0], 16)
        break
if X22 is None:
    raise SystemExit("the step did not trap -- cannot locate x22")
print(f"x22 = {X22:#x}")

saved_flag = P.read_mem(pid, X22, 1)
saved_dt = P.read_mem(pid, X22 + 8, 8)

try:
    P.root(f"nohup /data/local/tmp/holdbyte {pid} {X22:X} 01 120 "
           f">/data/local/tmp/hold.out 2>&1 &")
    time.sleep(1.2)
    if P.read_mem(pid, X22, 1)[0] != 1:
        raise SystemExit("the flag did not stick -- aborting")
    print("flag held high")

    out2 = P.sh(f"timeout 25 /data/local/tmp/rdwatch {P.PHYS_TID} {fetch:x} {(1 << 8):#x} 15 1 2>&1",
                timeout=45)
    arr, _, traps = P.parse_probe(out2)
    print(f"fetch: traps={traps}  array={arr:#x}")
    if not arr:
        raise SystemExit("no array -- the body did not run")

    balls = P.snapshot(pid, arr)
    print(f"\n{len(balls)} balls")
    for p, blob, b in balls:
        print(f"  {p:#x}  id={b['id']:2d}  pos=({b['x']:9.3f},{b['y']:9.3f})  "
              f"state={b['state']}  v=({b['vx']:8.3f},{b['vy']:8.3f})")

    # The cue: the leftmost ball on the table. By position, never by id.
    on = [(p, blob, b) for p, blob, b in balls if b["state"] == 1]
    if not on:
        raise SystemExit("no ball is on the table")
    cue_p, cue_blob, cue = min(on, key=lambda t: t[2]["x"])
    print(f"\nthe cue is at {cue_p:#x}  pos=({cue['x']:.3f},{cue['y']:.3f})")

    print("\n=== every f64 from +0x40 to +0x80 ===")
    for off in range(0x40, 0x80, 8):
        raw = cue_blob[off:off + 8]
        val = struct.unpack("<d", raw)[0]
        bits = struct.unpack("<Q", raw)[0]
        print(f"  +0x{off:02x}  {val:>22.12g}   bits={bits:#018x}   raw={raw.hex()}")

    print("\n=== the same for one more ball, to see which fields are shared ===")
    other = next((t for t in on if t[0] != cue_p), None)
    if other:
        op, oblob, ob = other
        print(f"  ball id={ob['id']} at {op:#x}")
        for off in range(0x40, 0x80, 8):
            a = struct.unpack("<d", cue_blob[off:off + 8])[0]
            b = struct.unpack("<d", oblob[off:off + 8])[0]
            same = "SAME" if a == b else "diff"
            print(f"  +0x{off:02x}  cue={a:>16.9g}  other={b:>16.9g}   {same}")
finally:
    P.sh("pkill -9 -f holdbyte")
    time.sleep(0.5)
    P.write_mem(pid, X22, saved_flag)
    P.write_mem(pid, X22 + 8, saved_dt)
    print("\nrestored the flag and the dt")
