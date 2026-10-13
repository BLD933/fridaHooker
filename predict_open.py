"""Predict a shot with no human gesture: hold the gate byte, inject, read, restore.

Everything this does has been measured separately:
  - x22 arrives at step entry, and step is entered on an idle table (3 traps)
  - the body's first test is `ldrb w8,[x22]; cbz w8 -> skip`, and that byte is 0x00
  - holding it high at ~460k writes/s makes the fetch trap: 48 hits, x8 = the array

So the shot no longer needs a finger. The sequence is:
  1. hold the byte (holdbyte, bounded by SIGALRM so it cannot outlive itself)
  2. confirm it is actually high -- never trust the launch
  3. probe the fetch for x8, the array; the probe is the oracle
  4. snapshot every ball
  5. write the cue's velocity
  6. hold the byte while the engine integrates
  7. snapshot again and report the deltas
  8. restore every ball byte and the flag
"""
import struct
import sys
import time

sys.path.insert(0, "/home/bld/fridaHooker")
import predict_shot as P

VX, VY = (float(sys.argv[1]), float(sys.argv[2])) if len(sys.argv) > 2 else (250.0, 0.0)

pid = P.sh(f"pidof {P.PKG}").split()[0]
base = P.engine_base(pid)
step, fetch = P.find_step_and_fetch(pid, base)
P.PHYS_TID, hits = P.pick_physics_tid(pid, base, step)
print(f"pid={pid} tid={P.PHYS_TID} fetch={fetch:#x}")

# Find x22 at step entry -- do not hardcode an address that moves between runs.
out = P.sh(f"timeout 20 /data/local/tmp/rdwatch {P.PHYS_TID} {step:x} {(1 << 1):#x} 15 1 2>&1",
           timeout=40)
X22 = None
for line in out.splitlines():
    if "x1=" in line:
        X22 = int(line.split("x1=")[1].split()[0], 16)
        break
if X22 is None:
    raise SystemExit("step did not trap -- cannot locate x22")
print(f"x22 = {X22:#x}  (step is entered even at rest; the BODY is what is gated)")

saved_flag = P.read_mem(pid, X22, 1)
saved_dt = P.read_mem(pid, X22 + 8, 8)
print(f"flag before = {saved_flag[0]:#04x}   dt = "
      f"{struct.unpack('<d', saved_dt)[0]:.9g}")

hold = None
try:
    P.root(f"nohup /data/local/tmp/holdbyte {pid} {X22:X} 01 120 "
           f">/data/local/tmp/hold.out 2>&1 &")
    time.sleep(1.2)

    # Confirm the write actually took, rather than believing the launch.
    if P.read_mem(pid, X22, 1)[0] != 1:
        raise SystemExit("flag did not stick -- aborting before touching the table")
    print("flag held high")

    out2 = P.sh(f"timeout 25 /data/local/tmp/rdwatch {P.PHYS_TID} {fetch:x} {(1 << 8):#x} 15 1 2>&1",
                timeout=45)
    arr, _, traps = P.parse_probe(out2)
    print(f"fetch: traps={traps}  array={arr:#x}" if arr else f"fetch: traps={traps}")
    if not traps or not arr:
        raise SystemExit("body still not running -- no prediction possible")

    before = P.snapshot(pid, arr)
    print(f"\nBEFORE  {len(before)} balls")
    for _, _, b in before:
        print(f"  id={b['id']:2d} pos=({b['x']:9.3f},{b['y']:9.3f}) "
              f"state={b['state']}")

    cue = next((p for p, _, b in before
                if b["id"] == 0 and b["state"] == P.STATE_ONTABLE), None)
    if cue is None:
        raise SystemExit("cue ball is not on the table")
    gold = {p: blob for p, blob, _ in before}

    print(f"\ninjecting v=({VX:.1f},{VY:.1f}) into the cue at {cue:#x}")
    P.write_mem(pid, cue + P.BALL_VEL, struct.pack("<dd", VX, VY))
    bk = P.parse_ball(P.read_mem(pid, cue, P.BALL_SIZE))
    print(f"  readback v=({bk['vx']:.3f},{bk['vy']:.3f})")

    time.sleep(3.0)
    after = P.snapshot(pid, arr)
    moved = [(b0["id"], b0, b1) for (_, _, b0), (_, _, b1) in zip(before, after)
             if abs(b0["x"] - b1["x"]) > 1e-6 or abs(b0["y"] - b1["y"]) > 1e-6]

    print(f"\nPREDICTED MOVEMENT  ({len(moved)} balls)")
    for bid, b0, b1 in sorted(moved):
        print(f"  id={bid:2d} ({b0['x']:9.3f},{b0['y']:9.3f}) -> "
              f"({b1['x']:9.3f},{b1['y']:9.3f})  "
              f"d=({b1['x'] - b0['x']:8.3f},{b1['y'] - b0['y']:8.3f})")
    print("\nVERDICT:", "PREDICTION COMPLETE -- no gesture used."
          if moved else "gate open but nothing integrated.")
finally:
    P.sh("pkill -9 -f holdbyte")
    time.sleep(0.5)
    for p, blob in (gold or {}).items():
        P.write_mem(pid, p, blob)
    P.write_mem(pid, X22, saved_flag)
    P.write_mem(pid, X22 + 8, saved_dt)
    print(f"\nrestored {len(gold or {})} balls, the flag and the dt")
# THE INJECTED VELOCITY IS A REAL INPUT -- this comment previously said otherwise, on
# the strength of a readback that looked like the write had failed. It had not. What
# happens is drag: the engine decelerates the ball every frame, so a write of 220 reads
# back lower moments later. Sampled densely:
#
#     wrote  50.0 ->  35.1  33.2  31.2  29.3  27.2  25.5   (smooth decay, pure drag)
#     wrote 220.0 -> 195.5 162.2 155.4 153.6   1.9  25.5   (cue reached the rack)
#     wrote 2000.0 -> -249.9 -188.5 68.8  43.0 -30.5 35.0   (chaotic, as expected)
#
# So the field is authoritative and the earlier conclusion -- that the engine overwrites
# it and the argument only seeds the shot -- was wrong. What the argument controls is
# DISTANCE, through a monotonic curve measured over open table:
#
#      20.0 ->   9.9      30.0 ->  22.3      55.0 ->  74.9      70.0 -> 113.9
#
# and past ~40 the cue reaches the rack and collisions dominate, so the numbers stop
# being a clean function of the write. Sweep below the rack if you want a repeatable
# aiming relation; above it, every run is a real break and the physics is the point.
