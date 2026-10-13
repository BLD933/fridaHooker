"""Sweep the injected velocity and record where the cue actually ends up.

sweep.py showed the velocity field is genuinely an input -- vx=50 decayed smoothly
(35.1 -> 25.5 over 0.24 s, pure drag) and the cue travelled 32 units. But vx=220 and
vx=2000 both produced wild, unreproducible numbers, which means at those speeds the cue
reaches the rack and the collisions take over.

So the usable range is the one where the cue crosses open table without touching
anything. Sweep it and report distance, which is what an aiming aid actually needs.
"""
import struct
import sys
import time

sys.path.insert(0, "/home/bld/fridaHooker")
import predict_shot as P

pid = P.sh(f"pidof {P.PKG}").split()[0]
base = P.engine_base(pid)
step, fetch = P.find_step_and_fetch(pid, base)
P.PHYS_TID, hits = P.pick_physics_tid(pid, base, step)
X22 = 0x74DB156CF8
cue = 0x744CB57588
gold = P.read_mem(pid, cue, P.BALL_SIZE)
saved = P.read_mem(pid, X22, 1)

P.root(f"nohup /data/local/tmp/holdbyte {pid} {X22:X} 01 600 >/dev/null 2>&1 &")
time.sleep(1.2)
if P.read_mem(pid, X22, 1)[0] != 1:
    raise SystemExit("flag did not stick")
print("gate open -- sweeping vx, measuring where the cue comes to rest\n")
print(f"{'vx':>8}  {'vx readback':>12}  {'final pos':>22}  {'distance':>9}  clean")

rows = []
try:
    for V in (10.0, 20.0, 30.0, 40.0, 55.0, 70.0):
        P.write_mem(pid, cue, gold)                      # reset every time
        P.write_mem(pid, cue + P.BALL_VEL, struct.pack("<dd", V, 0.0))
        rb = P.parse_ball(P.read_mem(pid, cue, P.BALL_SIZE))["vx"]
        t = time.time()
        while time.time() - t < 3.0:
            b = P.parse_ball(P.read_mem(pid, cue, P.BALL_SIZE))
            if abs(b["vx"]) < 1e-3 and abs(b["vy"]) < 1e-3:
                break
            time.sleep(0.05)
        dist = ((b["x"] + 63.5) ** 2 + b["y"] ** 2) ** 0.5
        clean = abs(b["x"]) < 60.0 and abs(b["y"]) < 35.0     # still short of the rack
        rows.append((V, dist))
        print(f"{V:8.1f}  {rb:12.3f}  ({b['x']:9.3f},{b['y']:9.3f})  {dist:9.3f}"
              f"  {'yes' if clean else 'NO'}")

    print("\ndistance vs vx -- this is the aiming curve:")
    for V, d in rows:
        print(f"  {V:6.1f} -> {d:8.3f}   {'#' * int(max(1, d))}")
finally:
    P.sh("pkill -9 -f holdbyte")
    time.sleep(0.5)
    P.write_mem(pid, X22, saved)
    P.write_mem(pid, cue, gold)
    print(f"\nrestored flag={P.read_mem(pid, X22, 1)[0]:#04x} and the cue")