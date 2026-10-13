"""Does the game KEEP a state we wrote, or recompute over it?

Every prediction so far was rolled back -- predict_open.py restores all 16 balls in a
finally block. So the engine has been asked a question it was never allowed to answer.
This asks it: inject, do NOT restore, release the gate, and watch.

Three outcomes are possible and all three are informative:
  * positions persist          -> the engine treats our write as authoritative, and a
                                  prediction can be left in place instead of rolled back
  * positions snap back        -> the engine reconciles against its own shot state on
                                  release, and the simulator is a predictor only
  * positions hold then drift  -> it integrates our write, but something else owns it

The control matters as much as the test: with NO injection and NO gate, does the rack
move at all? If it does, then "positions changed" after an injection proves nothing, and
the comparison is the whole result.

Usage: commit_test.py [vx vy]
"""
import struct
import sys
import time

sys.path.insert(0, "/home/bld/fridaHooker")
import predict_shot as P

VX, VY = (float(sys.argv[1]), float(sys.argv[2])) if len(sys.argv) > 2 else (60.0, 0.0)
# How long to watch after release. The game may reconcile on the next frame or only
# when the player acts, so the window has to be long enough to see the second case.
WATCH = 12.0

pid = P.sh(f"pidof {P.PKG}").split()[0]
base = P.engine_base(pid)
step, fetch = P.find_step_and_fetch(pid, base)
P.PHYS_TID, hits = P.pick_physics_tid(pid, base, step)

# x22 is found by probing step, which fires even at rest -- only the BODY is gated.
out0 = P.sh(f"timeout 20 /data/local/tmp/rdwatch {P.PHYS_TID} {step:x} {(1 << 1):#x} 15 1 2>&1",
            timeout=40)
X22 = None
for line in out0.splitlines():
    if "x1=" in line:
        X22 = int(line.split("x1=")[1].split()[0], 16)
        break
if X22 is None:
    raise SystemExit("step did not trap -- cannot locate the gate byte")
saved_flag = P.read_mem(pid, X22, 1)

# Order matters: the array can only be captured while the gate is OPEN, so the holder
# goes up first. Doing it the other way round is what made the first run capture nothing.
P.root(f"nohup /data/local/tmp/holdbyte {pid} {X22:X} 01 300 >/dev/null 2>&1 &")
time.sleep(1.2)
if P.read_mem(pid, X22, 1)[0] != 1:
    raise SystemExit("the gate byte did not stick")

out = P.sh(f"timeout 25 /data/local/tmp/rdwatch {P.PHYS_TID} {fetch:x} {(1 << 8):#x} 15 1 2>&1",
           timeout=45)
arr, _, traps = P.parse_probe(out)
P.sh("pkill -9 -f holdbyte")
P.write_mem(pid, X22, saved_flag)
if not traps or not arr:
    raise SystemExit("could not capture the ball array even with the gate open")


def rack():
    """Positions of every ball, as a comparable signature."""
    balls = P.snapshot(pid, arr)
    return [(b["id"], round(b["x"], 3), round(b["y"], 3), b["state"]) for _, _, b in balls]


print(f"pid={pid} array={arr:#x}  injecting ({VX:.0f},{VY:.0f}), NOT restoring\n")

# ---------------------------------------------------------------- control
print("CONTROL -- no injection, no gate, just watch")
gold = rack()
for i in range(4):
    time.sleep(WATCH / 4)
    now = rack()
    drift = sum(1 for (a, x0, y0, s0), (_, x1, y1, s1) in zip(gold, now)
                if x0 != x1 or y0 != y1 or s0 != s1)
    print(f"  t+{WATCH * (i + 1) / 4:5.1f}s  balls that changed: {drift}")
if sum(1 for (a, x0, y0, s0), (_, x1, y1, s1) in zip(gold, rack())
       if x0 != x1 or y0 != y1 or s0 != s1) == 0:
    print("  -> the rack is genuinely static, so any movement later is ours")

# ---------------------------------------------------------------- injection
print(f"\nINJECTION -- open gate, write ({VX:.0f},{VY:.0f}), let it run, release, watch")
gold = rack()
cue = next(p for p, _, b in P.snapshot(pid, arr) if b["id"] == 0)
start = next(b for b in gold if b[0] == 0)
print(f"  cue at ({start[1]:.3f},{start[2]:.3f}) @{cue:#x}")

P.root(f"nohup /data/local/tmp/holdbyte {pid} {X22:X} 01 60 >/dev/null 2>&1 &")
time.sleep(1.2)
if P.read_mem(pid, X22, 1)[0] != 1:
    raise SystemExit("gate byte did not stick")
print("  gate open")

P.write_mem(pid, cue + P.BALL_VEL, struct.pack("<dd", VX, VY))
t = time.time()
while time.time() - t < 2.5:
    b = P.parse_ball(P.read_mem(pid, cue, P.BALL_SIZE))
    if abs(b["vx"]) < 1e-3 and abs(b["vy"]) < 1e-3:
        break
    time.sleep(0.05)

settled = rack()
moved = [(a, x0, x1) for (a, x0, _, _), (_, x1, _, _) in zip(gold, settled) if x0 != x1]
print(f"  after settling: {len(moved)} balls moved")
for bid, was, now in moved[:8]:
    print(f"    id={bid:2d}  x {was:9.3f} -> {now:9.3f}")

# Release the gate: the engine goes back to its normal resting state.
P.sh("pkill -9 -f holdbyte")
P.write_mem(pid, X22, saved_flag)
print(f"\n  gate released at t0, flag={P.read_mem(pid, X22, 1)[0]:#04x}")
print("  watching for the game to reconcile...\n")

for i in range(int(WATCH / 1.5) + 1):
    time.sleep(1.5)
    now = rack()
    changed = sum(1 for (a, x0, y0, s0), (_, x1, y1, s1) in zip(settled, now)
                  if x0 != x1 or y0 != y1 or s0 != s1)
    cue_now = next(b for b in now if b[0] == 0)
    print(f"  t+{1.5 * (i + 1):5.1f}s  balls differing from the injected state: "
          f"{changed:2d}   cue ({cue_now[1]:8.3f},{cue_now[2]:8.3f})")

final = rack()
same = sum(1 for (a, x0, y0, s0), (_, x1, y1, s1) in zip(settled, final)
           if x0 == x1 and y0 == y1 and s0 == s1)
print(f"\n  {same}/{len(final)} balls still exactly where the injection left them")
print(f"  cue: injected at "
      f"({next(b for b in settled if b[0] == 0)[1]:.3f},"
      f"{next(b for b in settled if b[0] == 0)[2]:.3f})  "
      f"now ({next(b for b in final if b[0] == 0)[1]:.3f},"
      f"{next(b for b in final if b[0] == 0)[2]:.3f})")

if same == len(final):
    print("\nVERDICT: THE ENGINE KEPT IT. The write is authoritative once the gate is")
    print("released, so a prediction can be left standing instead of rolled back.")
elif same == 0:
    print("\nVERDICT: the engine reconciled everything back. It owns this state and a")
    print("prediction cannot be committed -- the simulator predicts, it does not play.")
else:
    print("\nVERDICT: PARTIAL. Some balls were kept and some were not -- worth seeing")
    print("which, because that names the field the game actually owns.")

print("\n(not restoring -- the state above is the live game's, which is the point)")