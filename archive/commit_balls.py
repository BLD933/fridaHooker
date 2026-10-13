"""Do the OBJECT balls persist, given that the cue provably does not?

commit_test.py answered this for the cue: written, held for 1.5 s, reverted to its exact
start position by ~3 s after the gate was released. Fifteen other balls were untouched
only because the shot never reached them, so they prove nothing on their own.

So test them directly. Two writes, two questions, two different balls so one cannot
confound the other:

  ball A  state -> 4 (pocketed)      does the engine own the state field?
  ball B  position -> (0,0)           does the engine own the position field?

Both are released with no restore so the reconciliation can be observed, and both are
restored afterwards -- the observation is what this test is for, not the wreckage.

Usage: commit_balls.py
"""
import struct
import sys
import time

sys.path.insert(0, "/home/bld/fridaHooker")
import predict_shot as P

WATCH = 12.0
pid = P.sh(f"pidof {P.PKG}").split()[0]
base = P.engine_base(pid)
step, fetch = P.find_step_and_fetch(pid, base)
P.PHYS_TID, hits = P.pick_physics_tid(pid, base, step)

# x22 from step, which fires at rest. Gate up BEFORE capturing the array.
out0 = P.sh(f"timeout 20 /data/local/tmp/rdwatch {P.PHYS_TID} {step:x} {(1 << 1):#x} 15 1 2>&1",
            timeout=40)
X22 = None
for line in out0.splitlines():
    if "x1=" in line:
        X22 = int(line.split("x1=")[1].split()[0], 16)
        break
if X22 is None:
    raise SystemExit("step did not trap")
saved_flag = P.read_mem(pid, X22, 1)

P.root(f"nohup /data/local/tmp/holdbyte {pid} {X22:X} 01 300 >/dev/null 2>&1 &")
time.sleep(1.2)
if P.read_mem(pid, X22, 1)[0] != 1:
    raise SystemExit("gate byte did not stick")
out = P.sh(f"timeout 25 /data/local/tmp/rdwatch {P.PHYS_TID} {fetch:x} {(1 << 8):#x} 15 1 2>&1",
           timeout=45)
arr, _, traps = P.parse_probe(out)
P.sh("pkill -9 -f holdbyte")
P.write_mem(pid, X22, saved_flag)
if not traps or not arr:
    raise SystemExit("could not capture the array")

gold = {p: blob for p, blob, _ in P.snapshot(pid, arr)}
print(f"pid={pid} array={arr:#x}  {len(gold)} balls")

cur = P.snapshot(pid, arr)
# Select on state alone. Do NOT assume slot order == ball id: that was disproved when the
# captured array turned out to hold stale integers, and assuming it here picked nothing.
# The cue is the ball at the far left of the table, so take the two furthest from it.
ontable = [(p, b) for p, _, b in cur if b["state"] == P.STATE_ONTABLE]
cue_entry = min(ontable, key=lambda e: e[1]["x"])
others = [e for e in ontable if e[1]["x"] > cue_entry[1]["x"] + 20.0]
if len(others) < 2:
    raise SystemExit(f"only {len(others)} object balls on the table; cannot test two")
A, pa = others[0][1]["id"], others[0][0]
B, pb = others[1][1]["id"], others[1][0]
print(f"cue  = id {cue_entry[1]['id']} @{cue_entry[0]:#x} at "
      f"({cue_entry[1]['x']:.3f},{cue_entry[1]['y']:.3f})")
print(f"ball A = id {A} @{pa:#x}   ball B = id {B} @{pb:#x}\n")

try:
    # --- write both, with the gate OPEN so nothing reconciles mid-flight ---
    P.root(f"nohup /data/local/tmp/holdbyte {pid} {X22:X} 01 120 >/dev/null 2>&1 &")
    time.sleep(1.0)
    assert P.read_mem(pid, X22, 1)[0] == 1, "flag did not stick"

    P.write_mem(pid, pa + P.BALL_STATE, struct.pack("<i", 4))
    P.write_mem(pid, pb + P.BALL_POS, struct.pack("<dd", 0.0, 0.0))
    ra = P.parse_ball(P.read_mem(pid, pa, P.BALL_SIZE))
    rb = P.parse_ball(P.read_mem(pid, pb, P.BALL_SIZE))
    print(f"written: A state={ra['state']}   B pos=({rb['x']:.3f},{rb['y']:.3f})")

    # let it settle with the gate open, so nothing is mid-flight on release
    t = time.time()
    while time.time() - t < 2.0:
        time.sleep(0.1)

    injected = {p: P.parse_ball(P.read_mem(pid, p, P.BALL_SIZE)) for p in (pa, pb)}
    print(f"at release: A state={injected[pa]['state']} "
          f"pos=({injected[pa]['x']:.3f},{injected[pa]['y']:.3f})   "
          f"B pos=({injected[pb]['x']:.3f},{injected[pb]['y']:.3f})")

    P.sh("pkill -9 -f holdbyte")
    P.write_mem(pid, X22, saved_flag)
    print(f"\ngate released, flag={P.read_mem(pid, X22, 1)[0]:#04x}\nwatching...\n")

    for i in range(int(WATCH / 1.5) + 1):
        time.sleep(1.5)
        na = P.parse_ball(P.read_mem(pid, pa, P.BALL_SIZE))
        nb = P.parse_ball(P.read_mem(pid, pb, P.BALL_SIZE))
        print(f"  t+{1.5 * (i + 1):5.1f}s   A: state={na['state']} "
              f"pos=({na['x']:8.3f},{na['y']:8.3f})   "
              f"B: state={nb['state']} pos=({nb['x']:8.3f},{nb['y']:8.3f})")

    fa = P.parse_ball(P.read_mem(pid, pa, P.BALL_SIZE))
    fb = P.parse_ball(P.read_mem(pid, pb, P.BALL_SIZE))
    a_state_held = fa["state"] == 4
    b_pos_held = abs(fb["x"]) < 1e-6 and abs(fb["y"]) < 1e-6
    a_pos_held = abs(fa["x"] - injected[pa]["x"]) < 1e-6

    print(f"\n  A state field held at 4 : {a_state_held}")
    print(f"  B position held at (0,0): {b_pos_held}")
    print(f"  A position held          : {a_pos_held}")
    if a_state_held and b_pos_held:
        print("\nVERDICT: object balls ARE writable and the game keeps them. Only the")
        print("cue is owned by the engine, so committing a rack is possible and the")
        print("cue is the sole remaining obstacle.")
    elif a_state_held or b_pos_held:
        print("\nVERDICT: PARTIAL -- one of the two fields is owned, one is not.")
    else:
        print("\nVERDICT: the engine reconciles object balls too. Nothing is")
        print("committable and the simulator predicts only.")
finally:
    for p, blob in gold.items():
        P.write_mem(pid, p, blob)
    P.sh("pkill -9 -f holdbyte")
    P.write_mem(pid, X22, saved_flag)
    print(f"\nrestored {len(gold)} balls and the gate byte")