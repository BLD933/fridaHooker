"""Is +0x30 the velocity? The snapshot says yes -- check it against a write.

Evidence from the recorded shot: ball 14 sits at rest with +0x30 = (320.15, 74.17),
and across snapshots it decays 320.15 -> 315.37 -> 314.42 while position grows. That is
a velocity under drag, at the offset this project has been writing all along.

So the "BALL_VEL is an output" conclusion was wrong. It rested on a readback taken 150 ms
after the write, which cannot distinguish "the engine rejected it" from "drag has since
acted on it". A resting ball already carrying 320 units of velocity is the piece that was
missing: every write in this project was fighting an existing velocity, and what looked
like a sign flip was the engine's own shot state winning.

Test it properly. Write a velocity to a ball that is genuinely AT REST -- velocity
magnitude near zero -- and read it back immediately and then over the next second. If it
decays smoothly rather than being overwritten, the field is an input and the earlier
write failures were a magnitude problem, not a permissions problem.

That reframes aiming entirely: the ball has to be stopped first, then given a velocity,
rather than being fired while already moving.

Read-only apart from the single write, which the Gate harness undoes.
"""
import struct
import sys
import time

sys.path.insert(0, "/home/bld/fridaHooker")
import predict_shot as P

pid = P.sh(f"pidof {P.PKG}").split()[0]
base = P.engine_base(pid)
step, _ = P.find_step_and_fetch(pid, base)
TID = int(sys.argv[1]) if len(sys.argv) > 1 else 11246
P.PHYS_TID = TID
print(f"pid={pid} tid={TID}\n", flush=True)

with P.Gate(pid, secs=200, verbose=False, tid=TID) as g:
    cur = {p: P.parse_ball(g._gold[p]) for p in g._gold}

    print("current velocity of every ball (magnitude is what matters):")
    resting = []
    for p in sorted(cur, key=lambda x: cur[x]["id"]):
        b = cur[p]
        mag = (b["vx"] ** 2 + b["vy"] ** 2) ** 0.5
        tag = "   <- genuinely at rest" if mag < 1.0 else ""
        print(f"  id {b['id']:>2}  v=({b['vx']:9.3f},{b['vy']:9.3f})  |v|={mag:9.3f}{tag}")
        if mag < 1.0:
            resting.append(p)

    if not resting:
        print("\nno ball is at rest -- every one still carries velocity. That is itself")
        print("the finding: a resting table still has non-zero +0x30, so a write into a")
        print("moving ball is competing with the engine rather than replacing it.")
        raise SystemExit(0)

    target = resting[0]
    tb = cur[target]
    print(f"\nusing ball id {tb['id']} @{target:#x}, currently |v| < 1.0")
    print(f"  +0x30 before: ({tb['vx']:.6f},{tb['vy']:.6f})")

    print(f"\nwriting (150.0, -90.0) and reading back immediately")
    P.write_mem(pid, target + P.BALL_VEL, struct.pack("<dd", 150.0, -90.0))

    rb = P.parse_ball(P.read_mem(pid, target, P.BALL_SIZE))
    print(f"  +0 ms : ({rb['vx']:.6f},{rb['vy']:.6f})")
    if abs(rb["vx"] - 150.0) > 1e-6 or abs(rb["vy"] + 90.0) > 1e-6:
        print("  THE WRITE DID NOT LAND")
    else:
        print("  EXACT -- the write survived")

    print("\n  following it for 2 s:")
    for i in range(8):
        time.sleep(0.25)
        b = P.parse_ball(P.read_mem(pid, target, P.BALL_SIZE))
        mag = (b["vx"] ** 2 + b["vy"] ** 2) ** 0.5
        print(f"    t+{0.25 * (i + 1):4.2f}s  v=({b['vx']:9.4f},{b['vy']:9.4f})  "
              f"|v|={mag:9.4f}   pos=({b['x']:9.3f},{b['y']:9.3f})")

    print("\nIf |v| shrank smoothly and position moved, +0x30 is an INPUT: the engine")
    print("integrates what we write. The earlier failures were writes into balls that")
    print("were already moving, so the engine's own shot state overrode them.")

print("\nrestored by the Gate harness")