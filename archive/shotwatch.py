"""Poll the table until a ball moves, then record what the engine wrote.

The previous runs missed because they sampled a fixed 2 s window after a prompt and the
shot landed outside it. This inverts the trigger: sample continuously and START RECORDING
the instant any ball's position changes. Then it does not matter when the shot happens
within the poll budget.

Cost control. Each snapshot is 16 adb reads, about 10 s of wall clock for a full pass --
too slow to catch a shot in progress. So poll POSITIONS ONLY, one read per ball, which is
16 reads per pass, and only pull the full 384-byte struct once movement is detected.
Even so, a full pass is slow, so the window is generous: the trigger is "some ball moved
since the last pass", and once it fires we hold and record densely.

If a pass is too slow to catch motion at all, that shows up as "no movement in N passes"
and the honest conclusion is that adb latency is the limit, not the game.

Read-only apart from the gate, which the Gate harness releases.
"""
import struct
import sys
import time

sys.path.insert(0, "/home/bld/fridaHooker")
import predict_shot as P

GHIDRA_BASE = 0x7885273000
FETCH = 0x7888D07F50
SZ = 0x180
BUDGET = 180.0
PASS_GAP = 0.0

pid = P.sh(f"pidof {P.PKG}").split()[0]
base = P.engine_base(pid)
delta = base - GHIDRA_BASE
step, _ = P.find_step_and_fetch(pid, base)
P.PHYS_TID, _ = P.pick_physics_tid(pid, base, step)
print(f"pid={pid} base={base:#x} tid={P.PHYS_TID}", flush=True)
print(f"watching for up to {BUDGET:.0f}s. FIRE A SHOT ANY TIME.\n", flush=True)

with P.Gate(pid, secs=int(BUDGET) + 200, verbose=False) as g:
    addrs = sorted(g._gold)
    ids = {p: P.parse_ball(g._gold[p])["id"] for p in addrs}
    cue = min(addrs, key=lambda p: P.parse_ball(g._gold[p])["x"])

    def positions():
        out = {}
        for p in addrs:
            blob = P.read_mem(pid, p, 0x30)
            if blob is None:
                continue
            out[p] = struct.unpack_from("<dd", blob, P.BALL_POS)
        return out

    prev = positions()
    cb = P.parse_ball(g._gold[cue])
    print(f"cue is id {cb['id']} at ({cb['x']:.2f},{cb['y']:.2f})\n", flush=True)

    t0 = time.time()
    passes = 0
    fired = False

    while time.time() - t0 < BUDGET:
        passes += 1
        g.require_gate()
        now = positions()

        moved = [p for p in now if p in prev and now[p] != prev[p]]
        el = time.time() - t0

        if moved:
            fired = True
            print(f"\n*** MOVEMENT DETECTED at t+{el:.1f}s "
                  f"(pass {passes}), {len(moved)} balls ***", flush=True)
            for p in moved[:5]:
                print(f"    id {ids[p]:>2}: ({prev[p][0]:8.3f},{prev[p][1]:7.3f}) "
                      f"-> ({now[p][0]:8.3f},{now[p][1]:7.3f})", flush=True)

            print("\nrecording the struct densely for 3 s...", flush=True)
            series = {p: [] for p in addrs}
            t1 = time.time()
            while time.time() - t1 < 3.0:
                for p in addrs:
                    b = P.read_mem(pid, p, SZ)
                    if b is not None:
                        series[p].append(b)
                time.sleep(0.02)

            print("\n=== what moved, per ball ===")
            for p in addrs:
                s = series[p]
                if len(s) < 2:
                    continue
                ch = [o for o in range(0, SZ - 8, 8)
                      if len({struct.unpack_from("<Q", x, o)[0] for x in s}) > 1]
                if ch:
                    print(f"  id {ids[p]:>2}: {len(ch)} offsets -> "
                          + ", ".join(hex(o) for o in ch[:10]))

            print(f"\n=== the cue (id {cb['id']}) in detail ===")
            cs = series[cue]
            ch = [o for o in range(0, SZ - 8, 8)
                  if len({struct.unpack_from("<Q", x, o)[0] for x in cs}) > 1]
            for off in ch:
                vals = [struct.unpack_from("<d", x, off)[0] for x in cs[:7]]
                tag = ""
                if off in (P.BALL_POS, P.BALL_POS + 8):
                    tag = "  <- BALL_POS"
                if off in (P.BALL_VEL, P.BALL_VEL + 8):
                    tag = "  <- assumed BALL_VEL"
                vs = "  ".join(f"{v:10.4g}" for v in vals)
                print(f"  +{off:#06x}  {vs}{tag}")

            print("\n=== offsets that DECAY (velocity under drag) ===")
            for off in ch:
                m = [abs(struct.unpack_from("<d", x, off)[0]) for x in cs]
                m = [v for v in m if v == v and v < 1e5]
                if len(m) >= 3 and m[-1] < m[0] * 0.98:
                    print(f"  +{off:#06x}: " + "  ".join(f"{v:9.4g}" for v in m[:7]))
            break

        prev = now
        if passes % 5 == 0:
            print(f"  t+{el:5.1f}s  pass {passes}, nothing moving yet", flush=True)
        time.sleep(PASS_GAP)

    if not fired:
        print(f"\nno movement in {passes} passes over {time.time() - t0:.0f}s")
        print("If you fired, adb latency is the limit: each pass is 16 reads and by the")
        print("time it completes the shot is over. A device-side watcher would be needed.")

print("\nrestored by the Gate harness")