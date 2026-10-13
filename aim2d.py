"""aim2d.py -- map injected velocity to where the cue ends up.

aim.py did one axis and found distance is monotonic in vx over open table. This does the
2D relation, because that is what an aiming aid actually needs: not "send it fast" but
"send it to here".

Method, and why each step is there:

  * x22 is found by probing step, never hardcoded -- it moves between builds.
  * The gate byte is held for the whole sweep by holdbyte, which is SIGALRM-bounded.
  * Only balls that actually moved get restored between points. Restoring all 16 every
    time is 16 adb round-trips per grid point; restoring only what changed makes a clean
    shot free, and a break costs one write.
  * The array is verified before each point. It can be reallocated, and restoring to a
    stale pointer would write into freed memory.
  * "Reached the rack" is decided by whether any OTHER ball moved, not by a coordinate
    guess. That is the actual signal.

Usage:
  aim2d.py                      default 5x5 grid
  aim2d.py --vx 0,20,40 --vy -40,0,40
  aim2d.py --steps 7           finer grid
"""
import argparse
import struct
import sys
import time

sys.path.insert(0, "/home/bld/fridaHooker")
import predict_shot as P


def find_gate_byte(pid, base, step):
    """Locate x22 at step entry. step fires even on an idle table -- only the body is
    gated -- so this works with no gesture."""
    P.PHYS_TID, hits = P.pick_physics_tid(pid, base, step)
    out = P.sh(f"timeout 20 /data/local/tmp/rdwatch {P.PHYS_TID} {step:x} "
               f"{(1 << 1):#x} 15 1 2>&1", timeout=40)
    for line in out.splitlines():
        if "x1=" in line:
            return int(line.split("x1=")[1].split()[0], 16)
    raise SystemExit("step did not trap -- cannot locate the gate byte")


def capture_array(fetch):
    out = P.sh(f"timeout 25 /data/local/tmp/rdwatch {P.PHYS_TID} {fetch:x} "
               f"{(1 << 8):#x} 15 1 2>&1", timeout=45)
    arr, _, traps = P.parse_probe(out)
    if not traps or not arr:
        raise SystemExit("fetch did not trap -- the gate is not open")
    return arr


def settle(pid, cue, limit):
    """Poll until the cue stops. Returns the final parsed ball."""
    t = time.time()
    while time.time() - t < limit:
        b = P.parse_ball(P.read_mem(pid, cue, P.BALL_SIZE))
        if abs(b["vx"]) < 1e-3 and abs(b["vy"]) < 1e-3:
            return b
        time.sleep(0.05)
    return P.parse_ball(P.read_mem(pid, cue, P.BALL_SIZE))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vx", default="0,20,40,60,80")
    ap.add_argument("--vy", default="-60,-30,0,30,60")
    ap.add_argument("--settle", type=float, default=4.0)
    ap.add_argument("--check", action="store_true",
                    help="repeat one point to confirm the engine is deterministic")
    args = ap.parse_args()

    vxs = [float(v) for v in args.vx.split(",")]
    vys = [float(v) for v in args.vy.split(",")]

    pid = P.sh(f"pidof {P.PKG}").split()[0]
    base = P.engine_base(pid)
    step, fetch = P.find_step_and_fetch(pid, base)

    x22 = find_gate_byte(pid, base, step)
    saved_flag = P.read_mem(pid, x22, 1)
    saved_dt = P.read_mem(pid, x22 + 8, 8)
    print(f"pid={pid} tid={P.PHYS_TID} gate byte at {x22:#x} "
          f"(= {saved_flag[0]:#04x})")

    P.root(f"nohup /data/local/tmp/holdbyte {pid} {x22:X} 01 900 >/dev/null 2>&1 &")
    time.sleep(1.2)
    if P.read_mem(pid, x22, 1)[0] != 1:
        raise SystemExit("the gate byte did not stick -- aborting before the sweep")

    arr = capture_array(fetch)
    print(f"array={arr:#x}\n")

    gold = {p: blob for p, blob, _ in P.snapshot(pid, arr)}
    cue = next(p for p, _, b in P.snapshot(pid, arr) if b["id"] == 0)
    start = P.parse_ball(gold[cue])
    print(f"cue at {cue:#x} starting ({start['x']:.3f},{start['y']:.3f}), "
          f"{len(gold)} balls\n")

    rows = []
    try:
        header = f"{'vy\\vx':>8}" + "".join(f"{v:>10.0f}" for v in vxs)
        print(header)
        print("-" * len(header))

        for vy in vys:
            row = []
            for vx in vxs:
                # verify the array is still the one we snapshotted
                if P.read_mem(pid, cue, 8) != gold[cue][:8]:
                    arr = capture_array(fetch)
                    gold = {p: blob for p, blob, _ in P.snapshot(pid, arr)}
                    cue = next(p for p, _, b in P.snapshot(pid, arr) if b["id"] == 0)

                P.write_mem(pid, cue + P.BALL_VEL, struct.pack("<dd", vx, vy))
                b = settle(pid, cue, args.settle)

                # did anything else move? that is what "reached the rack" means
                touched = 0
                for p, blob in gold.items():
                    if p == cue:
                        continue
                    if P.read_mem(pid, p, P.BALL_SIZE) != blob:
                        touched += 1
                        P.write_mem(pid, p, blob)

                dist = ((b["x"] - start["x"]) ** 2 + (b["y"] - start["y"]) ** 2) ** 0.5
                row.append((b["x"], b["y"], dist, touched, b["state"]))
                P.write_mem(pid, cue, gold[cue])

            cells = []
            for (fx, fy, d, t, st) in row:
                mark = "*" if t else ("#" if st == P.STATE_ONTABLE else "O")
                cells.append(f"{d:9.1f}{mark}")
            print(f"{vy:8.0f}" + "".join(f"{c:>10s}" for c in cells))
            rows.append((vy, row))

        print("\n  #  cue stopped in open table        *  reached the rack (n balls moved)")
        print("  O  cue pocketed")

        # where it ends up, not just how far
        print("\nfinal position (x, y):")
        print(header)
        print("-" * len(header))
        for vy, row in rows:
            print(f"{vy:8.0f}" + "".join(f"{fx:>5.0f},{fy:<5.0f}" for fx, fy, *_ in row))

        # reach map -- a 2D field, not a row of bars. One glyph per grid point, shaded
        # by distance, so the shape of the relation is visible at a glance.
        glyphs = " .:-=+*#%@"
        hi = max((d for _, row in rows for _, _, d, _, _ in row), default=1.0) or 1.0
        print("\nreach map (shaded by distance travelled, '@' = furthest, "
              "' ' = none):")
        print(f"{'':>8}" + "".join(f"{v:>3.0f}" for v in vxs))
        for vy, row in rows:
            line = ""
            for _, _, d, t, st in row:
                if st != P.STATE_ONTABLE:
                    line += " O"
                    continue
                n = int(d / hi * (len(glyphs) - 1))
                g = glyphs[n] if d > 0 else "."
                if t:
                    g = "*"          # reached the rack -- the interesting cells
                line += f"{g:>3}"
            print(f"{vy:>8}" + line)
        print(f"\n  shaded range 0..{hi:.1f} units, ' ' = no movement")

        if args.check:
            print("\ndeterminism check -- repeating vx=%.0f vy=%.0f" % (vxs[0], vys[0]))
            first = None
            for i in range(2):
                P.write_mem(pid, cue + P.BALL_VEL, struct.pack("<dd", vxs[0], vys[0]))
                b = settle(pid, cue, args.settle)
                for p, blob in gold.items():
                    if p != cue and P.read_mem(pid, p, P.BALL_SIZE) != blob:
                        P.write_mem(pid, p, blob)
                P.write_mem(pid, cue, gold[cue])
                got = (round(b["x"], 3), round(b["y"], 3))
                print(f"  run {i + 1}: ({got[0]:.3f},{got[1]:.3f})")
                if first is None:
                    first = got
                elif got != first:
                    print("  NOT deterministic -- results depend on frame timing")
    finally:
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.5)
        for p, blob in gold.items():
            P.write_mem(pid, p, blob)
        P.write_mem(pid, x22, saved_flag)
        P.write_mem(pid, x22 + 8, saved_dt)
        print(f"\nrestored {len(gold)} balls, the gate byte and the dt")


if __name__ == "__main__":
    main()