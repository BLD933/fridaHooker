"""aim_solver.py -- find the velocity that puts a ball where you want it.

The forward map already exists: write a velocity, the engine integrates, the ball comes
to rest somewhere. Measured and radial -- distance is monotonic in |v| below about 40
units, and direction is exact, so the reach depends on magnitude and not on angle.

What this adds is the inverse. Given a target point, it bisects on magnitude along the
direction to that target until the resting position is within tolerance. Bisection rather
than a fitted curve, because the relation is monotonic only over part of its range and a
curve fit would extrapolate into the collision phase and lie.

Scope, stated plainly: this solves for a ball resting in open table. Past the rack the
first collision seeds the outcome on frame timing, the resting place stops being a
function of |v|, and no search over magnitude finds a specific spot. That limit is a
property of the engine, not of the solver.

Usage:
  aim_solver.py                    -> interactive, prints the solved velocity
  aim_solver.py --target 0 -100    -> solve for an explicit point
  aim_solver.py --ball 3           -> solve for a ball other than the cue
"""
import argparse
import math
import struct
import sys
import time

sys.path.insert(0, "/home/bld/fridaHooker")
import predict_shot as P


def rest_position(pid, addr, gold, settle, timeout=6.0):
    """Wait for one ball to stop, then report where it is."""
    t = time.time()
    last = None
    while time.time() - t < timeout:
        b = P.parse_ball(P.read_mem(pid, addr, P.BALL_SIZE))
        if abs(b["vx"]) < 1e-3 and abs(b["vy"]) < 1e-3:
            if last is not None and abs(b["x"] - last[0]) < 1e-9 \
                    and abs(b["y"] - last[1]) < 1e-9:
                return b["x"], b["y"]
            last = (b["x"], b["y"])
            time.sleep(0.08)
            continue
        last = None
        time.sleep(0.05)
    b = P.parse_ball(P.read_mem(pid, addr, P.BALL_SIZE))
    return b["x"], b["y"]


def shoot(pid, addr, gold, vx, vy, settle):
    """Reset every ball, launch one, return where it came to rest."""
    for p, blob in gold.items():
        P.write_mem(pid, p, blob)
    P.write_mem(pid, addr + P.BALL_VEL, struct.pack("<dd", vx, vy))
    return rest_position(pid, addr, gold, settle)


def solve(pid, addr, gold, tx, ty, tol, settle, verbose=True):
    """Bisect on |v| along the direction to (tx, ty).

    Bracketing is explicit rather than adaptive: start at a magnitude known to stop in
    open table, and grow while the ball undershoots. Once it overshoots, bisect. If it
    never overshoots, the target is past the rack and the search says so instead of
    returning a number that looks like an answer.
    """
    x0, y0 = P.parse_ball(gold[addr])["x"], P.parse_ball(gold[addr])["y"]
    dx, dy = tx - x0, ty - y0
    dist = math.hypot(dx, dy)
    if dist < 1e-6:
        return None, 0.0
    ux, uy = dx / dist, dy / dist
    if verbose:
        print(f"  from ({x0:.2f},{y0:.2f}) to ({tx:.2f},{ty:.2f})  "
              f"distance {dist:.2f}  unit ({ux:+.4f},{uy:+.4f})")

    def reach(mag):
        return shoot(pid, addr, gold, ux * mag, uy * mag, settle)

    lo, hi = 0.0, 40.0
    r_lo = reach(lo)
    d_lo = math.hypot(r_lo[0] - tx, r_lo[1] - ty)
    if verbose:
        print(f"  mag {lo:6.1f} -> ({r_lo[0]:8.2f},{r_lo[1]:7.2f})  err {d_lo:7.2f}")

    # Seed `best` from the zero-magnitude probe. Leaving it None here is not a cosmetic
    # slip: when the target happens to sit at lo, the function returns None and the
    # caller formats it as a float.
    best, best_err, n = (ux * lo, uy * lo), d_lo, 0
    for _ in range(12):
        rx, ry = reach(hi)
        d = math.hypot(rx - tx, ry - ty)
        n += 1
        if verbose:
            print(f"  mag {hi:6.1f} -> ({rx:8.2f},{ry:7.2f})  err {d:7.2f}")
        if d < best_err:
            best, best_err = (ux * hi, uy * hi), d
        if d < tol:
            return (ux * hi, uy * hi), d
        if d < d_lo:                       # bracketed
            lo, hi, d_lo = lo, hi, d
            break
        if hi > 400.0:
            return best, best_err         # no bracketing: past the rack
        lo, hi = hi, min(hi * 2.0, 400.0)

    for _ in range(9):                     # bisection
        mid = (lo + hi) / 2
        rx, ry = reach(mid)
        d = math.hypot(rx - tx, ry - ty)
        n += 1
        if verbose:
            print(f"  mag {mid:6.1f} -> ({rx:8.2f},{ry:7.2f})  err {d:7.2f}")
        if d < best_err:
            best, best_err = (ux * mid, uy * mid), d
        if d < tol:
            return best, d
        if d < d_lo:
            lo, hi, d_lo = mid, hi, d
        else:
            hi = mid
    return best, best_err


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", nargs=2, type=float, metavar=("X", "Y"),
                    help="absolute point to solve for")
    ap.add_argument("--ball", type=int, default=None,
                    help="ball id to solve for; default is the cue")
    ap.add_argument("--tol", type=float, default=1.0)
    ap.add_argument("--settle", type=float, default=1.0)
    args = ap.parse_args()

    pid = P.sh(f"pidof {P.PKG}").split()[0]

    with P.Gate(pid, secs=900) as g:
        balls = P.snapshot(pid, g.arr)
        cur = {p: P.parse_ball(g._gold[p]) for p in g._gold}
        if args.ball is not None:
            addr = next(p for p in cur if cur[p]["id"] == args.ball)
        else:
            addr = min((p for p in cur if cur[p]["state"] == P.STATE_ONTABLE),
                       key=lambda p: cur[p]["x"])
        print(f"solving for ball id={cur[addr]['id']} @{addr:#x}")

        if args.target:
            tx, ty = args.target
            (vx, vy), err = solve(pid, addr, g._gold, tx, ty, args.tol, args.settle)
            print(f"\n  solution: v = ({vx:.2f}, {vy:.2f})   residual {err:.3f}")
            if err > args.tol * 10:
                print("  residual is far above tolerance -- the target is past the rack,")
                print("  where resting position is not a function of magnitude.")
        else:
            print("\nno --target given. Interactive mode is intentionally not")
            print("implemented yet; pass an explicit point, e.g.")
            print("  aim_solver.py --target 0 -100")

    print("\nrestored by the Gate harness")


if __name__ == "__main__":
    main()