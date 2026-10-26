"""Is the forked oracle converged for a MATRIX of shots, not just one?

The single-shot dt probe proved one trajectory was converged.  That is not the
same as "the oracle is trustworthy": convergence can fail locally where a shot
grazes a ball, kisses a cushion at a shallow angle, or spins hard.  This sweeps
angles, powers and spins and reports the worst drift across ALL of them, so the
claim is "converged everywhere I measured" rather than "converged once".

    python3 probes/convergence_matrix.py [--pid N] [--quick]

Exit status is 0 only if EVERY shot in the matrix is converged.
"""
import argparse
import itertools
import math
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import predict_shot as P                        # noqa: E402
import sample_traj as ST                        # noqa: E402
import game.engine_verifier as EV               # noqa: E402


def drift_between(f1, f2):
    """Largest rest-position difference between two final-rack maps."""
    drift, worst = 0.0, None
    for bid, p in f1.items():
        q = f2.get(bid)
        if not q:
            continue
        d = math.hypot(p[0] - q[0], p[1] - q[1])
        if d > drift:
            drift, worst = d, bid
    return drift, worst


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pid", type=int, default=None)
    ap.add_argument("--quick", action="store_true",
                    help="fewer shots (still covers angle/power/spin/none)")
    args = ap.parse_args()

    pids = P.sh("pidof %s" % P.PKG).split()
    if not pids:
        raise SystemExit("the game is not running")
    pid = args.pid or int(pids[0])
    base = P.engine_base(pid)
    if not base:
        raise SystemExit("could not read the engine base (device attached?)")
    step, fetch = P.find_step_and_fetch(pid, base)
    tid, _ = P.pick_physics_tid(pid, base, step)
    array = P.cached_array(pid, step)
    engine, _ = ST.live_step_args(pid, tid, step)
    print("pid=%d step=%#x array=%#x table=%#x" % (pid, step, array, engine))

    # A shot here is "a velocity at state 1", which is what takeShot writes.
    # Angles cover direct, cut, thin and cushion-bound lines; powers cover the
    # stub-to-break range; spins exercise the two live spin axes and zero.
    angles = (0.0, 37.0, 90.0, 143.0, 211.0, 305.0)
    powers = (120.0, 400.0)
    spins = ([0.0, 0.0, 0.0], [0.0, 40.0, 0.0], [35.0, 0.0, 0.0])
    if args.quick:
        angles = (0.0, 143.0)
        powers = (120.0,)
        spins = spins[:2]

    combos = list(itertools.product(angles, powers, spins))
    print("%d shots in the matrix\n" % len(combos))

    v = EV.Verifier(pid, tid, step, fetch, array, engine, timeout_s=25.0)
    rows = []
    try:
        for ang, pwr, spin in combos:
            rad = math.radians(ang)
            vx = pwr * math.cos(rad)
            vy = pwr * math.sin(rad)
            base_req = {"vx": vx, "vy": vy, "spin": list(spin), "trace": False, "max_secs": 25.0}
            try:
                coarse = v.verify(dict(base_req))                    # dt
                fine = v.verify(dict(base_req, dt=EV.DT / 2.0))       # dt/2
                d, worst = drift_between(coarse.get("finals") or {},
                                         fine.get("finals") or {})
                ok = d <= EV.CONVERGE_EPS
                rows.append((ang, pwr, tuple(spin), coarse.get("ticks"),
                             d, worst, ok))
            except Exception as exc:                # noqa: BLE001 - keep sweeping
                rows.append((ang, pwr, tuple(spin), None, None,
                             str(exc)[:34], False))
    finally:
        v.close()

    print("%-7s %-7s %-20s %-7s %-10s %s"
          % ("angle", "power", "spin", "ticks", "drift", "verdict"))
    for ang, pwr, spin, ticks, d, worst, ok in rows:
        dtxt = "%.4f" % d if d is not None else "-"
        print("%-7.1f %-7.0f %-20s %-7s %-10s %s%s"
              % (ang, pwr, str(spin), ticks, dtxt,
                 "AGREE" if ok else "DIFFER",
                 "" if ok else "  (%s)" % (worst,)))

    good = [r for r in rows if r[6]]
    drifts = [r[4] for r in rows if r[4] is not None]
    print("\n%d/%d shots converged" % (len(good), len(rows)))
    if drifts:
        print("worst drift across the matrix: %.4f units (tolerance %.2f, "
              "ball radius 3.80)" % (max(drifts), EV.CONVERGE_EPS))
    return 0 if len(good) == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
