"""Is the forked oracle's timestep converged -- i.e. can the verdict be trusted?

The verifier feeds `step()` a dt, and step() drives its own substep loop, so dt
chooses how finely the integrator slices the shot.  A dt that is too coarse
does not merely add noise: it runs a slightly different game, and the balls come
to rest in different places.

This runs ONE shot at several dt values and reports where every ball ends up, so
"is DT right?" is a measurement rather than an assumption.  A dt is converged
when halving it no longer moves the rest positions.

    python3 probes/dt_sensitivity.py [--pid N] [--vx 120] [--vy 10]

Exit status is 0 when two consecutive dt values agree, 1 otherwise -- so this
can gate a release rather than only inform a human.
"""
import argparse
import math
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import predict_shot as P                        # noqa: E402
import sample_traj as ST                        # noqa: E402
import game.engine_verifier as EV               # noqa: E402

DTS = (0.05, 1.0 / 30.0, 1.0 / 60.0, 1.0 / 120.0)
AGREE_EPS = 0.05                    # world units; a ball radius is 3.80


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pid", type=int, default=None)
    ap.add_argument("--vx", type=float, default=120.0)
    ap.add_argument("--vy", type=float, default=10.0)
    args = ap.parse_args()

    pids = P.sh("pidof %s" % P.PKG).split()
    if not pids and not args.pid:
        raise SystemExit("the game is not running")
    pid = args.pid or int(pids[0])
    base = P.engine_base(pid)
    if not base:
        raise SystemExit("could not read the engine base -- is the device attached?")
    step, fetch = P.find_step_and_fetch(pid, base)
    tid, _ = P.pick_physics_tid(pid, base, step)
    array = P.cached_array(pid, step)
    engine, _ = ST.live_step_args(pid, tid, step)
    print("pid=%d step=%#x array=%#x table=%#x" % (pid, step, array, engine))

    rows = []
    for dt in DTS:
        v = EV.Verifier(pid, tid, step, fetch, array, engine, timeout_s=20.0)
        try:
            out = v.verify({"vx": args.vx, "vy": args.vy, "trace": False,
                            "dt": dt})
            rows.append((dt, out.get("ticks"), out.get("sim_secs"),
                         out.get("moved") or [], out.get("potted") or [],
                         out.get("finals") or {}))
        except Exception as exc:                # noqa: BLE001 - report, continue
            rows.append((dt, None, None, [], [], {"__err__": str(exc)[:60]}))
        finally:
            v.close()

    print("\n%-10s %-7s %-9s %s" % ("dt", "ticks", "sim_secs", "outcome"))
    for dt, ticks, secs, moved, potted, _ in rows:
        print("%-10.5f %-7s %-9s moved=%s potted=%s"
              % (dt, ticks, secs, moved, potted))

    # Compare each pair of neighbours and report the largest endpoint drift.
    print("\n%-22s %-9s %s" % ("dt pair", "max drift", "verdict"))
    converged_pairs = 0
    for (dt1, _, _, _, _, f1), (dt2, _, _, _, _, f2) in zip(rows, rows[1:]):
        if "__err__" in f1 or "__err__" in f2:
            print("%-22s %-9s %s" % ("%.4f -> %.4f" % (dt1, dt2), "-", "ERROR"))
            continue
        drift, worst = 0.0, None
        for bid, p in f1.items():
            q = f2.get(bid)
            if not q:
                continue
            d = math.hypot(p[0] - q[0], p[1] - q[1])
            if d > drift:
                drift, worst = d, bid
        ok = drift <= AGREE_EPS
        converged_pairs += ok
        print("%-22s %-9.4f %s%s"
              % ("%.4f -> %.4f" % (dt1, dt2), drift,
                 "AGREE" if ok else "DIFFER",
                 "" if ok else " (ball %s)" % worst))

    if converged_pairs:
        print("\n%d neighbouring pair(s) agree within %.2f units: the integrator "
              "has converged in that range." % (converged_pairs, AGREE_EPS))
        return 0
    print("\nNO dt pair agrees -- the oracle is not converged, do not trust it.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
