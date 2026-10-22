"""Ask the engine where EVERY ball goes, then report each one's direction.

    python3 ask_traj.py --vx 600 --vy 0
    python3 ask_traj.py --vx -423.5 --vy 152.2 --json /tmp/ask.json

WHAT THIS IS.  `sample_traj.py` already does the hard part: it copies the 16 ball
structs into one contiguous malloc block, repoints the engine's ball array at the
copies, fires the shot there, and samples all 16 balls at ~10.9 kHz with
readsnap.  The real table is never written.  What it does NOT do is answer the
question a caller actually has -- "which way does each ball go, and did it end
up in a pocket".

This wrapper runs that one simulation and turns its per-ball samples into that
answer:

    ball  id    direction_deg   speed   travelled   end (x,y)          state
     1    1        -23.5        230.6      91.4     ( 81.2, -33.7)     on table
     2    1        120.1         38.2      12.9     (-70.1,  40.2)     POTTED

DIRECTION is taken from the FIRST sample whose velocity is above rest, measured
after the shot starts.  That is the ball's launch direction -- the thing the
caller wants -- not its final resting heading, which is whatever it happened to
be doing when it decelerated.  A ball that never moves has no direction and is
reported as "still", not as 0 degrees.

STATE 4 is the engine's potted sentinel.  A ball whose state reaches 4 during the
run is reported POTTED; the pocket is the last position it held before that.

READ-ONLY apart from the simulated shot, which lands on the clones.
"""
import argparse
import json
import math
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

REST_V = 0.5          # |v| at or under this is at rest, in engine units
POCKET_STATE = 4


def log(m):
    print(m, flush=True)


def direction(samples):
    """(deg, speed, first_moving_index) from a ball's samples, or None if still.

    The samples are [t_ms, x, y, vx, vy, state].  The FIRST moving sample is the
    launch direction; later ones have already been bent by collisions.
    """
    for i, s in enumerate(samples):
        t, x, y, vx, vy, st = s
        sp = math.hypot(vx, vy)
        if sp > REST_V:
            return math.degrees(math.atan2(vy, vx)), sp, i
    return None


def potted_at(samples):
    """The first sample whose state is the pocket sentinel, or None."""
    for s in samples:
        if int(s[5]) == POCKET_STATE:
            return s
    return None


def report(traj):
    """The trajectory JSON -> a list of per-ball answers."""
    rows = []
    for b in traj["balls"]:
        samples = b.get("samples") or []
        if not samples:
            rows.append({"id": b.get("id"), "status": "no samples"})
            continue
        start = b.get("start") or [samples[0][1], samples[0][2]]
        pot = potted_at(samples)
        d = direction(samples)
        last = samples[-1]
        if pot is not None:
            # The pocket is where it was just before the state flipped.
            idx = samples.index(pot)
            pock = samples[max(0, idx - 1)]
            end = (pock[1], pock[2])
            status = "POTTED"
        else:
            end = (last[1], last[2])
            status = "on table" if int(last[5]) == 1 else "state %s" % last[5]
        travelled = math.hypot(end[0] - start[0], end[1] - start[1])
        row = {
            "id": b.get("id"),
            "start": [round(start[0], 3), round(start[1], 3)],
            "end": [round(end[0], 3), round(end[1], 3)],
            "travelled": round(travelled, 3),
            "status": status,
        }
        if d is None:
            row["direction_deg"] = None
            row["status_note"] = "never moved above rest"
        else:
            deg, sp, _ = d
            row["direction_deg"] = round(deg, 1)
            row["launch_speed"] = round(sp, 1)
        rows.append(row)
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vx", type=float, default=600.0)
    ap.add_argument("--vy", type=float, default=0.0)
    ap.add_argument("--shooter", default="-63.5,0")
    ap.add_argument("--target", type=int, default=None)
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--json", default="/tmp/ask_traj.json")
    ap.add_argument("--raw", default="/tmp/ask_traj_raw.json",
                    help="where sample_traj writes its raw trajectory")
    args = ap.parse_args()

    cmd = [sys.executable, os.path.join(HERE, "sample_traj.py"),
           "--shooter", args.shooter,
           "--quick", "--timeout", str(args.timeout),
           "--vx", "%.4f" % args.vx, "--vy", "%.4f" % args.vy,
           "--out", args.raw]
    if args.target is not None:
        cmd += ["--target", str(args.target)]
    log("running one simulation: v=(%.2f, %.2f) from %s"
        % (args.vx, args.vy, args.shooter))
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    txt = r.stdout + r.stderr
    if r.returncode != 0:
        log("the simulation did not complete:")
        log(txt[-1500:])
        return 1
    try:
        traj = json.load(open(args.raw))
    except (OSError, ValueError):
        log("the simulation did not write a trajectory. Its output was:")
        log(txt[-1500:])
        return 1

    rows = report(traj)
    moved = [r for r in rows if r.get("direction_deg") is not None]
    potted = [r for r in rows if r.get("status") == "POTTED"]

    log("\n%d of %d balls moved; %d potted\n" % (len(moved), len(rows), len(potted)))
    log("  %-4s %-12s %-8s %-10s %-22s %s"
        % ("ball", "direction", "speed", "travelled", "end (x, y)", "status"))
    for r in rows:
        d = ("%8.1f" % r["direction_deg"]) if r.get("direction_deg") is not None else "   still"
        sp = ("%8.1f" % r["launch_speed"]) if r.get("launch_speed") is not None else "        "
        log("  %-4s %-12s %-8s %-10s %-22s %s"
            % (r["id"], d, sp, r.get("travelled", "?"),
               "(%.1f, %.1f)" % tuple(r.get("end", (0, 0))), r.get("status")))

    json.dump({"shot": {"vx": args.vx, "vy": args.vy, "shooter": args.shooter},
               "balls": rows}, open(args.json, "w"), indent=1)
    log("\nwrote %s" % args.json)

    # The report is only meaningful if the shot actually happened.
    if not moved:
        log("NO BALL MOVED. That is a failed simulation, not an answer -- check "
            "that the game is on a table and the gate released.")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
