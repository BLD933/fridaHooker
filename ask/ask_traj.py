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
BALL_R = 3.80048      # the engine's radius (docs/LIVE-PHYSICS.md:116)
HL, HW = 127.0, 63.5
POCKETS = [(-HL, -HW), (HL, -HW), (-HL, HW), (HL, HW), (0.0, -HW), (0.0, HW)]
# A potted ball is not obliged to be exactly at a pocket MOUTH when its state flips: the
# engine carries it down the pocket line afterwards. So this is a sanity bound, not a
# coincidence test. Three ball diameters is generous against the documented travel and
# still catches a state-4 that has nothing to do with a pocket.
POCKET_SANE = 3 * 2 * BALL_R


def log(m):
    print(m, flush=True)


def direction(samples):
    """(deg, speed, first_moving_index) from a ball's samples, or None if still.

    The samples are [t_ms, x, y, vx, vy, state].  The FIRST moving sample is the
    launch direction; later ones have already been bent by collisions.

    MOTION IS POSITION, NOT VELOCITY. This used to return the first sample whose
    VELOCITY was above rest -- and the velocity field still holds whatever was written
    into the clone, even when the engine never stepped it. A run that did not fire then
    reported "direction 90.0, speed 250.0, travelled 0.0": the requested shot echoed
    back as if it were an answer. Requiring the position to have actually changed makes
    a ball the engine never moved report "still".
    """
    for i, s in enumerate(samples):
        t, x, y, vx, vy, st = s
        sp = math.hypot(vx, vy)
        if sp <= REST_V:
            continue
        if i == 0:
            continue                     # no earlier sample to have moved from
        p = samples[i - 1]
        if math.hypot(x - p[1], y - p[2]) > 1e-9:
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
    # A ball that was already in a pocket when the shot was asked is PARKED outside
    # the rail by sample_traj. The engine still nudges it a few units, which without
    # this reads as "on table, moved 4.9 units" -- physics that is not part of the shot.
    parked = set(traj.get("parked") or [])
    rows = []
    for b in traj["balls"]:
        samples = b.get("samples") or []
        if not samples:
            rows.append({"id": b.get("id"), "status": "no samples"})
            continue
        if b.get("id") in parked:
            rows.append({"id": b.get("id"), "status": "parked (was in a pocket)",
                         "start": None, "end": None, "travelled": 0.0})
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
    ap.add_argument("--vx", type=float, default=None,
                    help="shot velocity x (overrides --aim)")
    ap.add_argument("--vy", type=float, default=None,
                    help="shot velocity y (overrides --aim)")
    ap.add_argument("--aim", type=float, default=None,
                    help="shot direction in DEGREES. Aim IS the velocity's direction "
                         "(atan2(vy,vx), exact to 0.00 deg), so this sets vx,vy from "
                         "--power. Mutually exclusive with --vx/--vy.")
    ap.add_argument("--power", type=float, default=600.0,
                    help="shot speed when --aim is given (default 600)")
    ap.add_argument("--spin", default="0,0",
                    help="cue spin SX,SY written at ball+0x48 (default 0,0)")
    ap.add_argument("--shooter", default="-63.5,0")
    ap.add_argument("--target", type=int, default=None)
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--fine", action="store_true",
                    help="keep the full sampling rate. WITHOUT this the run is a pot "
                         "decision: --quick coarsens sampling to 20 ms, which is right "
                         "for a yes/no and wrong for a path (a 2 s shot becomes ~100 "
                         "points on a 0x1800-byte block read). Use --fine to draw.")
    ap.add_argument("--zero-write", action="store_true",
                    help="drive the engine's step() on clones with zero game memory writes")
    ap.add_argument("--json", default="/tmp/ask_traj.json")
    ap.add_argument("--raw", default="/tmp/ask_traj_raw.json",
                    help="where sample_traj writes its raw trajectory")
    args = ap.parse_args()

    if args.aim is not None and (args.vx is not None or args.vy is not None):
        ap.error("--aim and --vx/--vy ask the same question two ways; pick one")
    if args.aim is not None:
        vx = args.power * math.cos(math.radians(args.aim))
        vy = args.power * math.sin(math.radians(args.aim))
    else:
        vx = 600.0 if args.vx is None else args.vx
        vy = 0.0 if args.vy is None else args.vy
    try:
        sx, sy = [float(p) for p in args.spin.replace(",", " ").split()]
    except ValueError:
        ap.error("--spin wants two numbers, e.g. --spin 40,-15")

    cmd = [sys.executable, os.path.join(HERE, "sample_traj.py"),
           "--shooter", args.shooter,
           "--timeout", str(args.timeout),
           "--vx", "%.4f" % vx, "--vy", "%.4f" % vy,
           "--out", args.raw]
    if (sx, sy) != (0.0, 0.0):
        cmd += ["--spin", "%.4f,%.4f" % (sx, sy)]
    if args.zero_write:
        cmd += ["--zero-write"]
    # --quick is a POT DECISION, not a trajectory. This used to be unconditional, so
    # every report drawn from ask_traj came from 20 ms sampling and said nothing about
    # it. The fine path is opt-in.
    if not args.fine:
        cmd += ["--quick"]
    if args.target is not None:
        cmd += ["--target", str(args.target)]
    log("running one simulation: v=(%.2f, %.2f)%s from %s"
        % (vx, vy, "" if (sx, sy) == (0.0, 0.0) else " spin=(%.2f, %.2f)" % (sx, sy),
           args.shooter))
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    txt = r.stdout + r.stderr
    if r.returncode == 4:
        # "NO SHOT" -- the engine did not step the clones. Its JSON is a well-formed file
        # full of balls that never moved, so it must not be parsed as an answer.
        log("the run produced NO SHOT (the engine did not step the clones):")
        log(txt[-900:])
        return 2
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

    # SAY WHICH SAMPLER PRODUCED THIS. A pot decision off the adb poll and a trajectory
    # off readsnap print identically otherwise, and the difference is a straight line
    # between two reads versus 10.9 kHz of samples.
    if traj.get("warning"):
        log("\n*** %s ***" % traj["warning"])
    log("\nsampled by: %s   samples: %s   rate: %s"
        % (traj.get("source", "unknown"), traj.get("samples", "?"),
           ("%.0f Hz" % traj["sample_hz"]) if traj.get("sample_hz") else "not reported"))

    log("\n%d of %d balls moved; %d potted\n" % (len(moved), len(rows), len(potted)))

    # THE POTTED SET NEEDS A SECOND WITNESS. State 4 is the engine's sentinel and the
    # docs flag that its semantics were never independently validated -- a state that
    # means something else would read as a pot, and the report would be the only thing
    # asserting it. So every POTTED claim is checked against the pocket geometry: the
    # last position before the flip must be near one of the six mouths.
    suspects = []
    for r in potted:
        ex, ey = r["end"]
        near = min(math.hypot(ex - px, ey - py) for px, py in POCKETS)
        r["pocket_dist"] = round(near, 2)
        if near > POCKET_SANE:
            suspects.append((r["id"], near))
    if suspects:
        log("*** %d POTTED claim(s) are nowhere near a pocket: %s"
            % (len(suspects),
               ", ".join("id %s at %.1f units" % (i, d) for i, d in suspects)))
        log("*** state 4 does not mean 'potted' for these -- do not read this as a pot")
    log("  %-4s %-12s %-8s %-10s %-22s %s"
        % ("ball", "direction", "speed", "travelled", "end (x, y)", "status"))
    for r in rows:
        d = ("%8.1f" % r["direction_deg"]) if r.get("direction_deg") is not None else "   still"
        sp = ("%8.1f" % r["launch_speed"]) if r.get("launch_speed") is not None else "        "
        end = r.get("end")
        log("  %-4s %-12s %-8s %-10s %-22s %s"
            % (r["id"], d, sp, r.get("travelled", "?"),
               "(%.1f, %.1f)" % tuple(end) if end else "-", r.get("status")))

    shot = {"vx": vx, "vy": vy, "shooter": args.shooter,
            "aim_deg": args.aim, "power": args.power, "spin": [sx, sy]}
    json.dump({"shot": shot,
               "source": traj.get("source"), "samples": traj.get("samples"),
               "sample_hz": traj.get("sample_hz"),
               "warning": traj.get("warning"),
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
