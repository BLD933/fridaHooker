"""Play a legal SAFETY when no pot exists, then look for the pot it opens.

    python3 safety.py [--group stripes] [--power 200]

WHY THIS EXISTS.  `clear_table.py` stops when no legal pot is left -- correctly,
because firing at a blocked line is a miss or a foul.  But stopping is not a
shot: in a real game the turn has to be played.  A legal safety is "hit our own
group first, and a ball reaches a cushion after the contact", and a straight
centre-to-centre hit does both when the object ball is near a rail.

IT IS ONE SHOT, NOT A PLAN.  The point is to move our ball to somewhere it can
be potted from, so the caller rescans afterwards.  A safety that leaves no pot
is still a legal turn; it is not a failure of this script.

The aim is a FULL BALL hit -- the cue's velocity points at the object ball's
centre.  That sends the object ball along the line of centres, which for a ball
sitting near a rail means into that rail.

READ-ONLY apart from the one shot.
"""
import argparse
import math
import os
import subprocess
import sys
import json

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

SOLIDS = set(range(1, 8))
STRIPES = set(range(9, 16))


def log(m):
    print(m, flush=True)


def ours(rack, group):
    want = SOLIDS if group == "solids" else STRIPES
    return sorted(i for i, b in rack.items() if i in want and b["state"] == 1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--group", choices=("solids", "stripes"), required=True)
    ap.add_argument("--power", type=float, default=200.0)
    ap.add_argument("--ball", type=int, default=None)
    args = ap.parse_args()

    rack_path = "/tmp/safety_rack.json"
    r = subprocess.run([sys.executable, os.path.join(HERE, "aim_predict.py"),
                        "--target", "1", "--scan", "--rack-out", rack_path],
                       capture_output=True, text=True, timeout=300)
    rack = {int(k): v for k, v in json.load(open(rack_path)).items()}
    mine = ours(rack, args.group)
    log("ours (%s) on the table: %s" % (args.group, mine))
    if not mine:
        raise SystemExit("our group is clear -- only the 8 is left, shoot it")

    cue = rack[0]
    # The ball nearest a rail is the one a full hit drives into it, which is
    # what makes the shot legal.  63.5 and 127 are the half-dimensions.
    if args.ball is not None:
        bid = args.ball
    else:
        bid = min(mine, key=lambda i: min(63.5 - abs(rack[i]["y"]),
                                          127.0 - abs(rack[i]["x"])))
    tgt = rack[bid]
    dx, dy = tgt["x"] - cue["x"], tgt["y"] - cue["y"]
    L = math.hypot(dx, dy)
    if L < 1e-6:
        raise SystemExit("the cue is on top of ball %d" % bid)
    vx, vy = args.power * dx / L, args.power * dy / L
    log("cue (%.2f,%.2f) -> ball %d (%.2f,%.2f)  dist %.2f"
        % (cue["x"], cue["y"], bid, tgt["x"], tgt["y"], L))
    log("safety velocity (%.2f, %.2f)" % (vx, vy))

    r = subprocess.run([sys.executable, os.path.join(SELF, "fire_real.py"),
                        "--vx", "%.4f" % vx, "--vy", "%.4f" % vy,
                        "--settle", "10"],
                       capture_output=True, text=True, timeout=400)
    out = r.stdout + r.stderr
    if "after the break" not in out:
        log("the fire did not report a table readback:")
        log(out[-600:])
        return

    # Did it open a pot?  That is the reason for the shot, so it is checked.
    r2 = subprocess.run([sys.executable, os.path.join(HERE, "aim_predict.py"),
                         "--target", str(bid), "--scan"],
                        capture_output=True, text=True, timeout=300)
    pots = [l.strip() for l in r2.stdout.splitlines()
            if l.strip().startswith("ball ") and "->" in l]
    legal = [p for p in pots if int(p.split()[1]) in mine]
    log("\nafter the safety, clear pots in our group: %s"
        % (legal or "still none -- another safety, or a position shot"))
    for p in pots:
        log("  " + p)


if __name__ == "__main__":
    main()
