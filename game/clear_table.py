#!/usr/bin/env python3
"""Clear the table: scan, pick a clear pot, predict it, fire it for real, repeat.

    python3 clear_table.py [--rounds 12] [--power 450]

Each round is two asks: the CLONE ask (`aim_predict`) decides whether the shot
works, and only a shot the clone pots is fired at the real table.  The scan is
re-run every round because the table moves between rounds -- the opponent takes
shots, and the cue resets to the baulk spot.

Stops when no ball is left in state 1 except the cue, or when a round makes no
progress (three consecutive rounds with nothing potted), which is reported rather
than hidden.
"""
import argparse
import json
import math
import os
import re
import struct
import subprocess
import sys
import tempfile
import time

# The device serial is NOT hard-coded here.  It used to be "172.32.1.94:5555", a TCP address that went away in a reboot; the
# stale value then made every root() call return empty with "device not found" on
# stderr, which reads as a broken probe rather than a broken address.  predict_shot
# resolves the serial the same way hooker.Device does -- the configured one if it is
# attached, otherwise the one device that is -- so the environment is left alone
# and the default is the USB serial that is actually there.
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

import predict_shot as P            # noqa: E402
import sample_traj as ST            # noqa: E402

ST._scratch = tempfile.mkdtemp(prefix="clear_")


def log(m):
    print(m, flush=True)


# THE GROUPS.  Eight-ball is not "pot anything": a legal shot hits one's own
# group first, and the 8 goes last.  `clear_table.py` used to fire whichever
# ball had the clearest line, which can hand the opponent a shot or lose on
# the 8, so the group is resolved from what is still on the table.
SOLIDS = set(range(1, 8))
STRIPES = set(range(9, 16))
EIGHT = 8


def group_of(bid):
    if bid in SOLIDS:
        return "solids"
    if bid in STRIPES:
        return "stripes"
    return "eight"


def our_balls(rack, group):
    """The ids in `group` still on the table."""
    want = SOLIDS if group == "solids" else STRIPES
    return sorted(i for i, b in rack.items()
                  if i in want and b["state"] == 1)


def choose_group(rack):
    """Which group a run should shoot, by what the table already shows.

    The caller passes --group when it knows; otherwise the group with FEWER
    balls left is taken, which is the side closer to the 8.  That is a guess
    and the script says so -- the alternative is firing at the opponent's
    balls, which is worse than a wrong guess.
    """
    s, t = len(our_balls(rack, "solids")), len(our_balls(rack, "stripes"))
    return "solids" if s < t else "stripes"


def scan(pid):
    """aim_predict --scan -> ([(ball id, pocket name)], rack).

    The scan already has the rack in hand, so it hands it back rather than
    making the caller find the array and read sixteen structs a second time.
    """
    rack_path = "/tmp/clear_rack.json"
    r = subprocess.run([sys.executable, os.path.join(HERE, "aim_predict.py"),
                        "--target", "1", "--scan", "--rack-out", rack_path],
                       capture_output=True, text=True, timeout=300)
    out = []
    for line in r.stdout.splitlines():
        m = re.match(r"\s+ball\s+(\d+) -> (\w+)\s", line)
        if m:
            out.append((int(m.group(1)), m.group(2)))
    rack = {}
    try:
        rack = {int(k): v for k, v in json.load(open(rack_path)).items()}
    except (OSError, ValueError):
        pass
    return out, rack


def predict(ball, pocket, power):
    """Run the clone ask.  Returns (potted, velocity or None)."""
    out = "/tmp/clear_%d_%s.json" % (ball, pocket)
    r = subprocess.run([sys.executable, os.path.join(HERE, "aim_predict.py"),
                        "--target", str(ball), "--pocket", pocket,
                        "--power", str(power), "--out", out],
                       capture_output=True, text=True, timeout=400)
    txt = r.stdout + r.stderr
    potted = "target potted: yes" in txt
    m = re.search(r"velocity \((-?\d+\.\d+), (-?\d+\.\d+)\)", txt)
    if not m:
        return False, None
    return potted, (float(m.group(1)), float(m.group(2)))


def fire(vx, vy):
    r = subprocess.run([sys.executable, os.path.join(SELF, "fire_real.py"),
                        "--vx", "%.4f" % vx, "--vy", "%.4f" % vy,
                        "--settle", "12"],
                       capture_output=True, text=True, timeout=400)
    txt = r.stdout + r.stderr
    if "after the break" not in txt:
        return None
    after = {}
    for line in txt.splitlines():
        m = re.match(r"\s+ball\s+(\d+)\s+\(\s*(-?[\d.]+),\s*(-?[\d.]+)\)\s+state (\d)", line)
        if m:
            after[int(m.group(1))] = int(m.group(4))
    return after


def on_table(rack):
    return sorted(i for i, b in rack.items() if i != 0 and b["state"] == 1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=12)
    ap.add_argument("--power", type=float, default=450.0)
    ap.add_argument("--stalemate", type=int, default=3)
    ap.add_argument("--group", choices=("solids", "stripes", "auto"), default="auto",
                    help="which group to shoot. auto takes the one with fewer "
                         "balls left; pass it explicitly when the table says "
                         "otherwise")
    args = ap.parse_args()

    stale = 0
    potted_total = 0
    group = None
    for rnd in range(1, args.rounds + 1):
        cands, rack = scan(None)
        if not rack:
            log("round %d: cannot read the rack -- stopping" % rnd)
            return
        # The group is decided ONCE, from the first rack that can be read, and
        # kept: re-deciding every round flips it as balls leave, which is how a
        # run ends up shooting the opponent's group halfway through.
        if group is None:
            group = (choose_group(rack) if args.group == "auto" else args.group)
            log("group: %s (solids %s, stripes %s on the table)"
                % (group, our_balls(rack, "solids"), our_balls(rack, "stripes")))
        mine = set(our_balls(rack, group))
        left = on_table(rack)
        log("\n=== round %d ===  %d ball(s) on the table: %s"
            % (rnd, len(left), left))
        log("  ours (%s) still on the table: %s" % (group, sorted(mine)))
        if not left:
            log("table is clear")
            return
        if not mine:
            log("our group is clear -- only the %d is left.  The script does "
                "not call a pocket on the 8; shoot it by hand." % EIGHT)
            return

        legal = [(b, p) for b, p in cands if b in mine]
        log("  clear shots: %s" % (cands,))
        log("  legal for %s: %s" % (group, legal))
        if not legal:
            log("  no clear shot in our group -- the table needs a positional "
                "shot, stopping")
            return

        shot = None
        for ball, pocket in legal:
            ok, vel = predict(ball, pocket, args.power)
            log("  ball %d -> %s : clone potted=%s  vel=%s"
                % (ball, pocket, ok, vel))
            if ok and vel:
                shot = (ball, pocket, vel)
                break
        if not shot:
            stale += 1
            log("  no legal shot survived the clone -- stalemate %d/%d"
                % (stale, args.stalemate))
            if stale >= args.stalemate:
                log("  stopping: three rounds with nothing potted")
                return
            continue

        ball, pocket, (vx, vy) = shot
        log("  FIRING ball %d -> %s at (%.2f, %.2f)" % (ball, pocket, vx, vy))
        after = fire(vx, vy)
        if after is None:
            # adb dropped mid-fire.  The shot may well have landed; the next
            # round rescans the table, which is the honest answer either way.
            log("  the table could not be read back after the fire -- "
                "rescanning next round")
            continue
        got = after.get(ball) == 4
        if not after:
            log("  no balls read after the fire -- rescanning next round")
            continue
        log("  real table: ball %d state %s -> %s"
            % (ball, got and "4" or "not potted", "POTTED" if got else "missed"))
        if got:
            potted_total += 1
            stale = 0
        else:
            stale += 1
            if stale >= args.stalemate:
                log("  stopping: three rounds with nothing potted")
                return

    log("\ndone: %d ball(s) potted this run" % potted_total)


if __name__ == "__main__":
    main()
