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
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import predict_shot as P            # noqa: E402
import sample_traj as ST            # noqa: E402

ST._scratch = tempfile.mkdtemp(prefix="clear_")


def log(m):
    print(m, flush=True)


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
    r = subprocess.run([sys.executable, os.path.join(HERE, "fire_real.py"),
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
    args = ap.parse_args()

    stale = 0
    potted_total = 0
    for rnd in range(1, args.rounds + 1):
        cands, rack = scan(None)
        if not rack:
            log("round %d: cannot read the rack -- stopping" % rnd)
            return
        left = on_table(rack)
        log("\n=== round %d ===  %d ball(s) on the table: %s"
            % (rnd, len(left), left))
        if not left:
            log("table is clear")
            return

        log("  clear shots: %s" % (cands,))
        if not cands:
            log("  no clear shot -- the table needs a positional shot, stopping")
            return

        shot = None
        for ball, pocket in cands:
            ok, vel = predict(ball, pocket, args.power)
            log("  ball %d -> %s : clone potted=%s  vel=%s"
                % (ball, pocket, ok, vel))
            if ok and vel:
                shot = (ball, pocket, vel)
                break
        if not shot:
            stale += 1
            log("  no clear shot survived the clone -- stalemate %d/%d"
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
