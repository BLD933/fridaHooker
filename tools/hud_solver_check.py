#!/usr/bin/env python3
"""Compare the C solver (src/hud/hud_solver.c) with game/aim_solver.py.

Builds nothing: pass the host binary path with --bin. Racks are seeded, so a
failure is reproducible.
"""
import argparse
import math
import random
import subprocess
import sys

sys.path.insert(0, ".")
from game.aim_solver import POCKETS, solve_best_pocket  # noqa: E402

ORDER = ["TL", "TR", "BL", "BR", "TM", "BM"]


def make_rack(rng):
    n = rng.randint(2, 7)
    balls = {0: (rng.uniform(-110, 110), rng.uniform(-50, 50))}
    for bid in range(1, n + 1):
        for _ in range(200):
            x = rng.uniform(-120, 120)
            y = rng.uniform(-58, 58)
            if all(math.hypot(x - bx, y - by) > 9.0 for bx, by in balls.values()):
                balls[bid] = (x, y)
                break
    return balls


def py_best(balls):
    rack = {bid: {"x": x, "y": y, "state": 1} for bid, (x, y) in balls.items()}
    best = None
    for bid in rack:
        if bid == 0:
            continue
        for sol in solve_best_pocket(rack, bid, allow_bank=False):
            if best is None or sol["score"] > best["score"]:
                best = sol
    return best


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default="/tmp/hud_solver_test")
    ap.add_argument("--n", type=int, default=300)
    args = ap.parse_args()

    rng = random.Random(1234)
    racks = [make_rack(rng) for _ in range(args.n)]

    inp = []
    for balls in racks:
        inp.append("%.6f -1 %d" % (666.0, len(balls)))
        for bid, (x, y) in sorted(balls.items()):
            inp.append("%.9f %.9f 1 %d" % (x, y, bid))
    out = subprocess.run([args.bin], input="\n".join(inp) + "\n",
                         capture_output=True, text=True, check=True).stdout.split("\n")

    bad = 0
    for i, balls in enumerate(racks):
        row = out[i].split()
        feasible, pocket, raw, gx, gy, cut, score = (
            int(row[0]), int(row[1]), float(row[2]), float(row[3]),
            float(row[4]), float(row[5]), float(row[6]))
        ref = py_best(balls)
        if ref is None:
            if feasible == 1:
                print("rack %d: C found a shot, python found none" % i)
                bad += 1
            continue
        if feasible != 1:
            print("rack %d: python found %s, C found none" % (i, ref["pocket"]))
            bad += 1
            continue
        # solve_pocket() rounds: ghost to 2 dp, power_raw to 3 dp
        if abs(raw - ref["power_raw"]) > 6e-4:
            print("rack %d: raw %.9f vs %.9f" % (i, raw, ref["power_raw"]))
            bad += 1
        if math.hypot(gx - ref["ghost_ball"][0], gy - ref["ghost_ball"][1]) > 0.015:
            print("rack %d: ghost %.4f,%.4f vs %.4f,%.4f"
                  % (i, gx, gy, ref["ghost_ball"][0], ref["ghost_ball"][1]))
            bad += 1
        if pocket != ORDER.index(ref["pocket"]):
            # a tie can flip the pick; only fail when the scores differ
            if abs(score - ref["score"]) > 1e-9:
                print("rack %d: pocket %s vs %s (score %.6f vs %.6f)"
                      % (i, ORDER[pocket], ref["pocket"], score, ref["score"]))
                bad += 1

    print("%d racks, %d mismatches" % (len(racks), bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
