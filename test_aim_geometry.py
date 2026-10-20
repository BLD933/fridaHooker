#!/usr/bin/env python3
"""Self-check for the aim geometry.  No device, no engine -- pure arithmetic.

    python3 test_aim_geometry.py

Everything here was wrong at some point, and each wrong version still produced a
shot that looked reasonable on the drawing.  That is why these are asserts
rather than a comment.
"""
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import aim_predict as A   # noqa: E402


def ghost(tx, ty, px, py):
    ux, uy = px - tx, py - ty
    ul = math.hypot(ux, uy)
    return tx - 2 * A.R_BALL * ux / ul, ty - 2 * A.R_BALL * uy / ul


def main():
    R = A.R_BALL

    # 1. The aim point is INSIDE the cushion line, not at the pocket vertex.
    #    A ball's centre cannot reach (127, 63.5): its edge meets the rail first.
    for name, (ax, ay) in A.POCKETS.items():
        assert abs(ax) <= A.HL - R + 1e-9, (name, ax)
        assert abs(ay) <= A.HW - R + 1e-9, (name, ay)
    # a corner is inset by exactly one radius per rail; a side pocket only in y
    for name, (ax, ay) in A.POCKETS.items():
        if abs(ax) > 1e-9:
            assert abs(abs(ax) - (A.HL - R)) < 1e-9, (name, ax)
        assert abs(abs(ay) - (A.HW - R)) < 1e-9, (name, ay)

    # 2. The ghost point is exactly one ball-diameter from the target, and lies
    #    on the far side of it from the pocket.  `2*target - pocket` (the old
    #    reflection) satisfies neither.
    tx, ty = 0.0, 0.0
    for name, (px, py) in A.POCKETS.items():
        gx, gy = ghost(tx, ty, px, py)
        d = math.hypot(gx - tx, gy - ty)
        assert abs(d - 2 * R) < 1e-9, (name, d)
        # the ghost, the target and the pocket are collinear, target in between
        cross = (gx - tx) * (py - ty) - (gy - ty) * (px - tx)
        assert abs(cross) < 1e-9, (name, cross)
        assert (gx - tx) * (px - tx) + (gy - ty) * (py - ty) < 0, name

    # the old formula, for the record
    for name, (px, py) in A.POCKETS.items():
        old = math.hypot(2 * tx - px - tx, 2 * ty - py - ty)
        assert abs(old - 2 * R) > 1.0, ("reflection is not a ghost", name, old)

    # 3. clear() reports a blocker id, and a ball dead on the line blocks.
    A.rack = {0: {"x": -50.0, "y": 0.0, "state": 1},
              1: {"x": 0.0, "y": 0.0, "state": 1},
              2: {"x": 50.0, "y": 0.0, "state": 1}}

    def clear(x0, y0, x1, y1, skip):
        # the same body as aim_predict.clear, against the stub rack
        dx, dy = x1 - x0, y1 - y0
        L2 = dx * dx + dy * dy
        if L2 <= 0:
            return True, None
        R2 = 2 * R
        for bid, b in A.rack.items():
            if bid == 0:
                continue
            if b["state"] != 1:
                continue
            if bid == skip:
                continue
            f = ((b["x"] - x0) * dx + (b["y"] - y0) * dy) / L2
            if f <= 0.0 or f >= 1.0:
                continue
            px, py = x0 + dx * f, y0 + dy * f
            if math.hypot(b["x"] - px, b["y"] - py) < R2:
                return False, bid
        return True, None

    assert clear(-50, 0, 50, 0, -1) == (False, 1), "straight through ball 1"
    assert clear(-50, 20, 50, 20, -1) == (True, None), "a line that misses everything"
    # the target itself blocks a cue aimed at a ghost BEHIND it
    assert clear(-50, 0, 50, 0, 1) == (True, None), "target skipped, as --scan does"

    print("aim geometry: ok")


if __name__ == "__main__":
    main()
