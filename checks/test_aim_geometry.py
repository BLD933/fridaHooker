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

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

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

    # The REAL function, not a copy.  This test used to carry its own body of
    # aim_predict.clear, which is how a defect lived in both at once.
    clear = A.line_clear

    assert clear(A.rack, -50, 0, 50, 0, -1) == (False, 1), "straight through ball 1"
    assert clear(A.rack, -50, 20, 50, 20, -1) == (True, None), "a line that misses everything"
    # the target itself blocks a cue aimed at a ghost BEHIND it
    assert clear(A.rack, -50, 0, 50, 0, 1) == (True, None), "target skipped, as --scan does"

    # 4. THE TARGET MUST NOT BLOCK ITS OWN GHOST LINE.
    #
    # The ghost point is exactly 2R from the target by construction, so the
    # closest approach of the target to the cue's line is 2R to within floating
    # point -- and the computed value lands one ULP BELOW 2R often enough to
    # matter.  A strict `< 2R` therefore reported the target as blocking its own
    # shot, and the scan silently dropped it.
    #
    # The cue for a valid ghost shot sits on the TANGENT LINE: the line through
    # the ghost point perpendicular to the target-ghost line, on whichever side
    # of the ghost the cue is on.  Measured over 19,076 such shots, a strict
    # comparison falsely rejected 2,662 -- 14% of the valid ones.
    #
    # Two directions must not be confused:
    #   cue on the tangent line      -> the target is NOT a blocker
    #   cue behind the target        -> the target IS a blocker
    blocked_same = 0
    blocked_opposite = 0
    trials = 0
    for i in range(20000):
        tx = -100.0 + (200.0 * i / 20000)
        ty = -50.0 + (100.0 * i / 20000)
        px, py = A.POCKETS["BR"]
        gx, gy = ghost(tx, ty, px, py)
        ux, uy = (px - tx), (py - ty)
        ul = math.hypot(ux, uy)
        if ul < 1e-6:
            continue
        p_hat = (-uy / ul, ux / ul)          # perpendicular to the target-ghost line
        for s in (6.0, -6.0):
            cx, cy = gx + s * p_hat[0], gy + s * p_hat[1]
            if abs(cx) > A.HL - 1 or abs(cy) > A.HW - 1:
                continue
            rack = {0: {"x": cx, "y": cy, "state": 1},
                    7: {"x": tx, "y": ty, "state": 1}}
            ok, who = clear(rack, cx, cy, gx, gy, -1)
            trials += 1
            if not ok and who == 7:
                blocked_same += 1
        # the cue on the far side of the target from the ghost: the target IS
        # in the way, and must still be reported as the blocker
        fx, fy = tx + 6.0 * ux / ul, ty + 6.0 * uy / ul
        rack2 = {0: {"x": fx, "y": fy, "state": 1},
                 7: {"x": tx, "y": ty, "state": 1}}
        ok, who = clear(rack2, fx, fy, gx, gy, -1)
        assert (ok, who) == (False, 7), (
            "a cue behind the target must be blocked by it; got %r" % ((ok, who),))
        blocked_opposite += 1
    assert trials > 1000, "the sweep produced too few cases to mean anything"
    assert blocked_same == 0, (
        "the target blocked its OWN ghost line %d times out of %d -- the strict "
        "comparison against 2R is one ULP too tight" % (blocked_same, trials))
    assert blocked_opposite > 0, "the far-side case was never exercised"

    # 5. THE CUE BLOCKS THE OBJECT LEG, BUT NOT ITS OWN.
    #
    # A cut shot: the cue lies between the object ball and the pocket, so the
    # object ball cannot reach the pocket.  The old code skipped the cue
    # unconditionally, and with the cue on the object ball's line the shot came
    # out CLEAR in 199,017 of 199,017 cases -- every one.
    #
    # On the cue's OWN leg the cue is the segment's start, so counting it would
    # report the cue as blocking itself.
    clear_leg = A.line_clear
    blocked_object = 0
    checked = 0
    for i in range(5000):
        tx = -100.0 + (200.0 * i / 5000)
        ty = -50.0 + (100.0 * i / 5000)
        px, py = A.POCKETS["BR"]
        ux, uy = (px - tx), (py - ty)
        ul = math.hypot(ux, uy)
        if ul < 1e-6:
            continue
        s = 0.5
        cx, cy = tx + s * ux, ty + s * uy
        if abs(cx) > A.HL - 5 or abs(cy) > A.HW - 5:
            continue
        rack = {0: {"x": cx, "y": cy, "state": 1},
                7: {"x": tx, "y": ty, "state": 1}}
        checked += 1
        # the object leg: the cue is on the line, so it MUST block
        ok, who = clear_leg(rack, tx, ty, px, py, 7)
        assert (ok, who) == (False, 0), (
            "the cue on the object ball's line to the pocket must block it; "
            "got %r" % ((ok, who),))
        blocked_object += 1
        # the cue's own leg: the cue is the segment's start, so it must NOT
        ok, who = clear_leg(rack, cx, cy, tx, ty, 7)
        assert ok, "the cue must not block its own leg: %r" % ((ok, who),)
    assert checked > 500, "the cut-shot sweep produced too few cases"

    print("aim geometry: ok")


if __name__ == "__main__":
    main()
