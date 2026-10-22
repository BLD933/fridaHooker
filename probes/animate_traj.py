#!/usr/bin/env python3
"""Animate a simulated shot from its trajectory JSON.

    python3 animate_traj.py traj.json -o shot.gif [--fps 30] [--size 900]
    python3 animate_traj.py traj.json -o shot.mp4

WHY THIS EXISTS.  draw_paths.py draws the whole path at once -- every ball's
trajectory overlaid on the table. That answers "where did everything go" but not
"what happened, in what order". The interesting part of a pool shot is the
sequence: the cue leaves, hits object A, A deflects into B, B drops, the cue
comes off the cushion and settles. A still cannot show that, and neither can a
list of samples.

It reads the SAME trajectory JSON draw_paths does (sample_traj.py's output), so
there is no second sampler and no second format to keep in sync.

THE INTERPOLATION IS HONEST. Samples are irregular in time -- readsnap runs at a
few hundred Hz but the intervals jitter, and the host sampler's are far coarser.
Each output frame takes the two bracketing samples and LERPs by time, so a ball
is drawn where it actually was at that instant, not at the nearest sample. A gap
longer than --max-gap is drawn as a JUMP (no interpolated line) rather than
smearing a straight line across data that does not exist -- a ball teleporting
would otherwise look like a fast roll.

state 4 (potted) hides the ball from the frame it first appears in; it does not
stay on the felt until the end of the animation.
"""
import argparse
import bisect
import json
import math
import os
import sys

import numpy as np
from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

# Reuse the renderer's palette, geometry helper and constants instead of keeping a
# second copy that drifts from the one draw_paths draws with.
from draw_paths import (BALL_R, SOLID, FELT, RAIL, POCKET, CANVAS_BG, INK, DIM,  # noqa: E402
                        type_color, make_proj, pt, load_font)

TITLE_H, LEGEND_H, MARGIN = 58, 96, 22

# The same table geometry the simulator uses. A REAL shot has no trajectory file --
# fire_real writes velocity, releases the gate and reads the rack once at rest -- so a
# real shot can only be animated if it was recorded. This table is what makes a
# recorded real shot renderable with the same code as a simulated one.
TABLE = {"xmin": -127.0, "xmax": 127.0, "ymin": -63.5, "ymax": 63.5,
         "pockets": [[-127.0, -63.5], [127.0, -63.5], [-127.0, 63.5], [127.0, 63.5],
                     [0.0, -63.5], [0.0, 63.5]]}


def load(path):
    """The trajectory JSON, or a readsnap16 .bin recording converted to the same shape.

    Two producers, one renderer: sample_traj writes JSON for a SIMULATED shot, and
    fire_real --record writes a raw readsnap16 stream for a REAL one. Converting the
    real recording here (via capture_real.parse, the decoder that already exists) means
    a real shot and a simulated shot are animated by the same code, so the two can be
    compared frame for frame.
    """
    if path.endswith(".bin"):
        # capture_real.py lives at the repo root, not next to this probe.
        root = os.path.dirname(HERE)
        if root not in sys.path:
            sys.path.insert(0, root)
        import capture_real
        recs = capture_real.parse(path)
        if not recs:
            raise SystemExit("no usable records in %s" % path)
        t0 = recs[0][0]
        balls = {}
        for t_us, row in recs:
            for b in row:
                balls.setdefault(b["id"], []).append(
                    [(t_us - t0) / 1000.0, b["x"], b["y"], b["vx"], b["vy"], b["state"]])
        return {"table": TABLE, "source": "real (readsnap16)",
                "balls": [{"id": i, "type": None, "samples": s}
                          for i, s in sorted(balls.items())]}
    with open(path) as f:
        d = json.load(f)
    if "table" not in d:
        d["table"] = TABLE
    return d


def track(ball):
    """[(t_ms, x, y, state)] for one ball, sorted by time."""
    out = []
    for s in ball.get("samples") or []:
        out.append((float(s[0]), float(s[1]), float(s[2]), int(s[5])))
    out.sort(key=lambda r: r[0])
    return out


# A ball cannot travel faster than this on this table. The shot primitive writes
# velocities around 450 units/s and the engine's own bound is 5000; anything above
# SPEED_MAX between two ADJACENT samples is a teleport, not motion.  A real recording
# contains one: after the shot settles the game re-places the cue at its default spot,
# and interpolating across that draws the cue sliding 45 units in a few milliseconds.
SPEED_MAX = 2000.0


def at_time(trk, t, max_gap_ms):
    """(x, y, state) at time t, or None if there is no sample close enough.

    Returns None rather than a guess when the bracketing samples straddle a gap
    bigger than max_gap_ms: drawing a straight line across missing data invents a
    path, and an invented path is indistinguishable from a real one.
    """
    if not trk:
        return None
    times = [r[0] for r in trk]
    i = bisect.bisect_right(times, t) - 1
    if i < 0:
        return trk[0][1], trk[0][2], trk[0][3]
    if i >= len(trk) - 1:
        last = trk[-1]
        return last[1], last[2], last[3]
    a, b = trk[i], trk[i + 1]
    span = b[0] - a[0]
    if span > max_gap_ms:
        # Inside a gap: snap to the earlier sample, do not interpolate across it.
        return a[1], a[2], a[3]
    if span > 0 and math.hypot(b[1] - a[1], b[2] - a[2]) / (span / 1000.0) > SPEED_MAX:
        # Faster than anything the engine can do: this is a disposal/re-placement,
        # not travel. Snap, do not draw a line through it.
        return a[1], a[2], a[3]
    f = 0.0 if span <= 0 else (t - a[0]) / span
    return (a[1] + (b[1] - a[1]) * f,
            a[2] + (b[2] - a[2]) * f,
            a[3])


def draw_ball(d, cx, cy, r, bid, btype):
    """One cue ball, with its number. Drawn in output pixels."""
    col = type_color(btype if btype is not None else bid, "type")
    d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=col + (255,),
              outline=(20, 20, 20, 255), width=max(1, int(r * 0.18)))
    if bid is not None and r >= 7:
        f = load_font(max(7, int(r * 0.85)))
        txt = str(bid)
        bb = d.textbbox((0, 0), txt, font=f)
        d.text((cx - (bb[2] - bb[0]) / 2 - bb[0], cy - (bb[3] - bb[1]) / 2 - bb[1]),
               txt, font=f, fill=(250, 250, 250, 255) if bid >= 9 else (20, 20, 20, 255))


def render_frame(traj, proj, cush_px, W, H, t, tracks, max_gap_ms, title):
    img = Image.new("RGBA", (W, H), CANVAS_BG + (255,))
    d = ImageDraw.Draw(img)
    table = traj["table"]

    tl = pt(proj, table["xmin"], table["ymax"])
    br = pt(proj, table["xmax"], table["ymin"])
    radius = max(6.0, 0.028 * abs(br[0] - tl[0]))
    d.rounded_rectangle([tl[0] - cush_px, tl[1] - cush_px,
                         br[0] + cush_px, br[1] + cush_px],
                        radius=radius + cush_px * 0.5, fill=RAIL + (255,))
    d.rounded_rectangle([tl[0], tl[1], br[0], br[1]], radius=radius, fill=FELT + (255,))

    pr = 1.6 * BALL_R * abs(proj[0])
    for pk in table["pockets"]:
        c = pt(proj, pk[0], pk[1])
        d.ellipse([c[0] - pr, c[1] - pr, c[0] + pr, c[1] + pr], fill=POCKET + (255,))

    # A parked ball was already in a pocket: it is off the table by definition, and the
    # engine still nudges it a few units outside the rail.  Drawing it puts a phantom
    # ball beside the table for the whole shot.
    parked = set(traj.get("parked") or [])
    for b in traj["balls"]:
        if b.get("id") in parked:
            continue
        trk = tracks.get(b["id"])
        pos = at_time(trk, t, max_gap_ms) if trk else None
        if pos is None:
            continue
        x, y, state = pos
        if state == 4:            # potted: off the felt from this frame on
            continue
        cx, cy = pt(proj, x, y)
        draw_ball(d, cx, cy, BALL_R * abs(proj[0]), b["id"], b.get("type"))

    f = load_font(20)
    d.text((MARGIN, 18), title, font=f, fill=INK + (255,))
    return img


def main():
    ap = argparse.ArgumentParser(description="Animate a simulated shot.")
    ap.add_argument("traj", help="trajectory JSON from sample_traj.py")
    ap.add_argument("-o", "--output", default="shot.gif")
    ap.add_argument("--fps", type=int, default=30)
    ap.add_argument("--size", type=int, default=900, help="output width in pixels")
    ap.add_argument("--max-gap", type=float, default=250.0,
                    help="ms; sample gaps longer than this are NOT interpolated across")
    ap.add_argument("--tail", type=float, default=400.0,
                    help="ms of stillness to keep after the last ball moves")
    ap.add_argument("--no-trim", action="store_true",
                    help="animate the whole recording, including the still tail")
    ap.add_argument("--speed", type=float, default=1.0,
                    help="playback speed vs real time (2.0 = twice as fast)")
    args = ap.parse_args()

    traj = load(args.traj)
    balls = traj.get("balls") or []
    if not balls:
        print("error: no balls in %s" % args.traj, file=sys.stderr)
        return 2

    tracks = {b["id"]: track(b) for b in balls}
    times = [r[0] for trk in tracks.values() for r in trk]
    if not times:
        print("error: no samples in %s" % args.traj, file=sys.stderr)
        return 2
    t0, t1 = min(times), max(times)
    # Trim the dead tail.  A real recording is 16 s because the recorder runs for --settle
    # while a break is over in 6; the cue then sits on its default spot with every ball
    # still.  Animation of that is 10 s of nothing.  End at the last instant ANY ball
    # was still moving, plus --tail.  A trajectory that never moved is left alone.
    if not args.no_trim:
        last_moving = None
        for trk in tracks.values():
            for a, b in zip(trk, trk[1:]):
                if math.hypot(b[1] - a[1], b[2] - a[2]) > 1e-6 or b[3] != a[3]:
                    last_moving = b[0] if last_moving is None else max(last_moving, b[0])
        if last_moving is not None and t0 < last_moving < t1:
            t1 = min(t1, last_moving + args.tail)
    dur = max(1.0, (t1 - t0) / max(1e-6, args.speed))

    W = args.size
    H = int(W * 0.57)
    area = (MARGIN, TITLE_H, W - MARGIN, H - LEGEND_H)
    proj, cush_px = make_proj(traj["table"], area)

    n = max(2, int(dur / 1000.0 * args.fps))
    frames = []
    step = (t1 - t0) / max(1, n - 1)
    for i in range(n):
        t = t0 + i * step
        # Say WHICH sampler and at what rate.  A --quick trajectory is 20 ms rows and
        # a --fine one is 1 ms; drawn with the same balls and the same interpolation
        # they look identical, and the coarser one is the one that can cut a corner.
        hz = traj.get("sample_hz")
        title = ("t = %6.2f s   %s%s" %
                 ((t - t0) / 1000.0, traj.get("source", "?"),
                  " at %.0f Hz" % hz if hz else ""))
        frames.append(render_frame(traj, proj, cush_px, W, H, t, tracks,
                                   args.max_gap, title).convert("P", palette=Image.ADAPTIVE))

    out = args.output
    if out.lower().endswith(".gif"):
        frames[0].save(out, save_all=True, append_images=frames[1:],
                       duration=int(1000 / args.fps), loop=0, optimize=True)
    else:
        print("error: only .gif is supported (got %s). Frames are %d x %d."
              % (out, W, H), file=sys.stderr)
        return 1
    print("wrote %s (%d frames, %d x %d, %.1f s real time, source=%s)"
          % (out, len(frames), W, H, (t1 - t0) / 1000.0, traj.get("source", "?")))
    return 0




def _self_check():
    """The two ways this can silently lie, asserted.

    Run: python3 probes/animate_traj.py --self-check
    """
    # 1. Interpolation must land BETWEEN the samples, by time -- not snap to one.
    trk = [(0.0, 0.0, 0.0, 1), (100.0, 100.0, 0.0, 1)]
    x, y, st = at_time(trk, 25.0, 250.0)
    assert (x, y) == (25.0, 0.0), (x, y)

    # 2. A gap longer than max_gap must NOT be interpolated across. Smeared, a
    #    teleport looks exactly like a fast roll.
    x, y, st = at_time(trk, 90.0, 50.0)
    assert (x, y) == (0.0, 0.0), "interpolated across a %d ms gap" % 100

    # 3. Exactly at a sample returns that sample.
    assert at_time(trk, 100.0, 250.0)[:2] == (100.0, 0.0)

    # 4. Clamped outside the recorded window rather than extrapolating.
    assert at_time(trk, -50.0, 250.0)[:2] == (0.0, 0.0)
    assert at_time(trk, 500.0, 250.0)[:2] == (100.0, 0.0)

    # 5. A teleport is not interpolated. 59 units in 10 ms is 5900 units/s; the
    #    engine's shot speeds are ~450. A real recording contains exactly this when
    #    the game re-places the cue after a shot.
    jump = [(0.0, 0.0, 0.0, 1), (10.0, -63.5, 45.4, 1)]
    assert at_time(jump, 5.0, 250.0)[:2] == (0.0, 0.0), "interpolated across a teleport"
    #    ...and a legitimately fast ball is NOT mistaken for one: 4.5 units in 10 ms
    #    is 450 units/s, the shot speed itself.
    fast = [(0.0, 0.0, 0.0, 1), (10.0, 4.5, 0.0, 1)]
    assert abs(at_time(fast, 5.0, 250.0)[0] - 2.25) < 1e-9, "a real shot was refused"

    # 6. A potted ball is reported as state 4 so the renderer can hide it.
    trk2 = [(0.0, 0.0, 0.0, 1), (10.0, 1.0, 1.0, 4)]
    assert at_time(trk2, 10.0, 250.0)[2] == 4

    print("self-check ok: interpolation, gap refusal, teleport refusal, clamping, potted state")
    return 0


if __name__ == "__main__":
    if "--self-check" in sys.argv:
        sys.exit(_self_check())
    sys.exit(main())
