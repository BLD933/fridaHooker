#!/usr/bin/env python3
"""Compare a real capture with a clone capture: the fidelity number.

Both files are raw device captures, so this can be run on data already collected
without going back to the device.

    python3 compare_runs.py real.bin clone.bin [--out cmp.json]

The real file is readsnap16 output (16 scattered ball structs, 48 bytes each).
The clone file is readsnap output (one contiguous 0x1800 block, 16 balls of
0x180 bytes).

Ball identity is by the ball's own `id` field, not by slot order.
"""
import argparse
import json
import math
import struct
import sys
import time

N = 16
RECSZ = 48 * N
BALL = 0x180
BLOCK = BALL * N


def read_real(path):
    """readsnap16 -> [(t_us, [16 dicts])]."""
    data = open(path, "rb").read()
    out = []
    off = 0
    n = len(data)
    while off + 12 <= n:
        t_us, ln = struct.unpack_from("<QI", data, off)
        off += 12
        if ln != RECSZ or off + ln > n:
            break
        blob = data[off:off + ln]
        off += ln
        balls = []
        for i in range(N):
            p = i * 48
            x, y, vx, vy, spin = struct.unpack_from("<ddddd", blob, p)
            state, bid = struct.unpack_from("<ii", blob, p + 40)
            balls.append({"x": x, "y": y, "vx": vx, "vy": vy, "spin": spin,
                          "state": state, "id": bid})
        out.append((t_us, balls))
    return out


def read_clone(path):
    """readsnap over the contiguous block -> [(t_us, [16 dicts])]."""
    data = open(path, "rb").read()
    out = []
    off = 0
    n = len(data)
    while off + 12 <= n:
        t_us, ln = struct.unpack_from("<QI", data, off)
        off += 12
        if ln == 0 or off + ln > n:
            break                              # torn tail
        if ln != BLOCK:
            off += ln
            continue                           # a short pread is not usable
        blob = data[off:off + ln]
        off += ln
        balls = []
        for i in range(N):
            o = i * BALL
            x, y, vx, vy = struct.unpack_from("<dddd", blob, o + 0x20)
            state, bid = struct.unpack_from("<ii", blob, o + 0xA4)
            balls.append({"x": x, "y": y, "vx": vx, "vy": vy,
                          "state": state, "id": bid})
        out.append((t_us, balls))
    return out


def moving_window(samples, rest_v=0.5):
    """The samples from the first movement to the last movement, trimmed.

    Everything before the shot and after the balls settle is identical in both
    runs, and it dominates the sample count; keeping it would make the
    comparison a test of the trim, not of the physics.
    """
    first = last = None
    for k, (_t, balls) in enumerate(samples):
        moving = any(abs(b["vx"]) > rest_v or abs(b["vy"]) > rest_v for b in balls)
        if moving:
            if first is None:
                first = k
            last = k
    if first is None:
        return []
    return samples[first:last + 1]


def t0_index(samples):
    """Index of the first sample where the cue is actually moving."""
    for k, (_t, balls) in enumerate(samples):
        if abs(balls[0]["vx"]) > 0.5 or abs(balls[0]["vy"]) > 0.5:
            return k
    return 0


class Grid:
    """A spatial hash for the nearest-point query: O(n) instead of O(n^2)."""

    def __init__(self, pts, cell=4.0):
        self.cell = cell
        self.pts = pts
        self.buckets = {}
        for i, (x, y) in enumerate(pts):
            k = (int(math.floor(x / cell)), int(math.floor(y / cell)))
            self.buckets.setdefault(k, []).append(i)

    def nearest(self, x, y):
        best = float("inf")
        bx = int(math.floor(x / self.cell))
        by = int(math.floor(y / self.cell))
        r = 0
        while r <= 40:
            # A point one ring further out is at least (r - 1) * cell away on
            # the axis that separates the rings, so once the best is under that
            # no further ring can improve it.
            if r > 0 and best <= ((r - 1) * self.cell) ** 2:
                break
            for i in range(bx - r, bx + r + 1):
                for j in range(by - r, by + r + 1):
                    for idx in self.buckets.get((i, j), ()):
                        px, py = self.pts[idx]
                        d = (px - x) ** 2 + (py - y) ** 2
                        if d < best:
                            best = d
            r += 1
        return math.sqrt(best) if best != float("inf") else float("inf")


def per_ball_paths(samples):
    """{ball id: [(x, y), ...]} in time order."""
    per = {}
    for _t, balls in samples:
        for b in balls:
            per.setdefault(b["id"], []).append((b["x"], b["y"]))
    return per


def resample_by_arclength(path, n=200):
    """n points evenly spaced along the path, by distance travelled.

    The two captures sample on the same clock but with a different phase and a
    slightly different rate, so a raw nearest-point query measures how the
    samples happened to land, not whether the curves agree.  Arc length is
    clock-free: two runs following the same curve produce the same list.
    """
    if len(path) < 2:
        return list(path)
    acc = [0.0]
    for (x0, y0), (x1, y1) in zip(path, path[1:]):
        acc.append(acc[-1] + math.hypot(x1 - x0, y1 - y0))
    total = acc[-1]
    if total <= 0:
        return [path[0]] * n
    out = []
    j = 0
    for i in range(n):
        s = total * i / (n - 1)
        while j + 1 < len(acc) and acc[j + 1] < s:
            j += 1
        if j + 1 >= len(acc):
            out.append(path[-1])
            continue
        seg = acc[j + 1] - acc[j]
        f = 0.0 if seg <= 0 else (s - acc[j]) / seg
        (x0, y0), (x1, y1) = path[j], path[j + 1]
        out.append((x0 + (x1 - x0) * f, y0 + (y1 - y0) * f))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("real")
    ap.add_argument("clone")
    ap.add_argument("--out", default=None)
    ap.add_argument("--rest-v", type=float, default=0.5)
    args = ap.parse_args()

    real = read_real(args.real)
    clone = read_clone(args.clone)
    print("real: %d samples   clone: %d samples" % (len(real), len(clone)))

    rm = moving_window(real, args.rest_v)
    cm = moving_window(clone, args.rest_v)
    print("moving window: real %d   clone %d" % (len(rm), len(cm)))
    if not rm or not cm:
        print("no motion detected")
        return

    # the clone's window starts when the CUE starts moving; the real window may
    # start a hair earlier, so trim both to their own cue-motion index
    kr = t0_index(rm)
    kc = t0_index(cm)
    rm = rm[kr:]
    cm = cm[kc:]
    print("from cue motion: real %d   clone %d" % (len(rm), len(cm)))

    rp = per_ball_paths(rm)
    cp = per_ball_paths(cm)

    print("\n  id  real moved  clone moved  path dev  final dev  states")
    rows = []
    for bid in sorted(rp):
        a = rp[bid]
        b = cp.get(bid, [])
        if not b:
            continue
        # arc-length correspondence: sample i of one run answers sample i of the
        # other, so the deviation is curve disagreement, not sample phase
        ra = resample_by_arclength(a)
        rb = resample_by_arclength(b)
        dev = max(math.hypot(p[0] - q[0], p[1] - q[1]) for p, q in zip(ra, rb))
        moved_r = math.hypot(a[-1][0] - a[0][0], a[-1][1] - a[0][1])
        moved_c = math.hypot(b[-1][0] - b[0][0], b[-1][1] - b[0][1])
        fin = math.hypot(a[-1][0] - b[-1][0], a[-1][1] - b[-1][1])
        sr = rm[-1][1][[x["id"] for x in rm[-1][1]].index(bid)]["state"]
        sc = cm[-1][1][[x["id"] for x in cm[-1][1]].index(bid)]["state"]
        print("  %2d  %10.3f  %11.3f  %8.3f  %9.3f  %d -> %d"
              % (bid, moved_r, moved_c, dev, fin, sr, sc))
        rows.append({"id": bid, "real_moved": moved_r, "clone_moved": moved_c,
                     "path_dev": dev, "final_dev": fin,
                     "real_state": sr, "clone_state": sc})

    if rows:
        devs = [r["path_dev"] for r in rows]
        fins = [r["final_dev"] for r in rows]
        print("\n  path deviation: mean %.3f   max %.3f" % (sum(devs) / len(devs), max(devs)))
        print("  final deviation: mean %.3f   max %.3f" % (sum(fins) / len(fins), max(fins)))
        print("  (a ball is 7.6 units across)")

    if args.out:
        json.dump({"rows": rows}, open(args.out, "w"))
        print("  wrote %s" % args.out)


if __name__ == "__main__":
    main()
