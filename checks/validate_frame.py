"""Validate the screen<->world mapping against the engine's own ball positions.

The screen fit is only useful if it is the same frame the physics uses.  This takes a
screenshot and the live ball positions from memory, projects the memory positions onto the
screen with the fitted transform, and compares them against the ball blobs actually
detected in the pixels.  A small residual means: draw the predicted paths in world
coordinates, project them with this transform, and they land on the real table.
"""
import json
import sys
import os

import numpy as np

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
import predict_shot as P
from fit_screen import (apply_affine, ball_mask, blobs, dark_mask, felt_mask,
                        fit_affine)

N = 16


def find_array(pid, tid, fetch):
    P.root("nohup /data/local/tmp/holdbyte %s %X 01 900 >/dev/null 2>&1 &" % (pid, 0)) if False else None
    for _ in range(12):
        out = P.sh("timeout 25 /data/local/tmp/rdwatch %d %x %x 12 1 2>&1" % (tid, fetch, 1 << 8))
        a, _, _ = P.parse_probe(out)
        if a:
            return a
    return None


def main(img_path):
    pid = int(P.sh("pidof %s" % P.PKG).strip().split()[0])
    base = P.engine_base(pid)
    step, fetch = P.find_step_and_fetch(pid, base)
    tid, hits = P.pick_physics_tid(pid, base, step)
    print("pid=%d tid=%s hits=%d" % (pid, tid, hits))

    import struct
    from PIL import Image
    a = np.array(Image.open(img_path).convert("RGB")).astype(int)
    H, W, _ = a.shape

    felt = felt_mask(a)
    lab, n = np.unique(a[:, :, 0], return_inverse=True)  # placeholder, unused
    from scipy import ndimage
    lab, n = ndimage.label(felt)
    sizes = ndimage.sum(felt, lab, range(1, n + 1))
    big = lab == (int(np.argmax(sizes)) + 1)
    ys, xs = np.nonzero(big)
    box = (int(xs.min()), int(ys.min()), int(xs.max()) + 1, int(ys.max()) + 1)

    pockets = blobs(dark_mask(a), 900, 2600, 0.6, 1.6)
    cx_felt = (box[0] + box[2]) / 2.0
    left = [p for p in pockets if p[0] < cx_felt - 0.25 * (box[2] - box[0])]
    right = [p for p in pockets if p[0] > cx_felt + 0.25 * (box[2] - box[0])]
    corners = []
    for grp in (left, right):
        corners.append(min(grp, key=lambda t: t[1]))
        corners.append(max(grp, key=lambda t: t[1]))
    corners.sort(key=lambda t: (t[1] > H * 0.5, t[0]))
    cw = [(-127.0, 63.5), (127.0, 63.5), (-127.0, -63.5), (127.0, -63.5)]
    cs = [(c[0], c[1]) for c in corners]
    coef = fit_affine(cw, cs)
    print("world->screen:", [round(float(x), 5) for x in coef])

    # the balls, from memory
    P.root("nohup /data/local/tmp/holdbyte %s %X 01 900 >/dev/null 2>&1 &" % (pid, 0)) if False else None
    o = P.sh("timeout 20 /data/local/tmp/rdwatch %d %x %x 8 1 2>&1" % (tid, step + 0x40, 1 << 22))
    x22 = next((int(l.split("x22=")[1].split()[0], 16) for l in o.splitlines() if "x22=" in l), None)
    P.root("nohup /data/local/tmp/holdbyte %s %X 01 900 >/dev/null 2>&1 &" % (pid, x22))
    import time
    time.sleep(1.2)
    array = find_array(pid, tid, fetch)
    P.sh("pkill -9 -f holdbyte")
    if not array:
        raise SystemExit("array not found")
    print("array %#x" % array)

    mem_balls = []
    for i in range(N):
        ptr = struct.unpack("<Q", P.read_mem(pid, array + i * 8, 8))[0]
        blob = P.read_mem(pid, ptr, 0x180)
        x, y = struct.unpack_from("<dd", blob, 0x20)
        bid = struct.unpack_from("<i", blob, 0xA8)[0]
        st = struct.unpack_from("<i", blob, 0xA4)[0]
        mem_balls.append({"id": bid, "x": x, "y": y, "state": st})

    bm = ball_mask(a, (box[0] + 20, box[1] + 20, box[2] - 20, box[3] - 20))
    pix = blobs(bm, 120, 1400, 0.65, 1.5)
    print("pixel blobs: %d   memory balls: %d" % (len(pix), len(mem_balls)))

    print("\n  id   world_x   world_y   proj_px   proj_py    nearest_px_blob   dist")
    devs = []
    for m in mem_balls:
        px, py = apply_affine(coef, m["x"], m["y"])
        best = None
        for cx, cy, w, h, area in pix:
            d = np.hypot(cx - px, cy - py)
            if best is None or d < best[0]:
                best = (d, cx, cy)
        devs.append(best[0])
        print("  %2d  %8.2f  %8.2f  %8.1f  %8.1f      (%6.1f,%6.1f)   %6.2f"
              % (m["id"], m["x"], m["y"], px, py, best[1], best[2], best[0]))
    devs = np.array(devs)
    print("\n  residual vs the nearest pixel blob: mean %.2f px   max %.2f px"
          % (devs.mean(), devs.max()))
    print("  (a ball is ~15 px across, so a mean under ~7 px means the projection lands on it)")
    json.dump({"coef": [float(x) for x in coef], "box": box,
               "world": [[m["x"], m["y"]] for m in mem_balls],
               "ids": [m["id"] for m in mem_balls],
               "residual_mean": float(devs.mean()), "residual_max": float(devs.max())},
              open("/home/bld/.claude/jobs/0042286c/tmp/frame.json", "w"))


main(sys.argv[1])
