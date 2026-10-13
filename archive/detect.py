#!/usr/bin/env python3
"""detect.py — find pool balls in a screenshot.

Replaces the old per-pixel colour matcher in predictor.py, which found 2/16
balls because balls were being absorbed into oversized components.

Method (calibrated on a live 1600x720 shot, see docs/TABLE-CALIBRATION.md):
  1. felt mask -> playfield bbox via row/column felt *fraction*
  2. ~felt connected components (8-connected) inside the playfield
  3. drop the pocket/rail mega-components, keep blobs that are ball-shaped
     (correct size, circular, solid fill)
  4. classify each survivor by its median interior colour

Ball identity is NOT assumed: a colour maps to a base hue, and both a solid and
a stripe can share it. Blobs are deduplicated by position, not by colour.
"""
import subprocess
import sys
from collections import deque

import numpy as np
from PIL import Image

# ── geometry (game units) ─────────────────────────────────────────────────────
TW, TH = 254.0, 127.0

# ── colour classification ─────────────────────────────────────────────────────
# Base hues, keyed by the colour seen at a ball's core. Stripes read as their
# own colour in this game rather than white-with-a-band, so each gets its own
# entry; SOLIDS and STRIPES are kept apart so two balls of the same hue are
# still distinguishable by index rather than collapsed.
BASE_HUES = {
    "yellow":  (255, 215,   0),
    "blue":    (  0,   0, 255),
    "red":     (255,   0,   0),
    "purple":  (128,   0, 128),
    "orange":  (255, 140,   0),
    "green":   (  0, 160,   0),
    "brown":   (110,  70,  40),
    "black":   ( 25,  25,  25),
    "white":   (245, 245, 245),
}


def felt_mask(a):
    """Teal felt: G and B well above R."""
    R = a[:, :, 0].astype(np.int16)
    G = a[:, :, 1].astype(np.int16)
    B = a[:, :, 2].astype(np.int16)
    return (G > R + 25) & (B > R + 25) & (G > 120) & (B > 120)


def playfield(a):
    """Bounding box of the felt, from row/column felt fractions."""
    f = felt_mask(a)
    rf = f.mean(axis=1)
    cf = f.mean(axis=0)
    ys = np.where(rf > 0.55)[0]
    xs = np.where(cf > 0.35)[0]
    if len(ys) < 50 or len(xs) < 50:
        return None
    return int(xs.min()), int(xs.max()), int(ys.min()), int(ys.max())


def components(mask):
    """8-connected components. Returns list of pixel-coordinate lists."""
    H, W = mask.shape
    lab = np.zeros(mask.shape, dtype=bool)
    seen = np.zeros(mask.shape, dtype=bool)
    out = []
    for y0 in range(H):
        for x0 in range(W):
            if not mask[y0, x0] or seen[y0, x0]:
                continue
            q = deque([(y0, x0)])
            seen[y0, x0] = True
            pix = []
            while q:
                cy, cx = q.popleft()
                pix.append((cy, cx))
                for dy in (-1, 0, 1):
                    for dx in (-1, 0, 1):
                        ny, nx = cy + dy, cx + dx
                        if 0 <= ny < H and 0 <= nx < W and mask[ny, nx] and not seen[ny, nx]:
                            seen[ny, nx] = True
                            q.append((ny, nx))
            out.append(pix)
    return out


def ball_shaped(npx, w, h, px_per_unit):
    """A ball is ~2*3.8 units across => ~30 px at this resolution."""
    d = px_per_unit * 7.6
    if not (0.55 * d <= w <= 1.7 * d):
        return False
    if not (0.55 * d <= h <= 1.7 * d):
        return False
    if w / h > 1.8 or h / w > 1.8:
        return False
    if npx < 0.35 * d * d:      # too sparse to be a solid disc
        return False
    if npx / (w * h) < 0.55:    # must be reasonably solid, not a thin shadow
        return False
    return True


def classify(rgb):
    """Nearest base hue. Returns (name, distance)."""
    best, bd = None, 1e9
    for name, ref in BASE_HUES.items():
        d = sum((int(rgb[i]) - ref[i]) ** 2 for i in range(3))
        if d < bd:
            bd, best = d, name
    return best, bd ** 0.5


def detect(path, verbose=False):
    """Return a list of (hue, px, py, game_x, game_y, radius_px)."""
    a = np.asarray(Image.open(path).convert("RGB")).astype(np.int16)
    box = playfield(a)
    if box is None:
        return []
    X0, X1, Y0, Y1 = box
    w, h = X1 - X0, Y1 - Y0
    px_per_unit = w / TW

    m = ~felt_mask(a)[Y0:Y1, X0:X1]
    comps = components(m)

    balls = []
    for pix in comps:
        ys = [p[0] for p in pix]
        xs = [p[1] for p in pix]
        bw = max(xs) - min(xs) + 1
        bh = max(ys) - min(ys) + 1
        if not ball_shaped(len(pix), bw, bh, px_per_unit):
            continue
        # median colour of the interior (trim 25% off each side) so highlights
        # and shadowed rims do not dominate
        x0, x1 = min(xs), max(xs)
        y0, y1 = min(ys), max(ys)
        inner = [p for p in pix
                 if 0.25 * bw < (p[1] - x0) < 0.75 * bw
                 and 0.25 * bh < (p[0] - y0) < 0.75 * bh]
        inner = inner or pix
        cols = np.array([a[Y0 + p[0], X0 + p[1]] for p in inner])
        med = np.median(cols, axis=0)
        hue, dist = classify(med)
        cx = sum(xs) / len(xs) + X0
        cy = sum(ys) / len(ys) + Y0
        balls.append((hue, cx, cy, (cx - X0) / w * TW, (cy - Y0) / h * TH, bw / 2))

    if verbose:
        print(f"playfield x{X0}..{X1} y{Y0}..{Y1}  {len(comps)} components, "
              f"{len(balls)} ball-shaped", file=sys.stderr)
    return balls


def shoot(path="/tmp/shot.png"):
    subprocess.run(["adb", "shell", "screencap", "-p", "/sdcard/_s.png"],
                   capture_output=True, timeout=30)
    subprocess.run(["adb", "pull", "/sdcard/_s.png", path],
                   capture_output=True, timeout=30)
    return path


if __name__ == "__main__":
    p = sys.argv[1] if len(sys.argv) > 1 else shoot()
    print(f"image: {p}")
    balls = detect(p, verbose=True)
    print(f"\n{len(balls)} ball(s)")
    print(f"{'hue':>8} {'px':>7} {'py':>7} {'gx':>8} {'gy':>8} {'rpx':>6} {'d':>6}")
    for hue, cx, cy, gx, gy, r in sorted(balls, key=lambda b: -b[3]):
        print(f"{hue:>8} {cx:7.1f} {cy:7.1f} {gx:8.2f} {gy:8.2f} {r:6.1f}")