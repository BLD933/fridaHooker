"""Fit the screen<->world mapping from a screenshot and detect the balls.

The camera drifts, so the mapping is re-derived per frame from the four corner pocket
mouths.  This is a measurement tool: it prints what it finds and the residual.
"""
import json
import sys

import numpy as np
from PIL import Image
from scipy import ndimage

POCKETS_WORLD = [(-127.0, -63.5), (127.0, -63.5), (-127.0, 63.5), (127.0, 63.5),
                 (0.0, -63.5), (0.0, 63.5)]


def felt_mask(a):
    r, g, b = a[:, :, 0], a[:, :, 1], a[:, :, 2]
    return (b > r + 15) & (g > r + 15) & (b > 70)


def dark_mask(a):
    r, g, b = a[:, :, 0], a[:, :, 1], a[:, :, 2]
    mx = a.max(axis=2)
    bg = (np.abs(r - 48) < 6) & (np.abs(g - 48) < 6) & (np.abs(b - 48) < 6)
    return (mx < 70) & ~bg


def ball_mask(a, box):
    r, g, b = a[:, :, 0], a[:, :, 1], a[:, :, 2]
    mx = a.max(axis=2)
    mn = a.min(axis=2)
    sat = mx - mn
    m = ((sat > 45) & (mx > 100)) | (mn > 170)
    x0, y0, x1, y1 = box
    m[:y0, :] = False
    m[y1:, :] = False
    m[:, :x0] = False
    m[:, x1:] = False
    return m


def blobs(mask, area_lo, area_hi, ratio_lo=0.6, ratio_hi=1.6):
    lab, n = ndimage.label(mask)
    if n == 0:
        return []
    objs = ndimage.find_objects(lab)
    sizes = ndimage.sum(mask, lab, range(1, n + 1))
    out = []
    for i, sl in enumerate(objs):
        h = sl[0].stop - sl[0].start
        w = sl[1].stop - sl[1].start
        area = sizes[i]
        if area_lo < area < area_hi and ratio_lo < w / max(h, 1) < ratio_hi:
            cy, cx = ndimage.center_of_mass(mask, lab, i + 1)
            out.append((float(cx), float(cy), int(w), int(h), int(area)))
    return out


def fit_affine(world, screen):
    """least squares world->screen, 6 params"""
    A = []
    for (wx, wy), (px, py) in zip(world, screen):
        A.append([wx, wy, 1, 0, 0, 0])
        A.append([0, 0, 0, wx, wy, 1])
    b = []
    for (wx, wy), (px, py) in zip(world, screen):
        b.append(px)
        b.append(py)
    coef, *_ = np.linalg.lstsq(np.array(A, float), np.array(b, float), rcond=None)
    return coef


def apply_affine(coef, wx, wy):
    a, b_, c, d, e, f = coef
    return (a * wx + b_ * wy + c, d * wx + e * wy + f)


def main(path, expect=None):
    im = Image.open(path).convert("RGB")
    a = np.array(im).astype(int)
    H, W, _ = a.shape

    felt = felt_mask(a)
    lab, n = ndimage.label(felt)
    sizes = ndimage.sum(felt, lab, range(1, n + 1))
    big = lab == (int(np.argmax(sizes)) + 1)
    ys, xs = np.nonzero(big)
    box = (int(xs.min()), int(ys.min()), int(xs.max()) + 1, int(ys.max()) + 1)
    print("felt bbox", box)

    pockets = blobs(dark_mask(a), 900, 2600, 0.6, 1.6)
    pockets.sort(key=lambda t: (t[1], t[0]))
    print("pocket candidates", len(pockets))
    for p in pockets:
        print("   %.1f %.1f  %dx%d area=%d" % p)

    # four corners: the corner pockets sit at the extreme left/right of the felt.
    # The power gauge on the right and the side pockets are also dark blobs, so
    # restrict to blobs inside the felt's x range and away from the table's middle.
    cx_felt = (box[0] + box[2]) / 2.0
    left = [p for p in pockets if p[0] < cx_felt - 0.25 * (box[2] - box[0])]
    right = [p for p in pockets if p[0] > cx_felt + 0.25 * (box[2] - box[0])]
    corners = []
    for grp in (left, right):
        if len(grp) >= 2:
            corners.append(min(grp, key=lambda t: t[1]))
            corners.append(max(grp, key=lambda t: t[1]))
    if len(corners) != 4:
        print("could not find 4 corners")
        return
    corners.sort(key=lambda t: (t[1] > H * 0.5, t[0]))
    # order: TL, TR, BL, BR
    cw = [(-127.0, 63.5), (127.0, 63.5), (-127.0, -63.5), (127.0, -63.5)]
    cs = [(c[0], c[1]) for c in corners]
    coef = fit_affine(cw, cs)
    print("affine world->screen:", [round(float(x), 5) for x in coef])
    resid = [np.hypot(*(np.array(apply_affine(coef, w[0], w[1])) - np.array(s)))
             for w, s in zip(cw, cs)]
    print("corner residual max %.2f px" % max(resid))

    # inverse: screen -> world (fit_affine solves output = A . input)
    inv = fit_affine(cs, cw)

    bm = ball_mask(a, (box[0] + 20, box[1] + 20, box[2] - 20, box[3] - 20))
    balls = blobs(bm, 120, 1400, 0.65, 1.5)
    print("balls detected:", len(balls))
    rows = []
    for cx, cy, w, h, area in balls:
        wx, wy = apply_affine(inv, cx, cy)
        rows.append((round(wx, 2), round(wy, 2), round(cx, 1), round(cy, 1)))
    rows.sort(key=lambda t: (t[1], t[0]))
    for r in rows:
        print("   world (%7.2f,%7.2f)  screen (%7.1f,%7.1f)" % r)

    if expect:
        known = json.load(open(expect))
        print("expected world points:")
        for p in known:
            print("   ", p)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
