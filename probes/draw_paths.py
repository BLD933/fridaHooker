#!/usr/bin/env python3
"""Render sampled pool trajectories onto a table picture.

    python3 draw_paths.py traj.json [-o out.png] [--overlay bg.png]
                            [--trail-color-mode solid|type]

Input JSON:
  {"table": {"xmin","xmax","ymin","ymax","pockets":[[x,y],...]},
   "balls": [{"id","type","start":[x,y],"samples":[[t,x,y,vx,vy,state],...]}]}

state: 1 = on table, 4 = potted.   PIL + numpy only.
"""
import argparse
import colorsys
import json
import math
import os
import sys

import numpy as np
from PIL import Image, ImageDraw, ImageFont

BALL_R = 3.80048            # ball radius in world units
OUT_W, OUT_H = 1400, 800    # output size
SS = 3                      # supersampling factor (anti-aliasing)
TITLE_H, LEGEND_H, MARGIN = 58, 96, 22

SOLID = {0: (255, 255, 255), 1: (255, 212, 0), 2: (0, 90, 200), 3: (210, 30, 30),
         4: (110, 50, 160), 5: (240, 140, 20), 6: (20, 140, 60), 7: (120, 40, 30),
         8: (25, 25, 25)}
FELT, RAIL, POCKET = (18, 96, 55), (12, 58, 33), (8, 8, 10)
CANVAS_BG, INK, DIM = (14, 16, 19), (235, 238, 240), (170, 178, 184)

FONTS = ("/usr/share/fonts/liberation-sans-fonts/LiberationSans-Bold.ttf",
         "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
         "/usr/share/fonts/google-noto/NotoSans-Bold.ttf",
         "/usr/share/fonts/google-droid-sans-fonts/DroidSans-Bold.ttf",
         "/usr/share/fonts/liberation-sans-fonts/LiberationSans-Regular.ttf",
         "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf")


def type_color(t, mode="solid"):
    """Pool colour per type; stripes 9..15 reuse the stripe colour of 1..7."""
    if mode == "type":
        h = ((int(t) + 1) * 0.6180339887498949) % 1.0
        return tuple(int(c * 255) for c in colorsys.hsv_to_rgb(h, 0.78, 1.0))
    if not isinstance(t, int):
        return (190, 190, 190)
    if t in SOLID:
        return SOLID[t]
    if 9 <= t <= 15:
        return SOLID[t - 8]
    return (190, 190, 190)


def load_font(size, bold=True):
    cands = FONTS[:4] if bold else FONTS
    for p in cands:
        if os.path.exists(p):
            try:
                return ImageFont.truetype(p, size)
            except Exception:
                pass
    try:
        return ImageFont.load_default(size=size)
    except Exception:
        return ImageFont.load_default()


def resize_rgba(img, size):
    """Lanczos downscale in premultiplied alpha -- no dark fringes on edges."""
    arr = np.asarray(img).astype(np.float32)
    a = arr[..., 3:4] / 255.0
    pm = np.concatenate([arr[..., :3] * a, arr[..., 3:4]], axis=2)
    small = Image.fromarray(np.clip(pm, 0, 255).astype(np.uint8)).resize(size, Image.LANCZOS)
    arr2 = np.asarray(small).astype(np.float32)
    a2 = np.clip(arr2[..., 3:4] / 255.0, 1e-5, None)
    rgb = np.clip(arr2[..., :3] / a2, 0, 255)
    return Image.fromarray(np.concatenate([rgb, arr2[..., 3:4]], axis=2).astype(np.uint8))


def star_points(cx, cy, r, n=5, inner=0.45):
    pts = []
    for i in range(2 * n):
        ang = -math.pi / 2.0 + i * math.pi / n
        rad = r if i % 2 == 0 else r * inner
        pts.append((cx + rad * math.cos(ang), cy + rad * math.sin(ang)))
    return pts


def pt(proj, x, y):
    return (x * proj[0] + proj[2], y * proj[1] + proj[3])


def make_proj(table, area):
    """Fit the table into the draw area. Returns (proj, cushion_px)."""
    xmin, xmax, ymin, ymax = table["xmin"], table["xmax"], table["ymin"], table["ymax"]
    tw, th = xmax - xmin, ymax - ymin
    cush = 0.06 * tw
    ax0, ay0, ax1, ay1 = area
    scale = min((ax1 - ax0) / (tw + 2 * cush), (ay1 - ay0) / (th + 2 * cush))
    cx, cy = (xmin + xmax) / 2.0, (ymin + ymax) / 2.0
    acx, acy = (ax0 + ax1) / 2.0, (ay0 + ay1) / 2.0
    return (scale, -scale, acx - cx * scale, acy + cy * scale), cush * scale


def make_proj_transform(tr, bg_w, bg_h, table):
    """transform: {"scale": s, "tx": tx, "ty": ty}, px = x*s+tx, py = -y*s+ty.

    The transform normally lives in the background image's own pixels, so it is
    scaled along with the background into the output frame. If that pushes the
    table off-frame while the unscaled transform fits, it was already in output
    pixels -- use it as-is.
    """
    s, tx, ty = float(tr["scale"]), float(tr["tx"]), float(tr["ty"])
    kx, ky = OUT_W / float(bg_w), OUT_H / float(bg_h)
    scaled, direct = (s * kx, -s * ky, tx * kx, ty * ky), (s, -s, tx, ty)

    def on_frame(P):
        cx = (table["xmin"] + table["xmax"]) / 2.0
        cy = (table["ymin"] + table["ymax"]) / 2.0
        return 0 <= cx * P[0] + P[2] <= OUT_W and 0 <= cy * P[1] + P[3] <= OUT_H

    if not on_frame(scaled) and on_frame(direct):
        return direct
    return scaled


def draw_scene(table, balls, proj, cush_px, opaque_bg, paint_table=True):
    """Build the supersampled RGBA scene (table + paths + markers).

    proj/cush_px are in final-pixel units; everything here works in SS-space.
    """
    W, H = OUT_W * SS, OUT_H * SS
    scene = Image.new("RGBA", (W, H), CANVAS_BG + (255,) if opaque_bg else (0, 0, 0, 0))
    layer_tbl = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    layer_halo = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    dt, dh = ImageDraw.Draw(layer_tbl), ImageDraw.Draw(layer_halo)

    if opaque_bg:
        a_felt, a_rail, a_pock, a_path, a_halo, a_mark = 255, 255, 255, 255, 70, 255
    else:
        a_felt, a_rail, a_pock, a_path, a_halo, a_mark = 150, 130, 210, 205, 55, 225
    if not paint_table:
        a_felt = a_rail = a_pock = 0

    P = (proj[0] * SS, proj[1] * SS, proj[2] * SS, proj[3] * SS)
    cush = cush_px * SS
    tl = pt(P, table["xmin"], table["ymax"])
    br = pt(P, table["xmax"], table["ymin"])
    radius = max(6.0, 0.028 * abs(br[0] - tl[0]))

    # rails (outer) then felt (inner) -- cushions are ~6% of the table width
    dt.rounded_rectangle([tl[0] - cush, tl[1] - cush, br[0] + cush, br[1] + cush],
                         radius=radius + cush * 0.5, fill=RAIL + (a_rail,))
    dt.rounded_rectangle([tl[0], tl[1], br[0], br[1]], radius=radius, fill=FELT + (a_felt,))

    pr = 1.6 * BALL_R * abs(P[0])
    for pk in table["pockets"]:
        c = pt(P, pk[0], pk[1])
        dt.ellipse([c[0] - pr, c[1] - pr, c[0] + pr, c[1] + pr], fill=POCKET + (a_pock,))

    # halos under the solid lines so overlapping paths stay readable
    lw = max(2, int(3 * SS))
    for b in balls:
        if len(b["points"]) >= 2:
            dh.line([pt(P, x, y) for x, y in b["points"]], fill=b["color"] + (a_halo,),
                    width=int(lw * 2.6), joint="curve")

    scene = Image.alpha_composite(Image.alpha_composite(scene, layer_tbl), layer_halo)
    d = ImageDraw.Draw(scene)
    line_w = max(2, int(3 * SS))
    r_px = BALL_R * abs(P[0])

    for b in balls:
        col, pts = b["color"], b["points"]
        if len(pts) >= 2:
            d.line([pt(P, x, y) for x, y in pts], fill=col + (a_path,), width=line_w, joint="curve")

        s = pt(P, b["start"][0], b["start"][1])                     # start marker
        d.ellipse([s[0] - r_px, s[1] - r_px, s[0] + r_px, s[1] + r_px],
                  fill=col + (a_mark,), outline=(12, 12, 14, a_mark), width=max(1, int(1.5 * SS)))
        if pts:                                                    # end ring
            e = pt(P, pts[-1][0], pts[-1][1])
            rr = r_px * 0.6
            d.ellipse([e[0] - rr, e[1] - rr, e[0] + rr, e[1] + rr],
                      outline=col + (a_mark,), width=max(2, int(2.5 * SS)))
        if b["potted"]:                                            # potted annotation
            e = pt(P, pts[-1][0], pts[-1][1])
            d.polygon(star_points(e[0], e[1], r_px * 1.15), fill=col + (a_mark,),
                      outline=(15, 15, 18, a_mark))
            pk = b["near_pocket"]
            if pk is not None:
                pc = pt(P, pk[0], pk[1])
                d.line([(e[0], e[1]), (pc[0], pc[1])], fill=col + (a_mark,),
                       width=max(1, int(1.5 * SS)))
                d.ellipse([pc[0] - pr * 0.25, pc[1] - pr * 0.25,
                           pc[0] + pr * 0.25, pc[1] + pr * 0.25],
                          outline=col + (a_mark,), width=max(1, int(1.5 * SS)))
    return scene


def draw_chrome(scene, moved, duration_ms):
    """Title + legend, drawn opaque on the (supersampled) scene."""
    d = ImageDraw.Draw(scene)
    f_title, f_small = load_font(int(21 * SS)), load_font(int(13 * SS), bold=False)
    d.text((MARGIN * SS, int(13 * SS)), "predicted trajectories", font=f_title, fill=INK + (255,))
    d.text((MARGIN * SS, int(37 * SS)), "%d balls moved  ·  %d ms" % (len(moved), duration_ms),
           font=f_small, fill=DIM + (255,))

    y, x, sw = (OUT_H - LEGEND_H + 26) * SS, MARGIN * SS, 8 * SS
    d.text((x, y - int(12 * SS)), "legend:", font=f_small, fill=DIM + (255,))
    x += int(52 * SS)
    for b in moved:
        d.ellipse([x - sw, y - sw, x + sw, y + sw], fill=b["color"] + (255,),
                  outline=(20, 20, 24, 255), width=max(1, int(1 * SS)))
        d.text((x + int(12 * SS), y), "0 cue" if b["id"] == 0 else str(b["id"]),
               font=f_small, fill=INK + (255,), anchor="lm")
        x += int(74 * SS)


def parse_balls(raw_balls, table, mode):
    """Turn the JSON ball list into render records. Bad balls are skipped."""
    balls = []
    for idx, rb in enumerate(raw_balls if isinstance(raw_balls, list) else []):
        if not isinstance(rb, dict):
            continue
        try:
            start = rb.get("start")
            if not isinstance(start, (list, tuple)) or len(start) < 2:
                raise ValueError("missing 'start'")
            sx, sy = float(start[0]), float(start[1])
            samples = rb.get("samples")
            samples = samples if isinstance(samples, list) else []
            pts, tmax, last_state = [], 0, None
            for s in samples:
                if not isinstance(s, (list, tuple)) or len(s) < 3:
                    continue
                try:
                    t, x, y = float(s[0]), float(s[1]), float(s[2])
                except (TypeError, ValueError):
                    continue
                pts.append((x, y))
                tmax = max(tmax, t)
                if len(s) >= 6:
                    try:
                        last_state = int(s[5])
                    except (TypeError, ValueError):
                        last_state = None
            near = None
            if last_state == 4 and pts:
                ex, ey = pts[-1]
                cands = [(math.hypot(ex - px, ey - py), (px, py)) for px, py in table["pockets"]]
                if cands:
                    dist, best = min(cands, key=lambda c: c[0])
                    near = best if dist <= 12.0 else None
            balls.append({
                "id": rb.get("id", idx), "type": rb.get("type", 0), "start": (sx, sy),
                "points": pts, "potted": last_state == 4, "color": type_color(rb.get("type", 0), mode),
                "moved": any(abs(x - sx) > 0.5 or abs(y - sy) > 0.5 for x, y in pts),
                "near_pocket": near, "tmax": tmax})
        except Exception as e:  # one malformed ball must not kill the render
            print("warning: skipping a malformed ball: %s" % e, file=sys.stderr)
    return balls


def main(argv=None):
    ap = argparse.ArgumentParser(description="Draw predicted pool trajectories as a PNG.")
    ap.add_argument("traj", help="trajectory JSON file")
    ap.add_argument("-o", "--output", default=None,
                    help="output PNG (default: input basename with .png)")
    ap.add_argument("--overlay", default=None, help="background PNG to draw on top of")
    ap.add_argument("--no-table", action="store_true",
                    help="do not paint the table/rails/pockets: overlay only the paths")
    ap.add_argument("--trail-color-mode", choices=["solid", "type"], default="solid",
                    help="solid = real pool colours, type = distinct hue per ball type")
    args = ap.parse_args(argv)

    try:
        with open(args.traj, "r") as f:
            data = json.load(f)
    except OSError as e:
        print("error: cannot read %s: %s" % (args.traj, e), file=sys.stderr)
        return 1
    except ValueError as e:
        print("error: malformed JSON in %s: %s" % (args.traj, e), file=sys.stderr)
        return 1
    if not isinstance(data, dict):
        print("error: %s must contain a JSON object at the top level" % args.traj, file=sys.stderr)
        return 1

    out_path = args.output or (os.path.splitext(args.traj)[0] + ".png")
    rt = data.get("table")
    rt = rt if isinstance(rt, dict) else {}
    try:
        table = {"xmin": float(rt.get("xmin", -127.0)), "xmax": float(rt.get("xmax", 127.0)),
                 "ymin": float(rt.get("ymin", -63.5)), "ymax": float(rt.get("ymax", 63.5)),
                 "pockets": []}
        for pk in rt.get("pockets") or []:
            if isinstance(pk, (list, tuple)) and len(pk) >= 2:
                table["pockets"].append((float(pk[0]), float(pk[1])))
    except (TypeError, ValueError) as e:
        print("error: bad 'table' block: %s" % e, file=sys.stderr)
        return 1

    balls = parse_balls(data.get("balls"), table, args.trail_color_mode)
    duration = int(max([b["tmax"] for b in balls] + [0]))
    moved_balls = [b for b in balls if b["moved"]]

    overlay_img = None
    if args.overlay:
        tr = data.get("transform")
        if isinstance(tr, dict) and "scale" in tr:
            try:
                overlay_img = Image.open(args.overlay).convert("RGB")
            except OSError as e:
                print("error: cannot read overlay %s: %s" % (args.overlay, e), file=sys.stderr)
                return 1
            proj = make_proj_transform(tr, overlay_img.width, overlay_img.height, table)
            cush_px = 0.06 * (table["xmax"] - table["xmin"]) * abs(proj[0])
        else:
            print("warning: --overlay given but the JSON has no 'transform' object; skipping "
                  "overlay rendering and writing the plain table PNG", file=sys.stderr)
    if overlay_img is None:
        proj, cush_px = make_proj(table, (MARGIN, TITLE_H, OUT_W - MARGIN, OUT_H - LEGEND_H))

    scene = draw_scene(table, balls, proj, cush_px, overlay_img is None,
                       paint_table=not args.no_table)
    draw_chrome(scene, moved_balls, duration)
    small = resize_rgba(scene, (OUT_W, OUT_H))

    if overlay_img is not None:
        base = overlay_img.resize((OUT_W, OUT_H), Image.LANCZOS).convert("RGBA")
        final = Image.alpha_composite(base, small)
    else:
        final = Image.alpha_composite(Image.new("RGBA", (OUT_W, OUT_H), CANVAS_BG + (255,)), small)

    try:
        final.convert("RGB").save(out_path)
    except OSError as e:
        print("error: cannot write %s: %s" % (out_path, e), file=sys.stderr)
        return 1
    print("wrote %s (%dx%d, %d ball(s) moved, %d ms)" % (out_path, OUT_W, OUT_H, len(moved_balls), duration))
    return 0


if __name__ == "__main__":
    sys.exit(main())
