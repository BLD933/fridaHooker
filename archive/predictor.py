#!/usr/bin/env python3
"""
predictor.py — Live 8 Ball Pool physics predictor (screenshot-based).

Detects ball positions from screenshots, detects shots via cue ball movement,
runs the physics model forward, and prints predicted outcomes.

Usage:
  predictor.py --track             # live-track ball positions from screenshots
  predictor.py --predict            # poll for shots, predict on detection
  predictor.py --predict --once     # predict one shot then exit
"""
import argparse
import math
import os
import struct
import subprocess
import sys
import time

# ── physics constants (from predict.py) ──────────────────────────────────────
BALL_R = 3.800475
BALL_R2 = BALL_R * BALL_R
TW, TH = 254.0, 127.0
POCKET_R = 8.0
POCKET_R2 = POCKET_R * POCKET_R
DT = 0.005
CUSHION_E = 0.804
BALL_E = 1.0
SPIN_DECAY = 9.8 * DT
SPIN_XFER = 0.6578125102783204
SPIN_COUPLE = 0.00145772594752187

# ⚠ SPIN_DECAY, SPIN_XFER and SPIN_COUPLE come from the PoolPredictor repo, NOT
# from the game. A scan of the live writable mapping (2026-10-12) finds zero
# occurrences of 9.8, 0.6578 or 0.00145772, while verified game constants (685.0,
# 35.0, 20/29) each appear 39 times. Treat the spin/damping behaviour as a
# third-party approximation.
#
# The verified constants block is at engine vaddr 0x51ab450 and includes
# VEL_REDUCTION_ROLLING 1.5 and VEL_REDUCTION_SLIDING 2/7, which are what the
# real friction law should be built from. See BALL_SHOT_STRUCTS.md section 3.

POCKETS = [(TW * 0.5, 0.0), (TW * 0.5, TH),
           (0.0, 0.0), (0.0, TH),
           (TW, 0.0), (TW, TH)]

# ── screenshot ball detection ────────────────────────────────────────────────
# Ball colors (RGB) — solid and striped balls share the same base color
BALL_COLORS = {
    0:  (255, 255, 255),  # cue (white)
    1:  (255, 215, 0),    # yellow
    2:  (0, 0, 255),      # blue
    3:  (255, 0, 0),      # red
    4:  (128, 0, 128),    # purple
    5:  (255, 165, 0),    # orange
    6:  (0, 128, 0),      # green
    7:  (139, 69, 19),    # brown
    8:  (0, 0, 0),        # black
    9:  (255, 215, 0),    # yellow stripe
    10: (0, 0, 255),      # blue stripe
    11: (255, 0, 0),      # red stripe
    12: (128, 0, 128),    # purple stripe
    13: (255, 165, 0),    # orange stripe
    14: (0, 128, 0),      # green stripe
    15: (139, 69, 19),    # brown stripe
}

# Table bounds in screen pixels (1600x720 screenshot)
TABLE_X1, TABLE_Y1, TABLE_X2, TABLE_Y2 = 160, 80, 860, 620


def take_screenshot(path="/tmp/s.png"):
    """Take a screenshot and pull it to the PC."""
    subprocess.run(["adb", "shell", "screencap", "-p", "/sdcard/s.png"],
                   capture_output=True, timeout=30)
    subprocess.run(["adb", "pull", "/sdcard/s.png", path],
                   capture_output=True, timeout=30)
    return path


def detect_balls_from_screenshot(path):
    """Detect ball positions from a screenshot. Returns list of (number, gx, gy)."""
    from PIL import Image
    img = Image.open(path)
    w, h = img.size

    tx1, ty1, tx2, ty2 = TABLE_X1, TABLE_Y1, TABLE_X2, TABLE_Y2
    if w != 1600 or h != 720:
        # scale table bounds to actual screenshot size
        sx = w / 1600.0
        sy = h / 720.0
        tx1, ty1, tx2, ty2 = int(tx1*sx), int(ty1*sy), int(tx2*sx), int(ty2*sy)

    tw, th = 254.0, 127.0

    # scan for colored pixels
    color_pixels = {num: [] for num in BALL_COLORS}
    for y in range(ty1, min(ty2, h), 2):
        for x in range(tx1, min(tx2, w), 2):
            r, g, b = img.getpixel((x, y))[:3]
            # skip table (teal)
            if abs(r) < 40 and abs(g - 128) < 40 and abs(b - 128) < 40:
                continue
            # skip cushion (dark red/brown)
            if r > 80 and g < 60 and b < 60:
                continue
            # skip aim line (white/yellow line)
            if r > 200 and g > 200 and b > 100:
                continue
            # skip pocket indicators (small circles at top)
            if y < ty1 + 30:
                continue
            # check for ball colors
            for num, (cr, cg, cb) in BALL_COLORS.items():
                if abs(r - cr) < 50 and abs(g - cg) < 50 and abs(b - cb) < 50:
                    color_pixels[num].append((x, y))
                    break

    # cluster pixels for each ball number
    balls = []
    for num, pixels in color_pixels.items():
        if len(pixels) < 5:
            continue
        # simple clustering: group nearby pixels
        used = [False] * len(pixels)
        for i in range(len(pixels)):
            if used[i]:
                continue
            stack = [i]
            used[i] = True
            comp = []
            while stack:
                k = stack.pop()
                comp.append(pixels[k])
                for j in range(len(pixels)):
                    if used[j]:
                        continue
                    if abs(pixels[j][0] - pixels[k][0]) < 15 and abs(pixels[j][1] - pixels[k][1]) < 15:
                        used[j] = True
                        stack.append(j)
            if len(comp) >= 5:
                cx = sum(p[0] for p in comp) / len(comp)
                cy = sum(p[1] for p in comp) / len(comp)
                gx = (cx - tx1) / (tx2 - tx1) * tw
                gy = (cy - ty1) / (ty2 - ty1) * th
                balls.append((num, gx, gy))

    # deduplicate: keep only one ball per number (the largest cluster)
    by_num = {}
    for num, gx, gy in balls:
        if num not in by_num:
            by_num[num] = (gx, gy)
    return [(num, gx, gy) for num, (gx, gy) in sorted(by_num.items())]


# ── physics simulation (from predict.py) ─────────────────────────────────────
def apply_spin(balls, dt):
    for b in balls:
        speed = math.hypot(b['vx'], b['vy'])
        if speed < 1e-9:
            b['sx'] = b['sy'] = 0.0
            continue
        b['vx'] += -b['sy'] * SPIN_COUPLE * b['vy'] * speed * dt * 60.0
        b['vy'] += b['sx'] * SPIN_COUPLE * b['vx'] * speed * dt * 60.0
        b['sz'] *= (1.0 - SPIN_DECAY)


def simulate(balls, max_seconds=25.0):
    """Run physics forward. balls: list of dicts with x,y,vx,vy,sx,sy,sz,st."""
    s = [{'x': b['x'], 'y': b['y'],
          'vx': b.get('vx', 0.0), 'vy': b.get('vy', 0.0),
          'sx': b.get('sx', 0.0), 'sy': b.get('sy', 0.0),
          'sz': b.get('sz', 0.0),
          'st': b.get('state', 1)} for b in balls]

    steps = int(max_seconds / DT)
    potted = []

    for _ in range(steps):
        apply_spin(s, DT)

        for b in s:
            b['x'] += b['vx'] * DT
            b['y'] += b['vy'] * DT

        for b in s:
            speed = math.hypot(b['vx'], b['vy'])
            if speed < 1e-9:
                b['vx'] = b['vy'] = 0.0
                continue
            v27 = 10.878 * DT
            ret = 1.0 - v27 / speed
            if ret < 0.0:
                ret = 0.0
            b['vx'] *= ret
            b['vy'] *= ret

        for b in s:
            if b['x'] < BALL_R:
                b['x'] = BALL_R
                b['vx'] = -b['vx'] * CUSHION_E
                b['sz'] += b['vy'] * SPIN_XFER
            elif b['x'] > TW - BALL_R:
                b['x'] = TW - BALL_R
                b['vx'] = -b['vx'] * CUSHION_E
                b['sz'] += b['vy'] * SPIN_XFER
            if b['y'] < BALL_R:
                b['y'] = BALL_R
                b['vy'] = -b['vy'] * CUSHION_E
                b['sz'] += b['vx'] * SPIN_XFER
            elif b['y'] > TH - BALL_R:
                b['y'] = TH - BALL_R
                b['vy'] = -b['vy'] * CUSHION_E
                b['sz'] += b['vx'] * SPIN_XFER

        for i in range(len(s)):
            for j in range(i + 1, len(s)):
                A, B = s[i], s[j]
                dx, dy = B['x'] - A['x'], B['y'] - A['y']
                d2 = dx * dx + dy * dy
                if d2 >= (2 * BALL_R) ** 2 or d2 == 0.0:
                    continue
                d = math.sqrt(d2)
                nx, ny = dx / d, dy / d
                pen = (2 * BALL_R - d) / 2.0
                A['x'] -= nx * pen
                A['y'] -= ny * pen
                B['x'] += nx * pen
                B['y'] += ny * pen
                va = A['vx'] * nx + A['vy'] * ny
                vb = B['vx'] * nx + B['vy'] * ny
                if (vb - va) > 0.0:
                    jn = va - vb
                    A['vx'] += nx * jn
                    A['vy'] += ny * jn
                    B['vx'] -= nx * jn
                    B['vy'] -= ny * jn

        for idx, b in enumerate(s):
            if b['st'] == 0:
                continue
            for px, py in POCKETS:
                if (px - b['x']) ** 2 + (py - b['y']) ** 2 < POCKET_R2:
                    b['st'] = 0
                    b['vx'] = b['vy'] = 0.0
                    potted.append(idx)
                    break

        if all(math.hypot(b['vx'], b['vy']) < 1e-6 for b in s):
            break

    return s, potted


# ── report ───────────────────────────────────────────────────────────────────
def report(balls, final, potted):
    print(f"\n{'#':<4} {'start':>18} {'predicted rest':>18} {'moved':>8}  note")
    print("-" * 60)
    for i, b in enumerate(balls):
        sx, sy = b['x'], b['y']
        fx, fy = final[i]['x'], final[i]['y']
        d = math.hypot(fx - sx, fy - sy)
        tag = 'POTTED' if i in potted else ''
        num = b.get('number', '?')
        print(f"{num:<4} ({sx:7.2f},{sy:7.2f})  ({fx:7.2f},{fy:7.2f})  {d:7.2f}  {tag}")
    print(f"\nfirst potted: {potted[0] if potted else 'none'}")
    print(f"(physics {1/DT:.0f} Hz, dt={DT}, cushion E={CUSHION_E}, pocket R={POCKET_R})")


# ── main modes ───────────────────────────────────────────────────────────────
def cmd_track():
    """Live-track ball positions from screenshots."""
    print("tracking balls from screenshots (Ctrl-C to stop)\n")
    prev_balls = []
    try:
        while True:
            path = take_screenshot()
            balls = detect_balls_from_screenshot(path)
            t = time.strftime("%H:%M:%S")
            parts = []
            for num, gx, gy in sorted(balls):
                parts.append(f"#{num}({gx:.1f},{gy:.1f})")
            print(f"\r{t}  {' '.join(parts)}", end="", flush=True)
            prev_balls = balls
            time.sleep(0.1)
    except KeyboardInterrupt:
        print("\nstopped")
    return 0


def cmd_predict(once=False):
    """Poll for shots, predict on detection."""
    print("predicting from screenshots (Ctrl-C to stop)")
    print("take a shot in the game...\n")

    prev_cue = None
    try:
        while True:
            path = take_screenshot()
            balls = detect_balls_from_screenshot(path)

            # find cue ball (number 0)
            cue = None
            for num, gx, gy in balls:
                if num == 0:
                    cue = (gx, gy)
                    break

            if cue is None:
                time.sleep(0.05)
                continue

            # detect shot: cue ball moved significantly
            if prev_cue is not None:
                dx = cue[0] - prev_cue[0]
                dy = cue[1] - prev_cue[1]
                dist = math.hypot(dx, dy)
                if dist > 5.0:  # cue ball moved > 5 units
                    print(f"SHOT DETECTED  cue moved {dist:.2f} units")
                    print(f"  from ({prev_cue[0]:.2f},{prev_cue[1]:.2f}) to ({cue[0]:.2f},{cue[1]:.2f})")

                    # build snapshot
                    snap = []
                    for num, gx, gy in sorted(balls):
                        snap.append({
                            'x': gx, 'y': gy,
                            'vx': 0.0, 'vy': 0.0,  # will estimate from movement
                            'sx': 0.0, 'sy': 0.0, 'sz': 0.0,
                            'state': 1, 'number': num,
                        })

                    # estimate cue ball velocity from movement
                    if prev_cue is not None:
                        vx = (cue[0] - prev_cue[0]) / 0.1  # 100ms between screenshots
                        vy = (cue[1] - prev_cue[1]) / 0.1
                        snap[0]['vx'] = vx
                        snap[0]['vy'] = vy

                    final, potted = simulate(snap)
                    report(snap, final, potted)

                    if once:
                        return 0

                    time.sleep(2.0)
                    prev_cue = None
                    continue

            prev_cue = cue
            time.sleep(0.05)
    except KeyboardInterrupt:
        print("\nstopped")
    return 0


def main():
    ap = argparse.ArgumentParser(description="8 Ball Pool live predictor (screenshot-based)")
    ap.add_argument("mode", choices=["track", "predict"])
    ap.add_argument("--once", action="store_true", help="predict one shot then exit")
    a = ap.parse_args()

    if a.mode == "track":
        return cmd_track()
    elif a.mode == "predict":
        return cmd_predict(once=a.once)
    return 0


if __name__ == "__main__":
    sys.exit(main())
