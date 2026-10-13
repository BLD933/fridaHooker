#!/usr/bin/env python3
"""
8 Ball Pool shot predictor — corrected physics.

Constants verified from PoolPredictor source
(app/src/main/cpp/mod/data/GameConstants.h, mod/predictor/Prediction.cpp):

    BALL_RADIUS          3.800475
    TABLE                254.0 x 127.0
    POCKET_RADIUS        8.0        (not 6.0)
    TIME_PER_TICK        0.005      -> 200 Hz (not 60 Hz)
    CUSHION_RESTITUTION  0.804      (not 0.8)
    BALL_BALL_RESTITUTION 1.0       (elastic exchange)
    SPIN_DECAY           0.049/tick (9.8 * TIME_PER_TICK)
    SPIN_TRANSFER_CUSHION 0.6578125102783204
    SPIN_VEL_COUPLING    0.00145772594752187

Integration is semi-implicit Euler (pos += v*dt, then update v) — identical
to the game's own `move:` IMP at libbase+0x2c48198:
    fmul v1.2d, v0.2d, v1.d[0]   ; v*dt
    fadd v1.2d, v0.2d, v1.2d    ; pos + v*dt
    str  q1, [x0, #0x20]

Reads ball positions from a screenshot (no hooking, no memory access), so
there is no anti-cheat surface. For per-ball velocity and spin, read the
game struct directly: +0x20 position, +0x30 velocity, +0x48 spin (vec3d),
+0xa4 state, +0xa8 number.

Velocity decay is spin/speed dependent, not a fixed retention factor:
    v27 = (TIME_PER_TICK - dt_since) * 10.878
    retention = 1.0 - v27 / speed

⚠ **10.878 IS NOT THE GAME'S CONSTANT.** It, along with SPIN_XFER (0.6578) and
SPIN_COUPLE (0.00145772), comes only from the PoolPredictor repo. A search of the
live writable mapping (2026-10-12) finds **zero occurrences** of 10.878, 0.6578,
0.00145772 or 9.8 — while verified constants such as 685.0, 35.0 and 20/29 each
appear 39 times. So the decay, cushion-spin-transfer and spin-coupling terms in
this file are a third-party reimplementation, not a reading of the game.

The constants that ARE verified appear in the runtime block at engine vaddr
0x51ab450 — see BALL_SHOT_STRUCTS.md section 3. The friction law that consumes
VEL_REDUCTION_ROLLING (1.5) and VEL_REDUCTION_SLIDING (2/7) is not yet recovered;
that is what should replace the 10.878 formula.
"""
import sys
import math

BALL_R = 3.800475
BALL_R2 = BALL_R * BALL_R
TW, TH = 254.0, 127.0
POCKET_R = 8.0
POCKET_R2 = POCKET_R * POCKET_R
DT = 0.005                 # 200 Hz
CUSHION_E = 0.804
BALL_E = 1.0
SPIN_DECAY = 9.8 * DT      # 0.049
SPIN_XFER = 0.6578125102783204
SPIN_COUPLE = 0.00145772594752187

POCKETS = [(TW * 0.5, 0.0), (TW * 0.5, TH),
           (0.0, 0.0), (0.0, TH),
           (TW, 0.0), (TW, TH)]


def make_balls(balls):
    """balls: iterable of dicts with x, y and optional vx, vy, sx, sy, sz."""
    return [{'x': b['x'], 'y': b['y'],
             'vx': b.get('vx', 0.0), 'vy': b.get('vy', 0.0),
             'sx': b.get('sx', 0.0), 'sy': b.get('sy', 0.0),
             'sz': b.get('sz', 0.0),
             'st': b.get('state', 1)} for b in balls]


def apply_spin(balls, dt):
    """Side spin curves the path; z-spin decays."""
    for b in balls:
        speed = math.hypot(b['vx'], b['vy'])
        if speed < 1e-9:
            b['sx'] = b['sy'] = 0.0
            continue
        # spin.x/.y induce lateral acceleration proportional to velocity
        b['vx'] += -b['sy'] * SPIN_COUPLE * b['vy'] * speed * dt * 60.0
        b['vy'] += b['sx'] * SPIN_COUPLE * b['vx'] * speed * dt * 60.0
        b['sz'] *= (1.0 - SPIN_DECAY)


def simulate(balls, cue, power, angle_deg, spin=(0.0, 0.0), max_seconds=25.0):
    """Run the physics forward. Returns (traces, final_state, potted)."""
    s = make_balls(balls)
    a = math.radians(angle_deg)
    # velocity from power/angle
    s[cue]['vx'] = power * math.cos(a)
    s[cue]['vy'] = power * math.sin(a)
    # spin from side/top input; spinFactor = power / BALL_R (PoolPredictor)
    sf = power / BALL_R
    s[cue]['sx'] = -math.sin(a) * spin[0]
    s[cue]['sy'] = math.cos(a) * spin[0]
    s[cue]['sz'] = spin[1] * sf

    steps = int(max_seconds / DT)
    tr = [[(b['x'], b['y'])] for b in s]
    potted = []

    for _ in range(steps):
        apply_spin(s, DT)

        # integrate (semi-implicit Euler)
        for b in s:
            b['x'] += b['vx'] * DT
            b['y'] += b['vy'] * DT

        # speed-dependent decay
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

        # cushions
        for b in s:
            if b['x'] < BALL_R:
                b['x'] = BALL_R
                b['vx'] = -b['vx'] * CUSHION_E
                b['sz'] += b['vy'] * SPIN_XFER      # spin transfer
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

        # ball-ball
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

        # pockets
        for idx, b in enumerate(s):
            if b['st'] == 0:
                continue
            for px, py in POCKETS:
                if (px - b['x']) ** 2 + (py - b['y']) ** 2 < POCKET_R2:
                    b['st'] = 0
                    b['vx'] = b['vy'] = 0.0
                    potted.append(idx)
                    break

        for i, b in enumerate(s):
            tr[i].append((b['x'], b['y']))

        if all(math.hypot(b['vx'], b['vy']) < 1e-6 for b in s):
            break

    return tr, s, potted


def report(balls, cue, power, angle, spin=(0.0, 0.0)):
    start = [(b['x'], b['y']) for b in balls]
    tr, final, potted = simulate(balls, cue, power, angle, spin)
    print(f'{"#":<8}{"start":>19}{"rest":>19}{"moved":>9}   note')
    for i, b in enumerate(balls):
        fx, fy = final[i]['x'], final[i]['y']
        d = math.hypot(fx - start[i][0], fy - start[i][1])
        tag = 'POTTED' if i in potted else ''
        print(f'{b.get("label","?"):<8}({start[i][0]:7.2f},{start[i][1]:7.2f})'
              f'  ({fx:7.2f},{fy:7.2f}){d:9.2f}   {tag}')
    print(f'\nfirst potted: {potted[0] if potted else "none"}')
    print(f'(physics {1/DT:.0f} Hz, dt={DT}, cushion E={CUSHION_E}, '
          f'pocket R={POCKET_R})')
    return tr, final, potted


if __name__ == '__main__':
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument('--power', type=float, default=30.0)
    p.add_argument('--angle', type=float, default=0.0)
    p.add_argument('--side', type=float, default=0.0)
    p.add_argument('--top', type=float, default=0.0)
    a = p.parse_args()

    # demo layout: cue at (60,63.5), ball 1 at (150,63.5)
    demo = [{'label': 'cue', 'x': 60.0, 'y': 63.5},
            {'label': '1', 'x': 150.0, 'y': 63.5}]
    report(demo, 0, a.power, a.angle, (a.side, a.top))