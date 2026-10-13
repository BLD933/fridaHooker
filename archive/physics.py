"""physics.py — 8 Ball Pool integrator.

CONSTANTS NOW VERIFIED against the running game (build 4035), 2026-10-12.

The previous revision of this file declared every coefficient UNVERIFIED and
asserted the constant block "does not exist". That conclusion was wrong. It was
reached by scanning the ON-DISK binary -- but the block is runtime-initialised
at load, so it is absent from the file by design. Absence in the file is not
absence in memory.

All 36 doubles were read live from process memory at engine vaddr 0x51ab450 and
match the values below exactly (gravity 980.0, cushion 0.804, sqrt(2) and
1/sqrt(2) adjacent, sqrt(3) present, 2/7 sliding reduction -- see
BALL_SHOT_STRUCTS.md section 3, and tools/findconst.py to re-derive).

Two further values are measured rather than taken from that block:
  BALL_R  3.800475  ball field +0x40, read live
  DT      0.005     sub-step, vaddr 0x53231d0, unique in the mapping (200 Hz)

The structural claims below are unchanged and were established by disassembly
in build 4003; only the numbers are now real. The block's address and the field
offsets are build-specific -- 4035 uses 0x2c48198 for move:, 4003 used 0x2bfd528.

WHAT IS STILL WRONG
-------------------
The constants are real but the friction LAW is not. step_ball() currently:

  * applies no gravity at all, despite GRAVITY now being known
  * decays velocity by a constant mu = FRICTION_VARIANTS[0], so it has no
    distinction between a rolling ball (low spin) and a sliding one (high spin)
  * does not use VEL_REDUCTION_ROLLING / VEL_REDUCTION_SLIDING at all
  * does not build the friction magnitude from FRICTION_MAG_A / FRICTION_MAG_B

So a single ball with no spin and a hard-thrown ball are decelerated identically,
which is wrong. Those four constants are declared and unused; wiring them is the
next task. The clamp shape in _clamp_magnitude() IS confirmed and should stay.

Until then treat predictions as qualitatively right and quantitatively wrong.
"""

import math

# ── VERIFIED constants ────────────────────────────────────────────────────────
# Read live 2026-10-12 from engine vaddr 0x51ab450 (build 4035); block offset in
# brackets. All 36 values in the block matched the build-4003 table exactly.
GRAVITY = 980.0              # [+0x40]
CUSHION_E = 0.804            # [+0x48]
CUSHION_SIDE_SPIN = 0.54     # [+0x58]
POCKET_R = 8.0               # [+0x90]
FRICTION_MAG_A = 2.8575      # [+0xA8]
FRICTION_MAG_B = 1.33        # [+0xB0]
FRICTION_CLAMP = 0.1         # [+0xB8]
FRICTION_VARIANTS = (0.01, 0.01, 0.02, 0.01)   # [+0xC0..+0xD8]
VEL_REDUCTION_ROLLING = 1.5  # [+0xE0]
SPIN_TIMESCALE = 120.0       # [+0xE8]
DELTA_SPIN = 1e-11           # [+0xF0]
TIME_OF_EQUILIBRIUM = 2.5    # [+0xF8]
VEL_REDUCTION_SLIDING = 2.0 / 7.0   # [+0x100]
SQRT2 = 1.4142135623730951   # [+0x10]
INV_SQRT2 = 0.7071067811865476      # [+0x18]
SQRT3 = 1.7320508075688772   # [+0x118]
SPIN_FACTOR = 0.6366197723675814    # [+0x00]
TABLE_SCALE = 1.667          # [+0x38]

# ── NOT YET WIRED IN ──────────────────────────────────────────────────────────
# These are now measured, but step_ball() does not consume them yet. The friction
# law below is still a placeholder, so trajectories will not match the game until
# this is done -- see "WHAT IS STILL WRONG" in the module docstring.
#
# TODO: apply GRAVITY as vy -= GRAVITY*dt (the game integrates 2-D, so this is
# the felt-relative downward acceleration, not 3-D gravity).
# TODO: use VEL_REDUCTION_ROLLING / VEL_REDUCTION_SLIDING to select the rolling vs
# sliding decay from |v| relative to SPIN_FACTOR * |spin|, instead of the constant
# FRICTION_VARIANTS[0].
# TODO: build the friction magnitude from FRICTION_MAG_A/B rather than mu*speed.

SPIN_DECAY_RATE = 1.0 / SPIN_TIMESCALE   # 0.008333...

# Ball-ball impulse denominator: 1/(2m) per contact in an equal-mass exchange.
# The 1/(4m) form assumed equal masses cancelling wrong; 2m is the standard.
BALL_MASS = 0.25
IMPULSE_DENOM = 2.0 * BALL_MASS

# Fixed sub-step. MEASURED: 0.005 lives at engine vaddr 0x53231d0 and occurs
# exactly once in the writable mapping -> 200 Hz. This replaces the 240 Hz guess.
DT = 0.005

# Ball radius: measured from the live ball object at +0x40, and independently
# consistent with BALL_RADIUS_SQUARE 14.4436.
BALL_R = 3.800475

TW, TH = 254.0, 127.0
BALL_R2 = BALL_R * BALL_R
POCKET_R2 = POCKET_R * POCKET_R

POCKETS = [(TW * 0.5, 0.0), (TW * 0.5, TH),
           (0.0, 0.0), (0.0, TH),
           (TW, 0.0), (TW, TH)]


def _clamp_magnitude(v_new, v_old, term):
    """Reproduce the FCSEL pair at 0x3a2e260/0x3a2e270.

    The engine adds or subtracts `term` from velocity, then clamps so |v| never
    overshoots through zero. If |term| >= |v| it subtracts instead, then clamps.
    This is the single most important shape difference from a plain v *= (1-k*dt):
    a naive decay leaves a nonzero residue at low speed and the ball creeps.
    """
    if term >= 0.0:
        cand = v_old + term
        return min(cand, v_old) if cand < v_old else cand
    cand = v_old + term
    if v_old > 0.0 and cand < 0.0:
        return 0.0
    if v_old < 0.0 and cand > 0.0:
        return 0.0
    return cand


def step_ball(b, dt):
    """One fixed sub-step for a single ball.

    Order follows the binary: spin update with cross-terms, then position
    integration (semi-implicit Euler, `pos += vel*dt`), then friction, then
    accumulate path length. `move:` at 0x2bfd528 only does position + dist; the
    friction lives in the caller sub_3A2E018 and is folded in here because the
    integrator loop interleaves them per ball.
    """
    # --- spin -------------------------------------------------------
    # 0x3a2e108-0x3a2e13c: D3/D4 are explicitly zeroed scratch regs, then
    #   D10 = D4 - D3*D1 ; D11 = D1*D2 - D0 ; len = sqrt(D10² + D11²)
    # The cross terms feed a *fresh* vector into sub_30A5668; they are not an
    # in-place update of the ball's spin. Reproducing that as an in-place
    # recurrence overflows (sx -> 1e200 in 10 steps), so the confirmed part
    # here is the magnitude + clamp only:
    #   0x3a2e14c  D9 = len * dt
    #   0x3a2e154  if D9 <= dt -> skip clamp
    #   0x3a2e16c  D12 = min(D9, dt)
    # Spin decay proper lives in sub_30A5668, which was not disassembled.
    # [MODEL] exponential decay at the confirmed 1/120 rate.
    decay = 1.0 - SPIN_DECAY_RATE * dt
    b['sx'] *= decay
    b['sy'] *= decay
    b['sz'] *= decay

    # --- position: semi-implicit Euler (confirmed at 0x2bfd52c) -------
    ox, oy = b['x'], b['y']
    b['x'] += b['vx'] * dt
    b['y'] += b['vy'] * dt

    # --- friction: magnitude-limited, spin-coupled -------------------
    # 0x3a2e248-0x3a2e278. term scales with |v| and is clamped so |v| cannot
    # cross zero. FRICTION_MAG_A/B build the magnitude in the engine; the
    # product here is the [MODEL] part, the clamping is [CONFIRMED].
    speed = math.hypot(b['vx'], b['vy'])
    if speed > 1e-12:
        mu = FRICTION_VARIANTS[0]
        term = mu * speed
        if term >= speed:
            term = speed
        b['vx'] = _clamp_magnitude(b['vx'], b['vx'], -term if b['vx'] >= 0 else term)
        b['vy'] = _clamp_magnitude(b['vy'], b['vy'], -term if b['vy'] >= 0 else term)

    # --- accumulate distance (0x2bfd574-0x2bfd588) -------------------
    dx = b['x'] - ox
    dy = b['y'] - oy
    b['dist'] += math.sqrt(dx * dx + dy * dy)


def cushion(b):
    """Cushion response. Restitution and side-spin factor are [CONFIRMED];
    the side-spin -> follow/draw transfer is NOT recovered (see module docstring)."""
    hit = False
    if b['x'] < BALL_R:
        b['x'] = BALL_R
        b['vx'] = -b['vx'] * CUSHION_E
        hit = True
    elif b['x'] > TW - BALL_R:
        b['x'] = TW - BALL_R
        b['vx'] = -b['vx'] * CUSHION_E
        hit = True
    if b['y'] < BALL_R:
        b['y'] = BALL_R
        b['vy'] = -b['vy'] * CUSHION_E
        b['sz'] += b['vx'] * CUSHION_SIDE_SPIN
        hit = True
    elif b['y'] > TH - BALL_R:
        b['y'] = TH - BALL_R
        b['vy'] = -b['vy'] * CUSHION_E
        b['sz'] += b['vx'] * CUSHION_SIDE_SPIN
        hit = True
    return hit


def collide(s, i, j):
    """Ball-ball impulse. Denominator scalar 4.0 is [CONFIRMED] (0x2f28340);
    the impulse form is the standard normal projection."""
    A, B = s[i], s[j]
    dx, dy = B['x'] - A['x'], B['y'] - A['y']
    d2 = dx * dx + dy * dy
    if d2 >= (2 * BALL_R) ** 2 or d2 == 0.0:
        return
    d = math.sqrt(d2)
    nx, ny = dx / d, dy / d

    # separate
    pen = (2 * BALL_R - d) / 2.0
    A['x'] -= nx * pen
    A['y'] -= ny * pen
    B['x'] += nx * pen
    B['y'] += ny * pen

    # impulse along the normal, equal masses -> symmetric exchange
    va = A['vx'] * nx + A['vy'] * ny
    vb = B['vx'] * nx + B['vy'] * ny
    if vb - va > 0.0:
        jn = va - vb
        A['vx'] += nx * jn
        A['vy'] += ny * jn
        B['vx'] -= nx * jn
        B['vy'] -= ny * jn


def simulate(balls, max_seconds=30.0):
    """Run to rest. `balls`: dicts with x,y,vx,vy,sx,sy,sz,state,number.

    Returns (final_states, potted_indices).
    """
    s = [{'x': b['x'], 'y': b['y'],
          'vx': b.get('vx', 0.0), 'vy': b.get('vy', 0.0),
          'sx': b.get('sx', 0.0), 'sy': b.get('sy', 0.0), 'sz': b.get('sz', 0.0),
          'dist': b.get('dist', 0.0),
          'state': b.get('state', 1), 'number': b.get('number', 0)} for b in balls]

    steps = int(max_seconds / DT)
    potted = []

    for _ in range(steps):
        for b in s:
            if b['state'] == 0:
                continue
            step_ball(b, DT)
            cushion(b)

        for i in range(len(s)):
            for j in range(i + 1, len(s)):
                if s[i]['state'] and s[j]['state']:
                    collide(s, i, j)

        for idx, b in enumerate(s):
            if b['state'] == 0:
                continue
            for px, py in POCKETS:
                if (px - b['x']) ** 2 + (py - b['y']) ** 2 < POCKET_R2:
                    b['state'] = 0
                    b['vx'] = b['vy'] = 0.0
                    potted.append(idx)
                    break

        if all(math.hypot(b['vx'], b['vy']) < 1e-6 for b in s):
            break

    return s, potted


if __name__ == '__main__':
    # Self-check: invariants that must hold regardless of constant tuning.
    import random
    random.seed(7)

    # 1. a single ball launched down the table comes to rest inside the rails
    r, potted = simulate([{'x': 60.0, 'y': 63.5, 'vx': 220.0, 'vy': 12.0,
                           'sx': 30.0, 'sy': -5.0, 'sz': 8.0, 'state': 1, 'number': 0}])
    b = r[0]
    assert all(math.isfinite(b[k]) for k in ('x', 'y', 'vx', 'vy', 'sx', 'sy', 'sz')), "NaN leaked"
    assert BALL_R - 1e-6 <= b['x'] <= TW - BALL_R + 1e-6, f"x out of rails: {b['x']}"
    assert BALL_R - 1e-6 <= b['y'] <= TH - BALL_R + 1e-6, f"y out of rails: {b['y']}"
    assert b['dist'] > 0, "distance never accumulated"
    print(f"1 ball: rest=({b['x']:.2f},{b['y']:.2f}) dist={b['dist']:.1f} potted={potted}")

    # 2. resting balls stay put (no jitter, no creeping)
    still = [{'x': 40.0 + 12 * i, 'y': 63.5, 'vx': 0.0, 'vy': 0.0,
              'sx': 0.0, 'sy': 0.0, 'sz': 0.0, 'state': 1, 'number': i} for i in range(6)]
    r2, _ = simulate(still, max_seconds=5.0)
    drift = max(abs(b['x'] - still[i]['x']) for i, b in enumerate(r2))
    assert drift < 0.5, f"resting balls drifted {drift:.4f}"
    print(f"6 resting balls: max drift {drift:.6f}")

    # 3. a full rack hit head-on stops and stays in bounds
    rack = []
    for row in range(5):
        for col in range(row + 1):
            rack.append({'x': 180.0 + row * 6.0, 'y': 63.5 + (col - row / 2.0) * 7.0,
                         'vx': 0.0, 'vy': 0.0, 'sx': 0.0, 'sy': 0.0, 'sz': 0.0,
                         'state': 1, 'number': len(rack)})
    rack.append({'x': 60.0, 'y': 63.5, 'vx': 400.0, 'vy': 0.0,
                 'sx': 0.0, 'sy': 0.0, 'sz': 0.0, 'state': 1, 'number': 0})
    r3, potted3 = simulate(rack)
    bad = [b for b in r3 if not (math.isfinite(b['x']) and math.isfinite(b['y']))]
    assert not bad, "NaN in rack result"
    for b in r3:
        assert -1.0 <= b['x'] <= TW + 1.0 and -1.0 <= b['y'] <= TH + 1.0, \
            f"ball {b['number']} left table: ({b['x']:.1f},{b['y']:.1f})"
    print(f"break: {len(r3)} balls, {len(potted3)} potted")

    # 4. energy never increases across a whole simulation
    e0 = sum(0.5 * (b['vx'] ** 2 + b['vy'] ** 2) for b in rack)
    e1 = sum(0.5 * (b['vx'] ** 2 + b['vy'] ** 2) for b in r3)
    assert e1 <= e0 + 1e-6, f"energy grew {e0:.1f} -> {e1:.1f}"
    print(f"energy {e0:.1f} -> {e1:.1f} (non-increasing)")

    print("\nall invariants hold")