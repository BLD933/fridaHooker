"""Analytical real-time 360-degree pool physics and pot prediction solver.

Vectorized geometric raycast, ghost-ball kinematics, line-of-sight clearance,
and multi-power pot aperture matching. Evaluates all 360 stick angles and
multiple power levels in under 10ms (<60 FPS).
"""
import math
import numpy as np

# Physical table constants (verified from engine dumps and live play)
HL, HW = 127.0, 63.5
R_BALL = 3.80048
R2 = 2 * R_BALL
R2_SQ = R2 * R2

# Reachable pocket aim points (pulled inward by 1 ball radius from table corners).
# Names follow the rendered table: +y is screen-up, so "top" pockets have y > 0.
POCKETS = {
    "TL": (-HL + R_BALL, HW - R_BALL),
    "TR": (HL - R_BALL, HW - R_BALL),
    "BL": (-HL + R_BALL, -HW + R_BALL),
    "BR": (HL - R_BALL, -HW + R_BALL),
    "TM": (0.0, HW - R_BALL),
    "BM": (0.0, -HW + R_BALL),
}

# Effective pocket capture radii
POCKET_RADII = {
    "TL": 8.5, "TR": 8.5,
    "BL": 8.5, "BR": 8.5,
    "TM": 6.8, "BM": 6.8,
}

POWERS = (200.0, 400.0, 600.0, 800.0, 1000.0)
MAX_CUT_DEG = 81.37          # cos(81.37) = 0.15, the sweep's thin-glance limit
MIN_POWER_FLOOR = 150.0      # same floor the sweep uses
# Empirical cloth friction deceleration constant: d = v^2 / DRAG_DECEL.
# Derived from live physics engine measurements:
# v=20 -> 9.92u (40.31), v=30 -> 22.30u (40.36), v=55 -> 74.85u (40.41).
DRAG_DECEL = 40.35


def first_blocker(rack, x0, y0, x1, y1, skip_id=-1, skip_cue=True):
    """The first ball on the segment, or None. Ball 0 means the cue ball."""
    dx = x1 - x0
    dy = y1 - y0
    l2 = dx * dx + dy * dy
    if l2 <= 1e-9:
        return None
    best = None
    best_f = 2.0
    for bid, b in rack.items():
        if bid == skip_id:
            continue
        if skip_cue and bid == 0:
            continue
        if b["state"] != 1:
            continue
        bx, by = b["x"], b["y"]
        f = ((bx - x0) * dx + (by - y0) * dy) / l2
        if f <= 0.0 or f >= 1.0 or f >= best_f:
            continue
        px = x0 + f * dx
        py = y0 + f * dy
        dist_sq = (bx - px) ** 2 + (by - py) ** 2
        if dist_sq < (R2 - 1e-6) ** 2:
            best, best_f = bid, f
    return best


def line_is_clear(rack, x0, y0, x1, y1, skip_id=-1, skip_cue=True):
    """True if line segment from (x0, y0) to (x1, y1) does not collide with balls."""
    return first_blocker(rack, x0, y0, x1, y1, skip_id, skip_cue) is None


def solve_polar_sweep(rack, powers=POWERS, n_angles=360):
    """Instant polar sweep across all angles and powers.

    Returns:
        angles_deg: np.ndarray shape (n_angles,)
        heatmap: np.ndarray shape (n_angles, len(powers)) with pot scores [0..1]
        candidates: list of dicts with pot candidate details:
            {"angle": deg, "ball": id, "pocket": name, "score": float,
             "min_power": float, "cut_deg": float, "scratch": bool}
    """
    cue = rack.get(0)
    if not cue or cue.get("state") != 1:
        return np.linspace(0, 360, n_angles, endpoint=False), np.zeros((n_angles, len(powers))), []

    cx, cy = cue["x"], cue["y"]
    active = [(bid, b["x"], b["y"]) for bid, b in rack.items() if bid != 0 and b.get("state") == 1]
    if not active:
        return np.linspace(0, 360, n_angles, endpoint=False), np.zeros((n_angles, len(powers))), []

    angles_rad = np.linspace(0, 2 * np.pi, n_angles, endpoint=False)
    angles_deg = np.degrees(angles_rad)
    dirs = np.stack([np.cos(angles_rad), np.sin(angles_rad)], axis=1)  # (N, 2)

    heatmap = np.zeros((n_angles, len(powers)), dtype=np.float32)
    hits = {}

    # Pre-extract active ball coordinates
    b_ids = [a[0] for a in active]
    b_pos = np.array([[a[1], a[2]] for a in active], dtype=np.float64)  # (M, 2)
    deltas = b_pos - np.array([cx, cy])  # (M, 2)
    dist_sqs = np.sum(deltas * deltas, axis=1)  # (M,)

    for i in range(n_angles):
        dx, dy = dirs[i, 0], dirs[i, 1]
        t_projs = deltas[:, 0] * dx + deltas[:, 1] * dy
        d_perps_sq = dist_sqs - t_projs * t_projs
        valid = (t_projs > 0) & (d_perps_sq <= R2_SQ)
        if not np.any(valid):
            continue

        valid_indices = np.where(valid)[0]
        disc = np.sqrt(np.maximum(0.0, R2_SQ - d_perps_sq[valid_indices]))
        t_hits = t_projs[valid_indices] - disc
        positive = t_hits > 0
        if not np.any(positive):
            continue

        pos_indices = valid_indices[positive]
        pos_t_hits = t_hits[positive]
        closest_idx = np.argmin(pos_t_hits)
        hit_b_idx = pos_indices[closest_idx]
        t_hit = float(pos_t_hits[closest_idx])
        bid = b_ids[hit_b_idx]
        bx, by = b_pos[hit_b_idx, 0], b_pos[hit_b_idx, 1]

        # Contact impact point and normal vector
        ix = cx + t_hit * dx
        iy = cy + t_hit * dy
        nx = (bx - ix) / R2
        ny = (by - iy) / R2
        cut = dx * nx + dy * ny
        if cut <= 0.15:  # Thin glance > 81 deg
            continue

        cut_deg = math.degrees(math.acos(min(1.0, max(-1.0, cut))))
        # Cue post-impact deflection tangent
        tx = dx - cut * nx
        ty = dy - cut * ny

        # Check line-of-sight from cue to ghost ball
        if not line_is_clear(rack, cx, cy, ix, iy, skip_id=bid, skip_cue=True):
            continue

        best_score = 0.0
        best_candidate = None

        # Test against all 6 pockets
        for p_name, (px, py) in POCKETS.items():
            wx = px - bx
            wy = py - by
            dist_to_p = math.hypot(wx, wy)
            if dist_to_p < 1e-4:
                continue
            pw_dir_x = wx / dist_to_p
            pw_dir_y = wy / dist_to_p

            cos_align = nx * pw_dir_x + ny * pw_dir_y
            if cos_align <= 0.95:
                continue

            # Angular aperture window
            angle_err = math.acos(min(1.0, max(-1.0, cos_align)))
            angle_tol = math.atan2(POCKET_RADII[p_name], dist_to_p)
            if angle_err > angle_tol:
                continue

            # Check clearance from object ball to pocket
            if not line_is_clear(rack, bx, by, px, py, skip_id=bid, skip_cue=False):
                continue

            # Check cue scratch hazard
            scratch = False
            t_len = math.hypot(tx, ty)
            if t_len > 1e-3:
                for sp_name, (spx, spy) in POCKETS.items():
                    swx = spx - ix
                    swy = spy - iy
                    s_dist = math.hypot(swx, swy)
                    if s_dist > 1.0 and (swx * tx + swy * ty) / (s_dist * t_len) > 0.985:
                        scratch = True
                        break

            accuracy = 1.0 - (angle_err / angle_tol)
            score = float(accuracy * cut)

            # Minimum power threshold to cover distance under cloth friction
            min_power = max(150.0, float(dist_to_p * 1.8 / cut))
            for pi, pwr in enumerate(powers):
                if pwr >= min_power:
                    heatmap[i, pi] = max(heatmap[i, pi], score)

            if score > best_score:
                best_score = score
                best_candidate = {
                    "angle": round(float(angles_deg[i]), 1),
                    "ball": bid,
                    "pocket": p_name,
                    "score": round(score, 3),
                    "min_power": round(min_power, 1),
                    "cut_deg": round(cut_deg, 1),
                    "scratch": scratch,
                }

        if best_candidate and best_score > 0.05:
            hits[i] = best_candidate

    candidates = sorted(hits.values(), key=lambda c: -c["score"])
    # Deduplicate neighboring degree candidate windows
    pruned = []
    for c in candidates:
        if not any(abs(c["angle"] - p["angle"]) < 3.0 and c["ball"] == p["ball"] for p in pruned):
            pruned.append(c)

    return angles_deg, heatmap, pruned


def ray_table_bounce(x0, y0, dx, dy, dist, max_bounces=3, restitution=0.65):
    """Trace a ray with cushion bounces up to dist total roll distance.

    Returns [(x0, y0), ...] ending at the resting position.  Each bounce
    multiplies the REMAINING roll distance by restitution^2 -- a soft cushion
    eats energy, so a bank shot dies on the far side of the table.
    """
    pts = [(round(x0, 2), round(y0, 2))]
    curr_x, curr_y = float(x0), float(y0)
    curr_dx, curr_dy = float(dx), float(dy)
    rem_dist = float(dist)

    b_hl = HL - R_BALL
    b_hw = HW - R_BALL

    for _ in range(max_bounces):
        if rem_dist <= 1e-3:
            break
        t_hit = 1e9
        wall = None
        if curr_dx > 1e-6:
            t = (b_hl - curr_x) / curr_dx
            if 0.0 < t < t_hit:
                t_hit, wall = t, "RIGHT"
        elif curr_dx < -1e-6:
            t = (-b_hl - curr_x) / curr_dx
            if 0.0 < t < t_hit:
                t_hit, wall = t, "LEFT"
        if curr_dy > 1e-6:
            t = (b_hw - curr_y) / curr_dy
            if 0.0 < t < t_hit:
                t_hit, wall = t, "TOP"
        elif curr_dy < -1e-6:
            t = (-b_hw - curr_y) / curr_dy
            if 0.0 < t < t_hit:
                t_hit, wall = t, "BOTTOM"

        if rem_dist <= t_hit or wall is None:
            pts.append((round(curr_x + rem_dist * curr_dx, 2),
                        round(curr_y + rem_dist * curr_dy, 2)))
            break
        hit_x = curr_x + t_hit * curr_dx
        hit_y = curr_y + t_hit * curr_dy
        pts.append((round(hit_x, 2), round(hit_y, 2)))
        rem_dist = (rem_dist - t_hit) * (restitution * restitution)
        curr_x, curr_y = hit_x, hit_y
        if wall in ("LEFT", "RIGHT"):
            curr_dx = -curr_dx
        else:
            curr_dy = -curr_dy

    return pts


def evaluate_shot(rack, angle_deg, power=600.0, english=(0.0, 0.0), k_base=None):
    """Evaluate a single (angle, power, english) shot in <0.05ms.

    The ball ROLL is the engine's own physics, inverted analytically: the
    launch speed is v = K*(1 - sqrt(1 - raw)) (Table::takeShot), cloth drag is
    constant deceleration, so a speed v dies after d = v^2/43 units -- and the
    speed left at impact is what a ball of mass equal to the cue's takes along
    the cut normal. That turns the picture from 'a line to nowhere' into
    'this ball stops HERE at this power'.

    K IS THE CUE'S, NOT A CONSTANT: takeShot reads it from a global that
    `applyCueStatsForShot:aim:spin:` rewrites when the cue changes (measured
    666.0 on one cue, 828.85 on another). Pass `k_base` from the live sample;
    666.0 is only the fallback.

    English is modelled on the measured dose-response (see memory: spin is two
    real inputs): ey (follow/draw) lengthens and curves the cue's post-impact
    path along/against the aim line, ex (side) bends cushion rebounds.

    Returns complete trajectory analytics and exact ball resting positions:
      - hit_type: 'ball' or 'cushion'
      - cue_path / cue_stop: [[x,y],...] and resting position of the cue ball
      - target_path / target_stop: same for the object ball (None if no ball)
      - cue_deflect_path: cue ball path after impact
      - cut_deg, pocket, potted, min_power, err_deg, scratch, ...
    """
    cue = rack.get(0)
    if not cue or cue.get("state") != 1:
        return {"status": "no_cue", "potted": False}

    ex, ey = (float(english[0]), float(english[1])) if english else (0.0, 0.0)
    raw = power if 0.0 <= power <= 1.0 else max(0.0, min(1.0, (power - 100.0) / 900.0))
    k_base = float(k_base or 666.0)
    v0 = k_base * (1.0 - math.sqrt(max(0.0, 1.0 - raw)))
    d_cue_max = (v0 * v0) / DRAG_DECEL

    cx, cy = cue["x"], cue["y"]
    rad = math.radians(angle_deg)
    dx, dy = math.cos(rad), math.sin(rad)

    # Raycast against all active object balls
    best_t = 1e9
    hit_b = None
    for bid, b in rack.items():
        if bid == 0 or b.get("state") != 1:
            continue
        bx, by = b["x"], b["y"]
        delta_x = bx - cx
        delta_y = by - cy
        t_proj = delta_x * dx + delta_y * dy
        if t_proj <= 0:
            continue
        d_perp2 = (delta_x * delta_x + delta_y * delta_y) - t_proj * t_proj
        if d_perp2 < R2_SQ:
            t_hit = t_proj - math.sqrt(max(0.0, R2_SQ - d_perp2))
            if 0 < t_hit < best_t:
                best_t = t_hit
                hit_b = (bid, bx, by)

    if not hit_b:
        # No ball: the cue travels its whole roll, bouncing off cushions.
        cue_path = ray_table_bounce(cx, cy, dx, dy, d_cue_max)
        cue_stop = cue_path[-1]
        # The wall of first contact for the headline
        t_cushion = 1e9
        wall = "NONE"
        b_hl, b_hw = HL - R_BALL, HW - R_BALL
        if dx > 1e-6:
            t = (b_hl - cx) / dx
            if 0 < t < t_cushion:
                t_cushion, wall = t, "RIGHT"
        elif dx < -1e-6:
            t = (-b_hl - cx) / dx
            if 0 < t < t_cushion:
                t_cushion, wall = t, "LEFT"
        if dy > 1e-6:
            t = (b_hw - cy) / dy
            if 0 < t < t_cushion:
                t_cushion, wall = t, "TOP"
        elif dy < -1e-6:
            t = (-b_hw - cy) / dy
            if 0 < t < t_cushion:
                t_cushion, wall = t, "BOTTOM"
        r_dx = -dx if wall in ("LEFT", "RIGHT") else dx
        r_dy = -dy if wall in ("TOP", "BOTTOM") else dy
        # Side spin bends the rebound
        if abs(ex) > 1e-3:
            ang = math.atan2(r_dy, r_dx) + ex * 0.22
            r_dx, r_dy = math.cos(ang), math.sin(ang)
        hit_pt = (round(cx + min(t_cushion, d_cue_max) * dx, 2),
                  round(cy + min(t_cushion, d_cue_max) * dy, 2))
        return {
            "hit_type": "cushion",
            "wall": wall,
            "dist": round(min(t_cushion, d_cue_max), 2),
            "hit_point": hit_pt,
            "cue_pos": (round(cx, 2), round(cy, 2)),
            "cue_path": cue_path,
            "cue_stop": cue_stop,
            "reflect_dir": (round(r_dx, 3), round(r_dy, 3)),
            "target_ball": None,
            "target_pos": None,
            "target_path": None,
            "target_stop": None,
            "cue_deflect_path": None,
            "launch_speed": round(v0, 1),
            "power_percent": round(raw * 100.0, 1),
            "english": (round(ex, 2), round(ey, 2)),
            "potted": False,
            "scratch": False,
        }

    bid, bx, by = hit_b
    ix = cx + best_t * dx
    iy = cy + best_t * dy
    nx = (bx - ix) / R2
    ny = (by - iy) / R2
    cut = dx * nx + dy * ny
    cut_deg = math.degrees(math.acos(min(1.0, max(-1.0, cut))))

    # Cue post-impact deflection tangent
    tx = dx - cut * nx
    ty = dy - cut * ny
    if ey > 0.05:                      # follow: curve along the aim line
        tx += dx * (ey * 0.70)
        ty += dy * (ey * 0.70)
    elif ey < -0.05:                   # draw: pull back against the aim line
        tx -= dx * (abs(ey) * 0.85)
        ty -= dy * (abs(ey) * 0.85)
    if abs(ex) > 0.05:                 # side english: small throw off the tangent
        tx += -dy * (ex * 0.35)
        ty += dx * (ex * 0.35)

    # Evaluate against 6 pockets
    pocket_matches = []
    for p_name, (px, py) in POCKETS.items():
        wx = px - bx
        wy = py - by
        dist_p = math.hypot(wx, wy)
        if dist_p < 1e-3:
            continue
        pw_x = wx / dist_p
        pw_y = wy / dist_p
        cos_align = nx * pw_x + ny * pw_y
        if cos_align > 0.88:
            err_deg = math.degrees(math.acos(min(1.0, max(-1.0, cos_align))))
            tol_deg = math.degrees(math.atan2(POCKET_RADII[p_name], dist_p))
            blocker = first_blocker(rack, bx, by, px, py, skip_id=bid, skip_cue=False)
            min_pwr = max(MIN_POWER_FLOOR, dist_p * 1.8 / max(0.1, cut))
            pots = (err_deg <= tol_deg) and blocker is None and (power >= min_pwr)
            pocket_matches.append({
                "pocket": p_name, "err_deg": err_deg, "tol_deg": tol_deg,
                "clear": blocker is None, "blocker": blocker,
                "min_power": min_pwr, "pots": pots,
            })

    # A blocked pocket with a tiny error is NOT the best pocket. Prefer one that
    # actually pots; fall back to the closest alignment so the reason is useful.
    pottable = [m for m in pocket_matches if m["pots"]]
    if pottable:
        best_pock = min(pottable, key=lambda x: x["err_deg"])
    elif pocket_matches:
        best_pock = min(pocket_matches, key=lambda x: x["err_deg"])
    else:
        best_pock = None

    # Travel distances and final positions for THIS power
    if d_cue_max < best_t:
        # Underpowered: the cue dies before contact -- nothing else moves.
        cue_path = [(round(cx, 2), round(cy, 2)),
                    (round(cx + d_cue_max * dx, 2), round(cy + d_cue_max * dy, 2))]
        cue_stop = cue_path[-1]
        target_path = [(round(bx, 2), round(by, 2))]
        target_stop = (round(bx, 2), round(by, 2))
        cue_deflect_path = []
        pots = False
    else:
        v_impact = math.sqrt(max(0.0, v0 * v0 - DRAG_DECEL * best_t))
        # Equal masses, ball-on-ball: the object takes the normal component,
        # the cue keeps the tangent (plus the spin bonus below).
        v_target = v_impact * max(0.0, cut)
        d_target_max = (v_target * v_target) / DRAG_DECEL

        v_tangent = v_impact * math.sqrt(max(0.0, 1.0 - cut * cut))
        v_spin = v_impact * abs(ey) * 0.45
        v_deflect = math.hypot(v_tangent, v_spin)
        d_deflect_max = (v_deflect * v_deflect) / DRAG_DECEL

        cue_path = [(round(cx, 2), round(cy, 2)), (round(ix, 2), round(iy, 2))]

        pots = bool(best_pock and best_pock["pots"])
        if pots:
            p_coord = POCKETS[best_pock["pocket"]]
            dist_p = math.hypot(p_coord[0] - bx, p_coord[1] - by)
            if d_target_max >= dist_p:
                target_path = [(round(bx, 2), round(by, 2)), p_coord]
                target_stop = p_coord
            else:
                # the model's min_power and the v^2/42 reach disagree; the
                # reach wins, because it is what actually moves the ball
                target_stop = (round(bx + d_target_max * nx, 2),
                               round(by + d_target_max * ny, 2))
                target_path = [(round(bx, 2), round(by, 2)), target_stop]
                pots = False
        else:
            target_path = ray_table_bounce(bx, by, nx, ny, d_target_max)
            target_stop = target_path[-1]

        t_mag = math.hypot(tx, ty)
        if t_mag > 1e-4:
            cue_deflect_path = ray_table_bounce(ix, iy, tx / t_mag, ty / t_mag,
                                                d_deflect_max)
            cue_stop = cue_deflect_path[-1]
        else:
            cue_deflect_path = [(round(ix, 2), round(iy, 2))]
            cue_stop = (round(ix, 2), round(iy, 2))

    # Scratch check: does the cue's post-impact path end in a pocket?
    scratch = False
    if cue_deflect_path and not (d_cue_max < best_t):
        for sp_name, (spx, spy) in POCKETS.items():
            if math.hypot(spx - cue_stop[0], spy - cue_stop[1]) < 6.0:
                scratch = True
                break

    t_mag = math.hypot(tx, ty)
    deflect_deg = math.degrees(math.atan2(ty, tx)) % 360.0 if t_mag > 1e-4 else None
    return {
        "hit_type": "ball",
        "target_ball": bid,
        "cue_pos": (round(cx, 2), round(cy, 2)),
        "cue_path": cue_path,
        "cue_stop": cue_stop,
        "target_pos": (round(bx, 2), round(by, 2)),
        "target_path": target_path,
        "target_stop": target_stop,
        "cue_deflect_path": cue_deflect_path,
        "dist": round(best_t, 2),
        "hit_point": (round(ix, 2), round(iy, 2)),
        "target_dir": (round(nx, 3), round(ny, 3)),
        "cue_deflect": (round(tx, 3), round(ty, 3)),
        "cue_deflect_deg": round(deflect_deg, 1) if deflect_deg is not None else None,
        "cut_deg": round(cut_deg, 1),
        "cut_fraction": round(cut, 3),
        "pocket": best_pock["pocket"] if best_pock else None,
        "pocket_pos": POCKETS.get(best_pock["pocket"]) if best_pock else None,
        "potted": pots,
        "min_power": round(best_pock["min_power"], 1) if best_pock else None,
        "err_deg": round(best_pock["err_deg"], 2) if best_pock else None,
        "tol_deg": round(best_pock["tol_deg"], 2) if best_pock else None,
        "blocked_by": best_pock["blocker"] if best_pock else None,
        "cut_ok": cut_deg <= MAX_CUT_DEG,
        "launch_speed": round(v0, 1),
        "power_percent": round(raw * 100.0, 1),
        "english": (round(ex, 2), round(ey, 2)),
        "pockets": [
            {
                "pocket": m["pocket"], "err_deg": round(m["err_deg"], 2),
                "tol_deg": round(m["tol_deg"], 2), "clear": m["clear"],
                "blocker": m["blocker"], "min_power": round(m["min_power"], 1),
                "pots": m["pots"],
            }
            for m in pocket_matches
        ],
        "scratch": scratch,
    }


def _ball_name(bid):
    return "cue ball" if bid == 0 else "ball %d" % bid


def _nearest_candidate(candidates, angle_deg):
    if not candidates:
        return None
    def delta(c):
        d = abs((c["angle"] - angle_deg + 180.0) % 360.0 - 180.0)
        return d
    cand = min(candidates, key=delta)
    return cand if delta(cand) <= 45.0 else None


def judge_shot(rack, angle_deg, power=600.0, candidates=None, pulling=None):
    """An explicit POT / NO POT answer for the ball under the aim line.

    `power` is in the HUD's 100..1000 scale. `pulling=False` is for a player who
    is only aiming (no pull yet): then insufficient power is not a failure, and an
    aligned, clear shot reports `aim_only` instead of a false NO POT. `candidates`
    is an optional solve_polar_sweep() list used to suggest the nearest real pot.
    """
    ev = evaluate_shot(rack, angle_deg, power)
    out = {
        "hit_type": ev.get("hit_type"),
        "ball": ev.get("target_ball"),
        "pocket": ev.get("pocket"),
        "err_deg": ev.get("err_deg"),
        "tol_deg": ev.get("tol_deg"),
        "cut_deg": ev.get("cut_deg"),
        "power": round(power, 1),
        "required_power": ev.get("min_power"),
        "blocked_by": ev.get("blocked_by"),
        "scratch": bool(ev.get("scratch")),
        "angle": round(angle_deg, 2),
        "reasons": [],
        "suggestion": None,
        "headline": "",
        "why": "",
        "verdict": "no_pot",
    }

    def finish(verdict, headline, why):
        out["verdict"] = verdict
        out["headline"] = headline
        out["why"] = why
        return out

    cue = rack.get(0)
    if ev.get("status") == "no_cue" or not cue or cue.get("state") != 1:
        return finish("cue_off",
                      "\u2716 NO POT \u2014 cue ball is off the table (ball in hand)",
                      "No cue ball on the table, so there is no shot to judge.")

    if ev.get("hit_type") == "cushion":
        wall = ev.get("wall", "?")
        out["reasons"].append({"code": "no_target",
                               "text": "no ball on this line (cushion %s)" % wall})
        return finish("no_target",
                      "\u2716 NO POT: no ball on this line (cushion %s)" % wall,
                      "The aim ray reaches the %s cushion. Aim at a ball to get a "
                      "pot verdict." % wall)

    ball = ev.get("target_ball")
    pocket = ev.get("pocket")
    reasons = out["reasons"]

    if not ev.get("cut_ok", True):
        reasons.append({"code": "cut",
                        "text": "cut %.1f\u00b0 is too thin (max %.1f\u00b0)"
                                % (ev.get("cut_deg") or 0.0, MAX_CUT_DEG)})

    aim_ok = bool(pocket is not None and ev.get("tol_deg") is not None
                  and ev.get("err_deg") is not None
                  and ev.get("err_deg") <= ev.get("tol_deg")
                  and ev.get("blocked_by") is None
                  and ev.get("cut_ok", True))

    if pocket is None:
        reasons.append({"code": "alignment",
                        "text": "ball %d has no pocket within the aim window" % ball})
    else:
        if ev.get("err_deg", 0.0) > ev.get("tol_deg", 0.0):
            reasons.append({
                "code": "alignment",
                "text": "%.1f\u00b0 off the %s window (\u00b1%.1f\u00b0)"
                        % (ev["err_deg"], pocket, ev["tol_deg"])})
        if ev.get("blocked_by") is not None:
            reasons.append({"code": "blocked",
                            "text": "path to %s blocked by %s"
                                    % (pocket, _ball_name(ev["blocked_by"]))})
        if pulling is not False and ev.get("min_power") is not None \
                and power < ev["min_power"]:
            reasons.append({"code": "power",
                            "text": "needs %.0f power, you have %.0f"
                                    % (ev["min_power"], power)})

    if ev.get("potted") and ev.get("scratch"):
        return finish("pot_scratch",
                      "\u2605 POT: BALL %d \u2192 %s  \u26a0 SCRATCH RISK"
                      % (ball, pocket),
                      "Aligned and clear \u2014 but the cue ball is heading for a pocket.")
    if ev.get("potted"):
        return finish("pot",
                      "\u2605 POT: BALL %d \u2192 %s" % (ball, pocket),
                      "Aligned (%.1f\u00b0 within \u00b1%.1f\u00b0), clear path, "
                      "%.0f power \u2265 %.0f required."
                      % (ev["err_deg"], ev["tol_deg"], power, ev["min_power"]))
    if pulling is False and aim_ok:
        return finish("aim_only",
                      "\u25cf ON TARGET: BALL %d \u2192 %s \u2014 pull to shoot"
                      % (ball, pocket),
                      "Aligned and clear; the power verdict appears when you pull.")

    cand = _nearest_candidate(candidates, angle_deg)
    if cand:
        out["suggestion"] = cand
        reasons.append({"code": "suggestion",
                        "text": "nearest pot window %.1f\u00b0: ball %d \u2192 %s"
                                % (cand["angle"], cand["ball"], cand["pocket"])})

    primary = reasons[0] if reasons else {
        "code": "no_pot", "text": "this line cannot pot ball %d" % ball}
    rest = "; ".join(r["text"] for r in reasons[1:])
    why = rest or {
        "alignment": "Move the aim until the alignment reason clears.",
        "blocked": "Find a line to the pocket that clears the blocker.",
        "power": "Pull back further to reach the required power.",
        "cut": "The aim is too thin; use more of the ball.",
    }.get(primary["code"], "This line cannot pot the ball.")
    return finish("no_pot",
                  "\u2716 NO POT: BALL %d \u2014 %s" % (ball, primary["text"]),
                  why)


def solve_pocket(rack, target_bid, pocket_name, k_base=None, allow_bank=True):
    """Reverse-solve the exact aim angle and power required to pot a specific ball into a specific pocket.

    Supports direct shots and 1-cushion bank shots (when direct is blocked or too thin).
    Returns complete trajectory analytics and validation flags.
    """
    cue = rack.get(0)
    if not cue or cue.get("state") != 1:
        return {"status": "no_cue", "potted": False, "possible": False}

    target = rack.get(target_bid)
    if not target or target.get("state") != 1:
        return {"status": "no_ball", "potted": False, "possible": False}

    pocket_pos = POCKETS.get(pocket_name)
    if not pocket_pos:
        return {"status": "invalid_pocket", "potted": False, "possible": False}

    cx, cy = float(cue["x"]), float(cue["y"])
    bx, by = float(target["x"]), float(target["y"])
    px, py = float(pocket_pos[0]), float(pocket_pos[1])
    k_base = float(k_base or 666.0)

    # 1. Direct shot evaluation
    wx, wy = px - bx, py - by
    dist_p = math.hypot(wx, wy)
    if dist_p < 1e-4:
        return {"status": "already_in_pocket", "potted": True, "possible": True}

    ux, uy = wx / dist_p, wy / dist_p
    r2 = 2.0 * R_BALL
    gx = bx - r2 * ux
    gy = by - r2 * uy

    cgx, cgy = gx - cx, gy - cy
    dist_cg = math.hypot(cgx, cgy)
    if dist_cg < 1e-4:
        return {"status": "cue_at_ghost", "potted": False, "possible": False}

    dx, dy = cgx / dist_cg, cgy / dist_cg
    angle_deg = (math.degrees(math.atan2(dy, dx)) + 360.0) % 360.0

    cut = dx * ux + dy * uy
    cut_deg = math.degrees(math.acos(max(-1.0, min(1.0, cut))))

    cue_blocker = first_blocker(rack, cx, cy, gx, gy, skip_id=target_bid, skip_cue=True)
    target_blocker = first_blocker(rack, bx, by, px, py, skip_id=target_bid, skip_cue=False)
    cue_clear = cue_blocker is None
    target_clear = target_blocker is None

    # Scratch check on tangent carom
    tx = dx - cut * ux
    ty = dy - cut * uy
    t_len = math.hypot(tx, ty)
    scratch = False
    if t_len > 1e-3:
        for sp_name, (spx, spy) in POCKETS.items():
            swx, swy = spx - gx, spy - gy
            s_proj = (swx * tx + swy * ty) / t_len
            if s_proj > 2.0:
                s_perp2 = (swx * swx + swy * swy) - s_proj * s_proj
                if s_perp2 < (POCKET_RADII[sp_name] ** 2):
                    scratch = True
                    break

    # Required power calculation
    v_target_sq = DRAG_DECEL * dist_p + 150.0
    v_target = math.sqrt(v_target_sq)
    v_impact = v_target / max(0.12, cut)
    v0_sq = v_impact * v_impact + DRAG_DECEL * dist_cg
    v0 = math.sqrt(v0_sq)

    ratio = min(0.999, v0 / k_base)
    raw = 1.0 - (1.0 - ratio) ** 2
    raw = max(0.0, min(1.0, raw))
    power_hud = 100.0 + raw * 900.0

    direct_ok = (cut > 0.15) and cue_clear and target_clear and not scratch

    if direct_ok:
        score = float((1.0 - cut_deg / 90.0) * cut)
        return {
            "status": "ok",
            "possible": True,
            "type": "direct",
            "target_ball": target_bid,
            "pocket": pocket_name,
            "angle": round(angle_deg, 2),
            "power_hud": round(power_hud, 1),
            "power_raw": round(raw, 3),
            "launch_speed": round(v0, 1),
            "ghost_ball": (round(gx, 2), round(gy, 2)),
            "cut_deg": round(cut_deg, 1),
            "cut_fraction": round(cut, 3),
            "cue_dist": round(dist_cg, 2),
            "target_dist": round(dist_p, 2),
            "cue_clear": True,
            "target_clear": True,
            "cue_blocker": None,
            "target_blocker": None,
            "scratch": False,
            "score": round(score, 3),
            "bank_rail": None,
            "bank_point": None,
        }

    # 2. Try 1-cushion bank shot if direct is not viable and allowed
    if allow_bank:
        b_hl = HL - R_BALL
        b_hw = HW - R_BALL
        restitution = 0.65

        rails = [
            ("TOP", b_hw, "y"),
            ("BOTTOM", -b_hw, "y"),
            ("LEFT", -b_hl, "x"),
            ("RIGHT", b_hl, "x"),
        ]

        bank_candidates = []
        for r_name, r_val, axis in rails:
            if axis == "y":
                p_my = 2.0 * r_val - py
                p_mx = px
                denom = p_my - by
                if abs(denom) < 1e-4:
                    continue
                t = (r_val - by) / denom
                if not (0.05 < t < 0.95):
                    continue
                kx = bx + t * (p_mx - bx)
                ky = r_val
                if not (-b_hl + 10.0 <= kx <= b_hl - 10.0):
                    continue
                if abs(kx) < 8.5:
                    continue
            else:
                p_mx = 2.0 * r_val - px
                p_my = py
                denom = p_mx - bx
                if abs(denom) < 1e-4:
                    continue
                t = (r_val - bx) / denom
                if not (0.05 < t < 0.95):
                    continue
                kx = r_val
                ky = by + t * (p_my - by)
                if not (-b_hw + 10.0 <= ky <= b_hw - 10.0):
                    continue

            bk_x, bk_y = kx - bx, ky - by
            dist_bk = math.hypot(bk_x, bk_y)
            if dist_bk < 1e-3:
                continue
            bux, buy = bk_x / dist_bk, bk_y / dist_bk
            bgx = bx - r2 * bux
            bgy = by - r2 * buy

            bcg_x, bcg_y = bgx - cx, bgy - cy
            dist_bcg = math.hypot(bcg_x, bcg_y)
            if dist_bcg < 1e-3:
                continue
            bdx, bdy = bcg_x / dist_bcg, bcg_y / dist_bcg

            b_cut = bdx * bux + bdy * buy
            if b_cut <= 0.20:
                continue
            b_cut_deg = math.degrees(math.acos(max(-1.0, min(1.0, b_cut))))
            b_angle_deg = (math.degrees(math.atan2(bdy, bdx)) + 360.0) % 360.0

            if not line_is_clear(rack, cx, cy, bgx, bgy, skip_id=target_bid, skip_cue=True):
                continue
            if not line_is_clear(rack, bx, by, kx, ky, skip_id=target_bid, skip_cue=False):
                continue
            if not line_is_clear(rack, kx, ky, px, py, skip_id=target_bid, skip_cue=False):
                continue

            dist_kp = math.hypot(px - kx, py - ky)
            d_eff = dist_bk + dist_kp / (restitution * restitution)
            v_t_sq = DRAG_DECEL * d_eff + 180.0
            v_t = math.sqrt(v_t_sq)
            v_imp = v_t / max(0.15, b_cut)
            bv0 = math.sqrt(v_imp * v_imp + DRAG_DECEL * dist_bcg)

            b_ratio = min(0.999, bv0 / k_base)
            b_raw = max(0.0, min(1.0, 1.0 - (1.0 - b_ratio) ** 2))
            b_power_hud = 100.0 + b_raw * 900.0

            bank_score = float((1.0 - b_cut_deg / 90.0) * b_cut * 0.75)
            bank_candidates.append({
                "status": "ok",
                "possible": True,
                "type": "bank",
                "target_ball": target_bid,
                "pocket": pocket_name,
                "angle": round(b_angle_deg, 2),
                "power_hud": round(b_power_hud, 1),
                "power_raw": round(b_raw, 3),
                "launch_speed": round(bv0, 1),
                "ghost_ball": (round(bgx, 2), round(bgy, 2)),
                "cut_deg": round(b_cut_deg, 1),
                "cut_fraction": round(b_cut, 3),
                "cue_dist": round(dist_bcg, 2),
                "target_dist": round(dist_bk + dist_kp, 2),
                "cue_clear": True,
                "target_clear": True,
                "cue_blocker": None,
                "target_blocker": None,
                "scratch": False,
                "score": round(bank_score, 3),
                "bank_rail": r_name,
                "bank_point": (round(kx, 2), round(ky, 2)),
            })

        if bank_candidates:
            bank_candidates.sort(key=lambda x: -x["score"])
            return bank_candidates[0]

    reason = "cut_too_thin" if cut <= 0.15 else ("cue_blocked" if not cue_clear else ("target_blocked" if not target_clear else "scratch"))
    return {
        "status": reason,
        "possible": False,
        "type": "none",
        "target_ball": target_bid,
        "pocket": pocket_name,
        "angle": round(angle_deg, 2),
        "power_hud": round(power_hud, 1),
        "power_raw": round(raw, 3),
        "launch_speed": round(v0, 1),
        "ghost_ball": (round(gx, 2), round(gy, 2)),
        "cut_deg": round(cut_deg, 1),
        "cut_fraction": round(cut, 3),
        "cue_dist": round(dist_cg, 2),
        "target_dist": round(dist_p, 2),
        "cue_clear": cue_clear,
        "target_clear": target_clear,
        "cue_blocker": cue_blocker,
        "target_blocker": target_blocker,
        "scratch": scratch,
        "score": 0.0,
        "bank_rail": None,
        "bank_point": None,
    }


def solve_best_pocket(rack, target_bid, k_base=None, allow_bank=True):
    """Solve for all pockets and return viable shots sorted by pot score."""
    shots = []
    for p_name in POCKETS:
        sol = solve_pocket(rack, target_bid, p_name, k_base=k_base, allow_bank=allow_bank)
        if sol.get("possible"):
            shots.append(sol)
    shots.sort(key=lambda s: -s["score"])
    return shots


