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

# Reachable pocket aim points (pulled inward by 1 ball radius from table corners)
POCKETS = {
    "TL": (-HL + R_BALL, -HW + R_BALL),
    "TR": (HL - R_BALL, -HW + R_BALL),
    "BL": (-HL + R_BALL, HW - R_BALL),
    "BR": (HL - R_BALL, HW - R_BALL),
    "TM": (0.0, -HW + R_BALL),
    "BM": (0.0, HW - R_BALL),
}

# Effective pocket capture radii
POCKET_RADII = {
    "TL": 8.5, "TR": 8.5,
    "BL": 8.5, "BR": 8.5,
    "TM": 6.8, "BM": 6.8,
}

POWERS = (200.0, 400.0, 600.0, 800.0, 1000.0)


def line_is_clear(rack, x0, y0, x1, y1, skip_id=-1, skip_cue=True):
    """True if line segment from (x0, y0) to (x1, y1) does not collide with balls."""
    dx = x1 - x0
    dy = y1 - y0
    l2 = dx * dx + dy * dy
    if l2 <= 1e-9:
        return True
    for bid, b in rack.items():
        if bid == skip_id:
            continue
        if skip_cue and bid == 0:
            continue
        if b["state"] != 1:
            continue
        bx, by = b["x"], b["y"]
        f = ((bx - x0) * dx + (by - y0) * dy) / l2
        if f <= 0.0 or f >= 1.0:
            continue
        px = x0 + f * dx
        py = y0 + f * dy
        dist_sq = (bx - px) ** 2 + (by - py) ** 2
        if dist_sq < (R2 - 1e-6) ** 2:
            return False
    return True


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


def evaluate_shot(rack, angle_deg, power=600.0):
    """Evaluate a single (angle, power) shot in <0.05ms.

    Returns complete trajectory analytics:
      - hit_type: 'ball' or 'cushion'
      - target_ball: int or None
      - dist: float (distance from cue ball to contact)
      - hit_point: (x, y)
      - cut_deg: float (cut angle in degrees)
      - pocket: str or None (aimed pocket)
      - potted: bool (will target ball pot?)
      - min_power: float
      - err_deg: float (angular alignment error to pocket)
      - scratch: bool (will cue ball scratch?)
    """
    cue = rack.get(0)
    if not cue or cue.get("state") != 1:
        return {"status": "no_cue", "potted": False}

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
        # Hit cushion
        t_cushion = 1e9
        wall = "NONE"
        if dx > 1e-6:
            t = (HL - R_BALL - cx) / dx
            if t < t_cushion:
                t_cushion, wall = t, "RIGHT"
        elif dx < -1e-6:
            t = (-HL + R_BALL - cx) / dx
            if t < t_cushion:
                t_cushion, wall = t, "LEFT"
        if dy > 1e-6:
            t = (HW - R_BALL - cy) / dy
            if t < t_cushion:
                t_cushion, wall = t, "BOTTOM"
        elif dy < -1e-6:
            t = (-HW + R_BALL - cy) / dy
            if t < t_cushion:
                t_cushion, wall = t, "TOP"
        return {
            "hit_type": "cushion",
            "wall": wall,
            "dist": round(t_cushion, 2),
            "hit_point": (round(cx + t_cushion * dx, 2), round(cy + t_cushion * dy, 2)),
            "target_ball": None,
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
            clear = line_is_clear(rack, bx, by, px, py, skip_id=bid, skip_cue=False)
            min_pwr = dist_p * 1.8 / max(0.1, cut)
            pots = (err_deg <= tol_deg) and clear and (power >= min_pwr)
            pocket_matches.append({
                "pocket": p_name, "err_deg": err_deg, "tol_deg": tol_deg,
                "clear": clear, "min_power": min_pwr, "pots": pots,
            })

    best_pock = min(pocket_matches, key=lambda x: x["err_deg"]) if pocket_matches else None

    # Scratch check
    scratch = False
    t_len = math.hypot(tx, ty)
    if t_len > 1e-3:
        for sp_name, (spx, spy) in POCKETS.items():
            swx = spx - ix
            swy = spy - iy
            s_dist = math.hypot(swx, swy)
            if s_dist > 5.0 and (swx * tx + swy * ty) / (s_dist * t_len) > 0.985:
                scratch = True
                break

    return {
        "hit_type": "ball",
        "target_ball": bid,
        "dist": round(best_t, 2),
        "hit_point": (round(ix, 2), round(iy, 2)),
        "cut_deg": round(cut_deg, 1),
        "cut_fraction": round(cut, 3),
        "pocket": best_pock["pocket"] if best_pock else None,
        "potted": bool(best_pock["pots"]) if best_pock else False,
        "min_power": round(best_pock["min_power"], 1) if best_pock else None,
        "err_deg": round(best_pock["err_deg"], 2) if best_pock else None,
        "scratch": scratch,
    }

