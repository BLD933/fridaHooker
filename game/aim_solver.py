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
                t_cushion, wall = t, "TOP"
        elif dy < -1e-6:
            t = (-HW + R_BALL - cy) / dy
            if t < t_cushion:
                t_cushion, wall = t, "BOTTOM"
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
        "tol_deg": round(best_pock["tol_deg"], 2) if best_pock else None,
        "blocked_by": best_pock["blocker"] if best_pock else None,
        "cut_ok": cut_deg <= MAX_CUT_DEG,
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

