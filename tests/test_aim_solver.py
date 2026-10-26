"""Tests for Tier 1 analytical 360-degree polar solver (game/aim_solver.py)."""
import math
import os
import sys
import time
import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from game.aim_solver import (evaluate_shot, solve_polar_sweep, line_is_clear,
                             POCKETS, R_BALL, HL, HW)


def test_pocket_names_follow_the_rendered_table():
    """+y is screen-up -- the screenshot fit pairs the top corners with +y."""
    for name, (_, py) in POCKETS.items():
        assert (py > 0) == name.startswith("T"), (name, py)


def test_cushion_names_follow_the_rendered_table():
    rack = {0: {"x": 0.0, "y": 0.0, "state": 1}}
    assert evaluate_shot(rack, 90.0, 500.0)["wall"] == "TOP"
    assert evaluate_shot(rack, 270.0, 500.0)["wall"] == "BOTTOM"


def test_line_is_clear_empty():
    rack = {
        0: {"x": 0.0, "y": 0.0, "state": 1},
        1: {"x": 50.0, "y": 0.0, "state": 1},
    }
    # Path from (0,0) to (40,0) is clear of ball 1
    assert line_is_clear(rack, 0.0, 0.0, 40.0, 0.0, skip_id=1)


def test_line_is_clear_blocked():
    rack = {
        0: {"x": 0.0, "y": 0.0, "state": 1},
        1: {"x": 50.0, "y": 0.0, "state": 1},  # Blocking ball
        2: {"x": 100.0, "y": 0.0, "state": 1},
    }
    # Path from (0,0) to (100,0) intersects ball 1 (x=50, y=0)
    assert not line_is_clear(rack, 0.0, 0.0, 100.0, 0.0, skip_id=2, skip_cue=False)


def test_polar_sweep_straight_pot():
    # Place cue at (0, 0), ball 1 at (60, 0), and pocket TR at (123.2, 59.7)
    # Aiming at ball 1 towards TR
    px, py = POCKETS["TR"]
    bx, by = 60.0, 0.0
    ux, uy = px - bx, py - by
    ul = math.hypot(ux, uy)
    # Ghost ball center
    gx = bx - 2 * R_BALL * ux / ul
    gy = by - 2 * R_BALL * uy / ul
    # Direction from cue (0, 0) to ghost ball
    ghost_angle = math.degrees(math.atan2(gy, gx)) % 360

    rack = {
        0: {"x": 0.0, "y": 0.0, "state": 1},
        1: {"x": bx, "y": by, "state": 1},
    }

    angles, heatmap, candidates = solve_polar_sweep(rack, n_angles=720)
    assert len(angles) == 720
    assert heatmap.shape == (720, 5)

    # Should find ball 1 -> TR candidate near ghost_angle
    match = next((c for c in candidates if c["ball"] == 1 and c["pocket"] == "TR"), None)
    assert match is not None
    assert abs((match["angle"] - ghost_angle + 180) % 360 - 180) < 1.5
    assert match["score"] > 0.5


def test_polar_sweep_benchmark_under_15ms():
    rack = {
        0: {"x": -75.58, "y": -23.36, "state": 1},
        1: {"x": 36.48, "y": -4.46, "state": 1},
        3: {"x": 96.59, "y": -51.41, "state": 1},
        4: {"x": -20.98, "y": 34.38, "state": 1},
        6: {"x": 49.41, "y": 36.25, "state": 1},
        8: {"x": 50.52, "y": -37.51, "state": 1},
        9: {"x": 119.79, "y": 19.02, "state": 1},
        10: {"x": 103.52, "y": -11.65, "state": 1},
        13: {"x": 4.69, "y": 6.28, "state": 1},
        15: {"x": 114.59, "y": 58.93, "state": 1},
    }
    t0 = time.time()
    iters = 50
    for _ in range(iters):
        solve_polar_sweep(rack, n_angles=360)
    avg_ms = (time.time() - t0) / iters * 1000.0
    assert avg_ms < 15.0, f"Polar sweep too slow: {avg_ms:.2f}ms (must be <15ms)"


def test_solve_pocket_direct_reproduces_pot():
    from game.aim_solver import solve_pocket

    rack = {
        0: {"x": -60.0, "y": 0.0, "state": 1},
        1: {"x": 20.0, "y": 15.0, "state": 1},
    }
    sol = solve_pocket(rack, 1, "TR")
    assert sol["possible"] is True
    assert sol["type"] == "direct"
    assert sol["target_ball"] == 1
    assert sol["pocket"] == "TR"
    assert sol["cut_deg"] < 45.0
    assert sol["power_hud"] >= 150.0

    # Feeding the solved angle and power into evaluate_shot MUST confirm the pot
    ev = evaluate_shot(rack, sol["angle"], sol["power_hud"])
    assert ev["potted"] is True
    assert ev["pocket"] == "TR"
    assert ev["err_deg"] <= ev["tol_deg"]


def test_solve_pocket_blocked_detection():
    from game.aim_solver import solve_pocket

    rack = {
        0: {"x": -60.0, "y": 0.0, "state": 1},
        1: {"x": 20.0, "y": 15.0, "state": 1},
        2: {"x": -20.0, "y": 6.0, "state": 1},  # Sits right on cue -> ghost ball line
    }
    # With bank disabled, direct shot MUST report cue_blocked
    sol = solve_pocket(rack, 1, "TR", allow_bank=False)
    assert sol["possible"] is False
    assert sol["status"] == "cue_blocked"
    assert sol["cue_blocker"] == 2


def test_solve_pocket_bank_shot():
    from game.aim_solver import solve_pocket

    # Cue at (-50, 0), ball 1 at (0, 20), banking into BR across TOP rail
    rack = {
        0: {"x": -50.0, "y": 0.0, "state": 1},
        1: {"x": 0.0, "y": 20.0, "state": 1},
        2: {"x": 60.0, "y": -20.0, "state": 1},  # Blocks direct line to BR
    }
    sol = solve_pocket(rack, 1, "BR", allow_bank=True)
    assert sol["possible"] is True
    assert sol["type"] == "bank"
    assert sol["bank_rail"] in ("TOP", "LEFT", "RIGHT")
    assert sol["power_hud"] > 200.0


def test_solve_best_pocket_ranking():
    from game.aim_solver import solve_best_pocket

    rack = {
        0: {"x": -60.0, "y": 0.0, "state": 1},
        1: {"x": 20.0, "y": 15.0, "state": 1},
    }
    best = solve_best_pocket(rack, 1)
    assert len(best) > 0
    # First option should be highest score
    assert best[0]["score"] >= best[-1]["score"]
    assert best[0]["pocket"] in POCKETS

