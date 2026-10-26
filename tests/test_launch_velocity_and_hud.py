"""Tests for exact engine launch velocity and live HUD path rendering."""
import math
import os
import sys
import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from game.shot_state import (
    raw_to_launch_speed, hud_to_raw_power, power_to_launch_velocity, DEFAULT_K_BASE
)
import game.engine_verifier as EV
from game.aim_solver import evaluate_shot
from game.live_radar import render_ascii_table, format_trajectory_path


def test_raw_to_launch_speed_curve():
    # p = 0 -> v = 0
    assert raw_to_launch_speed(0.0) == 0.0

    # p = 1 -> v = 666.0
    assert raw_to_launch_speed(1.0) == pytest.approx(666.0)

    # p = 0.5 -> v = 666.0 * (1 - sqrt(0.5))
    expected = 666.0 * (1.0 - math.sqrt(0.5))
    assert raw_to_launch_speed(0.5) == pytest.approx(expected, abs=1e-4)

    # clamping
    assert raw_to_launch_speed(-0.5) == 0.0
    assert raw_to_launch_speed(1.5) == pytest.approx(666.0)


def test_hud_to_raw_power():
    assert hud_to_raw_power(100.0) == pytest.approx(0.0)
    assert hud_to_raw_power(1000.0) == pytest.approx(1.0)
    assert hud_to_raw_power(550.0) == pytest.approx(0.5)


def test_power_to_launch_velocity_directions():
    # 0 deg -> right (+x)
    vx, vy = power_to_launch_velocity(0.0, 1000.0)
    assert vx == pytest.approx(666.0)
    assert vy == pytest.approx(0.0, abs=1e-4)

    # 90 deg -> up (+y)
    vx, vy = power_to_launch_velocity(90.0, 1000.0)
    assert vx == pytest.approx(0.0, abs=1e-4)
    assert vy == pytest.approx(666.0)

    # 180 deg -> left (-x)
    vx, vy = power_to_launch_velocity(180.0, 1000.0)
    assert vx == pytest.approx(-666.0)
    assert vy == pytest.approx(0.0, abs=1e-4)

    # 270 deg -> down (-y)
    vx, vy = power_to_launch_velocity(270.0, 1000.0)
    assert vx == pytest.approx(0.0, abs=1e-4)
    assert vy == pytest.approx(-666.0)


def test_engine_verifier_velocity_from():
    # Explicit vx/vy
    assert EV.velocity_from({"vx": 123.4, "vy": -56.7}) == (123.4, -56.7)

    # Full power (HUD 1000)
    vx, vy = EV.velocity_from({"angle": 0.0, "power": 1000.0})
    assert vx == pytest.approx(666.0)
    assert vy == pytest.approx(0.0, abs=1e-4)

    # Minimum power (HUD 100)
    vx, vy = EV.velocity_from({"angle": 90.0, "power": 100.0})
    assert vx == pytest.approx(0.0, abs=1e-4)
    assert vy == pytest.approx(0.0, abs=1e-4)

    # Raw power (0..1) directly
    vx, vy = EV.velocity_from({"angle": 0.0, "power": 1.0})
    assert vx == pytest.approx(666.0)


def test_trajectory_path_and_table_render():
    rack = {
        0: {"x": -63.5, "y": 0.0, "state": 1},
        1: {"x": 20.0, "y": 15.0, "state": 1},
        8: {"x": 50.0, "y": -10.0, "state": 1},
    }

    eval_res = evaluate_shot(rack, 10.0, 600.0)
    assert eval_res["hit_type"] == "ball"
    assert "cue_pos" in eval_res
    assert "hit_point" in eval_res

    path_line, deflect_line = format_trajectory_path(eval_res)
    assert "Cue" in path_line
    assert "Ball 1" in path_line

    table_str = render_ascii_table(rack, eval_res)
    assert "[TL]" in table_str
    assert "[BR]" in table_str
    assert "○" in table_str
    assert "●" in table_str
    assert "x" in table_str  # cue deflection carom ray
    assert "·" in table_str  # trajectory rays


def test_render_ascii_table_with_trace():
    rack = {
        0: {"x": -63.5, "y": 0.0, "state": 1},
        1: {"x": 20.0, "y": 15.0, "state": 1},
    }
    trace = {
        0: [[0, -63.5, 0.0], [1, -50.0, 5.0], [2, -30.0, 10.0], [3, 20.0, 15.0]]
    }
    table_str = render_ascii_table(rack, None, trace=trace)
    assert "[TL]" in table_str
    assert "○" in table_str
    assert "·" in table_str


def test_cushion_path_format():
    rack = {
        0: {"x": 0.0, "y": 0.0, "state": 1},
    }
    eval_res = evaluate_shot(rack, 90.0, 500.0)
    assert eval_res["hit_type"] == "cushion"
    assert eval_res["wall"] == "TOP"

    path_line, deflect_line = format_trajectory_path(eval_res)
    assert "TOP Rail" in path_line
    assert "bounce" in path_line


def test_power_level_stops_at_different_positions():
    rack = {
        0: {"x": -63.5, "y": 0.0, "state": 1},
        1: {"x": 10.0, "y": 0.0, "state": 1},
    }
    # Low power (150 power -> raw 5.6% -> ~8.4 units travel): stops before reaching ball 1 (73.5 units away)
    ev_low = evaluate_shot(rack, 0.0, 150.0)
    assert ev_low["cue_stop"][0] < -50.0
    assert ev_low["target_stop"] == (10.0, 0.0)  # ball 1 doesn't move

    # Medium power (400 power -> reaches ball 1 and hits it)
    ev_med = evaluate_shot(rack, 0.0, 400.0)
    assert ev_med["cue_stop"] is not None
    assert ev_med["target_stop"][0] > 10.0  # ball 1 rolls forward

    # Higher power -> ball 1 rolls further
    ev_high = evaluate_shot(rack, 0.0, 700.0)
    assert ev_high["target_stop"][0] != ev_med["target_stop"][0]


def test_web_radar_snapshot_serialization():
    import threading
    from game.web_radar import WebRadarServer

    class MockHUD:
        def __init__(self):
            self.lock = threading.Lock()
            self.rack = {0: {"x": -60.0, "y": 0.0, "state": 1}, 1: {"x": 10.0, "y": 0.0, "state": 1}}
            self.angle = 0.0
            self.power = 550.0
            self.engine_state = {"power_raw": 0.5, "angle_deg": 0.0, "pulling": False}
            self.manual_until = 0.0
            self.english = (0.0, 0.0)
            self.exact_result = None
            self.exact_key = None

    srv = WebRadarServer(MockHUD())
    snap = srv.get_snapshot()
    assert snap["angle"] == 0.0
    assert snap["raw_power"] == pytest.approx(0.5)
    assert snap["launch_speed"] == pytest.approx(666.0 * (1.0 - math.sqrt(0.5)), abs=1e-3)
    assert 0 in snap["rack"]
    assert snap["eval"]["hit_type"] == "ball"
    assert "solved_pocket" in snap
    assert snap["solved_pocket"]["target_ball"] == 1


def test_web_radar_pocket_cone_html():
    from game.web_radar import HTML_PAGE
    assert "drawPocketCone" in HTML_PAGE
    assert "marginText" in HTML_PAGE
    assert "Pocket Cone (Margin)" in HTML_PAGE
    assert "Tolerance:" in HTML_PAGE
    assert "solver-bar" in HTML_PAGE
    assert "drawSolvedPath" in HTML_PAGE
    assert "screenToWorld" in HTML_PAGE


def test_exact_verifier_tolerance_cone_cache_hit():
    from game.live_radar import ExactVerifier, exact_shot_key
    import threading

    class DummyHUD:
        def __init__(self):
            self.lock = threading.Lock()
            self.rack = {0: {"x": -60.0, "y": 0.0, "state": 1}, 1: {"x": 10.0, "y": 0.0, "state": 1}}
            self.angle = 0.0
            self.power = 500.0
            self.english = (0.0, 0.0)
            self.engine_state = None
            self.candidates = []
            self.tracker = type("Tracker", (), {"in_shot": False})()

    hud = DummyHUD()
    ev = ExactVerifier(hud)

    # Prime cache with a verified pot at angle 45.0, power 500.0
    rack = hud.rack
    base_key = exact_shot_key(45.0, 500.0, rack, english=(0.0, 0.0), k_base=666.0)
    ev._cache[base_key] = {
        "ok": True,
        "potted": [1],
        "requested": (45.0, 500.0),
        "tol_deg": 2.5,
        "err_deg": 0.2,
        "ticks": 280,
    }

    # Query at angle 45.1 (within tolerance margin 2.5 * 0.4 = 1.0 deg)
    query_snap = {
        "angle": 45.1,
        "power": 505.0,
        "key": exact_shot_key(45.1, 505.0, rack, english=(0.0, 0.0), k_base=666.0),
    }
    hit = ev._find_tolerance_hit(query_snap)
    assert hit is not None
    assert hit["tolerance_hit"] is True
    assert hit["potted"] == [1]

    # Query at angle 48.0 (outside tolerance margin)
    wide_snap = {
        "angle": 48.0,
        "power": 500.0,
        "key": exact_shot_key(48.0, 500.0, rack, english=(0.0, 0.0), k_base=666.0),
    }
    assert ev._find_tolerance_hit(wide_snap) is None


