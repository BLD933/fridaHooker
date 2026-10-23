"""Tests for Universal Speedhack and Virtual Clock arithmetic."""
import pytest
from hooker.speed import SpeedHack, VirtualClock


def test_virtual_clock_1x():
    clk = VirtualClock(1.0)
    # First update initializes reference point
    assert clk.update(100.0) == 100.0
    # +1.0s real time -> +1.0s virtual time
    assert pytest.approx(clk.update(101.0)) == 101.0
    assert pytest.approx(clk.update(103.5)) == 103.5


def test_virtual_clock_slow_motion():
    clk = VirtualClock(0.2)  # 5x slow motion
    clk.update(100.0)
    # +10.0s real time -> +2.0s virtual time
    v1 = clk.update(110.0)
    assert pytest.approx(v1) == 102.0


def test_virtual_clock_fast_forward():
    clk = VirtualClock(2.5)  # 2.5x speed
    clk.update(100.0)
    # +4.0s real time -> +10.0s virtual time
    v1 = clk.update(104.0)
    assert pytest.approx(v1) == 110.0


def test_virtual_clock_smooth_transition():
    clk = VirtualClock(1.0)
    clk.update(100.0)
    clk.update(105.0)  # Virtual is 105.0 at real 105.0

    # Switch to 0.5x speed at real time 105.0
    clk.set_speed(0.5, current_real=105.0)
    # Advance +2.0s real time (to 107.0) -> +1.0s virtual time (to 106.0)
    v2 = clk.update(107.0)
    assert pytest.approx(v2) == 106.0


def test_virtual_clock_non_negative_monotonic():
    clk = VirtualClock(1.0)
    clk.update(100.0)
    clk.update(102.0)
    # Clock skew / rollback: real time goes backwards to 101.0
    v_skew = clk.update(101.0)
    # Virtual time must not move backwards
    assert v_skew >= 102.0


def test_speedhack_controller_and_context_manager():
    sh = SpeedHack()
    assert sh.get_speed() == 1.0

    sh.set_speed(0.2)
    assert pytest.approx(sh.get_speed()) == 0.2

    with sh.speed(3.0):
        assert pytest.approx(sh.get_speed()) == 3.0

    # Restores previous speed upon exiting context
    assert pytest.approx(sh.get_speed()) == 0.2
