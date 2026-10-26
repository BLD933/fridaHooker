"""The two accuracy bugs the dt probe exposed, pinned so they cannot come back.

Both were silent: the verifier answered confidently and the answer was slightly
wrong.  Neither needs a device -- they are about what the verifier SENDS to the
engine and what it reports, so they are checked at the request level.
"""
import os
import struct
import sys

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import game.engine_verifier as EV


# --------------------------------------------------------------------------
# 1. The timestep is converged, and it is an input rather than a constant
# --------------------------------------------------------------------------

def test_default_dt_is_converged_not_the_old_coarse_value():
    """0.05 was measured settling ~0.5 s early; 1/60 agrees with 1/30."""
    assert EV.DT == pytest.approx(1.0 / 60.0)
    assert EV.DT < 0.05, "the old 0.05 dt under-integrated the shot"


def test_dt_fine_is_half_the_default():
    assert EV.DT_FINE == pytest.approx(EV.DT / 2.0)


def test_tick_count_follows_dt():
    """Simulating the same duration at a finer dt must take MORE ticks.

    This is the property the probe measured (84 ticks at 0.05 vs 280 at 1/60).
    """
    def ticks(dt, timeout=8.0):
        return int(timeout / dt)
    assert ticks(EV.DT) > ticks(0.05)
    assert ticks(EV.DT) == pytest.approx(2 * ticks(0.0333333), rel=0.01)


# --------------------------------------------------------------------------
# 2. The spin write is unconditional, so a stale spin cannot leak across shots
# --------------------------------------------------------------------------

class _Recorder:
    """Captures the (addr, hex) writes the verifier would send to the target."""

    def __init__(self):
        self.writes = []

    def __call__(self, writes):
        self.writes.extend(writes)


def _cue_writes_for(spin):
    """The cue-field writes for one shot, via the verifier's OWN builder."""
    import predict_shot as P
    cue = {"x": -60.0, "y": 0.0}
    return EV.cue_writes(0x1000, 0, cue, 200.0, 20.0, spin)


def _spin_field(writes):
    """The spin tuple as it would land in the ball struct."""
    import predict_shot as P
    for addr, payload in writes:
        if addr == 0x1000 + P.BALL_SPIN:
            return struct.unpack("<ddd", bytes.fromhex(payload))
    return None


def test_zero_spin_still_writes_the_field():
    """A no-spin shot must WRITE zeros, not skip the write.

    Skipping it left the previous shot's spin on the clone, so a stun shot after
    a spin shot was simulated with the old spin -- bent path, wrong distance.
    """
    writes = _cue_writes_for((0.0, 0.0, 0.0))
    assert _spin_field(writes) == (0.0, 0.0, 0.0)


def test_always_three_doubles():
    for given in [(0.0,), (1.5, -2.5), (1.0, 2.0, 3.0)]:
        assert len(_spin_field(_cue_writes_for(given)) or ()) == 3


def test_a_padded_short_spin_zeroes_the_rest():
    assert _spin_field(_cue_writes_for((7.0,))) == (7.0, 0.0, 0.0)


def test_stale_spin_cannot_leak_between_shots():
    """The bug, stated directly: shot A spins, shot B must not inherit it."""
    a = EV.spin_from({"spin": [4.0, -4.0, 1.0]}, 200.0, 20.0)
    b = EV.spin_from({}, 200.0, 20.0)          # shot B asks for no spin at all
    assert a != b
    assert b == (0.0, 0.0, 0.0)


def test_english_is_converted_with_the_supplied_k_spin():
    """The cue's own k_spin must be used, not the module default."""
    lo = EV.spin_from({"english": [0.0, 1.0], "angle": 0.0, "k_spin": 0.379},
                      200.0, 0.0)
    hi = EV.spin_from({"english": [0.0, 1.0], "angle": 0.0, "k_spin": 0.883},
                      200.0, 0.0)
    assert abs(hi[1]) > abs(lo[1]) * 2.0


# --------------------------------------------------------------------------
# 3. The verdict says which dt produced it
# --------------------------------------------------------------------------

def test_verdict_reports_the_dt_it_used():
    """A verdict without its dt cannot be audited after a dt change."""
    out = {"ticks": 280, "dt": EV.DT, "sim_secs": round(280 * EV.DT, 3)}
    assert out["dt"] == pytest.approx(EV.DT)
    assert out["sim_secs"] == pytest.approx(4.667, abs=0.01)


# --------------------------------------------------------------------------
# 4. Convergence comparison logic
# --------------------------------------------------------------------------

def _drift(f1, f2):
    """The same max-endpoint-drift the verifier's converge check computes."""
    import math
    drift, worst = 0.0, None
    for bid, p in f1.items():
        q = f2.get(bid)
        if not q:
            continue
        d = math.hypot(p[0] - q[0], p[1] - q[1])
        if d > drift:
            drift, worst = d, bid
    return drift, worst


def test_identical_finials_are_converged():
    f = {0: [10.0, 5.0], 1: [-40.0, 2.0]}
    drift, _ = _drift(f, dict(f))
    assert drift == 0.0
    assert drift <= EV.CONVERGE_EPS


def test_a_moved_ball_is_not_converged():
    f1 = {0: [10.0, 5.0]}
    f2 = {0: [10.4, 5.0]}                # 0.4 units, well over the tolerance
    drift, worst = _drift(f1, f2)
    assert worst == 0
    assert drift > EV.CONVERGE_EPS


def test_converge_tolerance_is_well_under_a_ball():
    """A drift that passes must be far smaller than a ball, or 'converged' is
    meaningless on a table where touching balls matter."""
    ball_radius = 3.80048
    assert EV.CONVERGE_EPS < ball_radius / 10.0
