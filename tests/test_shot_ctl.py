"""game/shot_ctl.py -- the script-level stick controller.

These tests pin the parts that must not drift without a device: the unit
boundary (degrees in, radians written; raw 0..1 for power), the launch vector
and spin the engine would produce, the direction/error arithmetic the verifier
judges with, and the refusal rules that keep a shot from being fired into a
table that is not ready.

The last test is the safety one: a full fake fire records every write and
asserts that none of them lands on a ball's state field.  Writing state 2
poisons a ball -- the engine relocates or pockets it -- and that is not
recoverable by restoring the bytes.
"""
import math
import os
import struct
import sys

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from game import shot_ctl as S
from game import shot_state as SS


# ---------------------------------------------------------------- units

def test_parse_angle_wraps_into_one_turn():
    assert S.parse_angle(0) == 0.0
    assert S.parse_angle(360) == 0.0
    assert S.parse_angle(-90) == 270.0
    assert S.parse_angle(252.5) == 252.5
    assert S.parse_angle(720 + 45) == 45.0


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), "left", None])
def test_parse_angle_rejects_non_numbers(bad):
    with pytest.raises(S.ShotCtlError):
        S.parse_angle(bad)


def test_validate_power_accepts_the_closed_unit_interval():
    assert S.validate_power(0) == 0.0
    assert S.validate_power(1) == 1.0
    assert S.validate_power(0.62) == 0.62


@pytest.mark.parametrize("bad", [-0.01, 1.01, 62, float("nan"), "hard"])
def test_validate_power_rejects_out_of_range(bad):
    """Out of range is an error, not a clamp: 1.4 is a units bug, and a silent
    clamp would make it look like a shot that fired at the wrong power."""
    with pytest.raises(S.ShotCtlError):
        S.validate_power(bad)


def test_clamp_english_clamps_to_the_games_own_range():
    assert S.clamp_english(0.3) == 0.3
    assert S.clamp_english(-2) == -1.0
    assert S.clamp_english(2) == 1.0
    with pytest.raises(S.ShotCtlError):
        S.clamp_english(float("nan"))


# ---------------------------------------------------------------- the launch

def _traj(vx, vy, total=0.4, tick=1.0 / 60.0, fs=4000.0, idle=0.06):
    """A constant-velocity cue, quantised to the engine's 60 Hz ticks.

    `idle` models holdbyte's start-up: the ball is written with a velocity but
    does not move until the physics steps.
    """
    out, t = [], 0.0
    while t < idle:
        out.append((t, {"x": 0.0, "y": 0.0, "vx": vx, "vy": vy}))
        t += 1.0 / fs
    while t < idle + total:
        n = int((t - idle) / tick)
        out.append((t, {"x": vx * n * tick, "y": vy * n * tick,
                        "vx": vx, "vy": vy}))
        t += 1.0 / fs
    return out


def test_launch_from_samples_ignores_the_idle_prefix():
    """The 60 ms before holdbyte starts must not divide the distance.

    Measuring from the release instead of from motion reported a 141.9 u/s shot
    as 40.8 -- the same distance divided by a 3.5x longer interval.  The
    tolerance is 15% because a position-derived speed over three engine ticks is
    quantised at the tick boundaries; it is reported as information, and the
    verified speed comes from the velocity field (see fire()).
    """
    sp, ang, ms = S.launch_from_samples(_traj(141.918, 0.0))
    assert sp == pytest.approx(141.918, rel=0.15)
    assert ang == pytest.approx(0.0, abs=0.5)
    assert ms < 200.0


def test_launch_from_samples_recovers_the_direction():
    for deg in (0, 45, 90, 180, 270):
        rad = math.radians(deg)
        sp, ang, _ms = S.launch_from_samples(
            _traj(300.0 * math.cos(rad), 300.0 * math.sin(rad)))
        assert sp == pytest.approx(300.0, rel=0.15)
        assert ang == pytest.approx(deg % 360, abs=0.5)


def test_launch_from_samples_reports_nothing_when_the_cue_did_not_move():
    still = [(i * 0.001, {"x": 0.0, "y": 0.0, "vx": 100.0, "vy": 0.0})
             for i in range(100)]
    assert S.launch_from_samples(still) is None


def test_launch_vector_matches_the_engines_law_at_the_cardinal_angles():
    k = 1000.0
    for raw in (0.0, 0.2, 0.5, 1.0):
        v = k * (1.0 - math.sqrt(1.0 - raw))
        for deg, (cx, cy) in ((0, (1, 0)), (90, (0, 1)),
                              (180, (-1, 0)), (270, (0, -1))):
            vx, vy = SS.power_to_launch_velocity(deg, raw, raw=raw, k_base=k)
            assert vx == pytest.approx(v * cx, abs=1e-6)
            assert vy == pytest.approx(v * cy, abs=1e-6)


def test_launch_speed_is_monotonic_and_saturates_at_k():
    k = 868.85
    speeds = [SS.raw_to_launch_speed(r, k) for r in (0.0, 0.25, 0.5, 0.75, 1.0)]
    assert speeds == sorted(speeds)
    assert speeds[-1] == pytest.approx(k, rel=1e-12)


def test_english_to_spin_is_zero_without_english():
    assert SS.english_to_spin((0.0, 0.0), 500.0, 30.0, 0.85) == (0.0, 0.0, 0.0)


def test_english_to_spin_is_perpendicular_for_side_english():
    """ey only: the spin is across the aim line, so it has no component along
    the shot.  At 0 deg the aim line is +x, the perpendicular is -y, and the z
    term (top/bottom english) stays zero."""
    sx, sy, sz = SS.english_to_spin((0.0, 1.0), 500.0, 0.0, 0.85)
    assert sx == 0.0
    assert sy == pytest.approx(-0.85 * 500.0 / 3.80048, rel=1e-6)
    assert sz == 0.0


# ---------------------------------------------------------------- the verdict

def test_angle_error_is_signed_and_wraps():
    assert S.angle_error_deg(252.0, math.cos(math.radians(252.0)),
                             math.sin(math.radians(252.0))) == pytest.approx(0.0)
    assert S.angle_error_deg(0.0, math.cos(math.radians(10.0)),
                             math.sin(math.radians(10.0))) == pytest.approx(10.0)
    assert S.angle_error_deg(0.0, math.cos(math.radians(350.0)),
                             math.sin(math.radians(350.0))) == pytest.approx(-10.0)
    assert S.angle_error_deg(0.0, 0.0, 0.0) is None


def test_speed_error_is_relative():
    assert S.speed_error(500.0, 500.0) == 0.0
    assert S.speed_error(500.0, 525.0) == pytest.approx(0.05)
    assert S.speed_error(0.0, 10.0) is None


def _ball(bid, x, y, state=1):
    return {"id": bid, "x": x, "y": y, "state": state}


def test_judge_reports_pots_by_state_not_by_rest():
    before = {0: _ball(0, 0, 0), 1: _ball(1, 10, 0), 2: _ball(2, 20, 0),
              3: _ball(3, 30, 0, state=4)}
    after = {0: _ball(0, 0, 0), 1: _ball(1, 11, 0), 2: _ball(2, 20, 0, state=4)}
    out = S.judge(before, after)
    assert out["potted"] == [2]
    assert out["moved"] == [1]


def test_judge_ignores_a_ball_that_vanished():
    """A dropped read is not a pot -- the same rule live_radar uses."""
    before = {0: _ball(0, 0, 0), 1: _ball(1, 10, 0)}
    after = {0: _ball(0, 0, 0)}
    out = S.judge(before, after)
    assert out["potted"] == []
    assert out["moved"] == []


# ---------------------------------------------------------------- refusals

class FakeCtl(S.ShotCtl):
    """A controller whose live state is whatever the test says it is."""

    def __init__(self, sample):
        super().__init__(pid=4242, base=0x780000000000)
        self._sample = sample
        self.writes = []

    def read(self):
        return dict(self._sample)


def _live(**kw):
    s = {
        "angle_deg": 0.0, "aim_rad": 0.0, "power_raw": 0.0,
        "power_scaled": 0.0, "power_hud": 100.0, "english": (0.0, 0.0),
        "table": 0x780110000000, "shot": 0x780120000000,
        "holder": 0x780130000000, "gm": 0x780100000000,
        "cue_addr": 0x780200000000,
        "cue": {"id": 0, "x": 0.0, "y": 0.0, "vx": 0.0, "vy": 0.0, "state": 1},
        "cue_stats": {"k_base": 868.85, "k_spin": 0.883},
        "english_ctrl": 0x780140000000,
        "gate": 0,
    }
    s.update(kw)
    return s


def test_fire_refuses_ball_in_hand():
    s = _live()
    s["cue"]["state"] = 4
    r = FakeCtl(s).fire(angle=90, power=0.5)
    assert not r["fired"] and not r["ok"]
    assert "ball in hand" in r["error"]


def test_fire_refuses_a_moving_table():
    s = _live()
    s["cue"]["vx"] = 40.0
    r = FakeCtl(s).fire(angle=90, power=0.5)
    assert "still moving" in r["error"]


def test_fire_refuses_when_the_gate_is_already_high():
    r = FakeCtl(_live(gate=1)).fire(angle=90, power=0.5)
    assert "gate is already high" in r["error"]


@pytest.fixture
def fakemem(monkeypatch):
    """A tiny address space behind P.write_mem/P.read_mem, plus the write log."""
    writes, mem = [], {}

    def fake_write(pid, addr, data):
        writes.append((addr, bytes(data)))
        mem[addr] = bytes(data)

    def fake_read(pid, addr, n, tries=3):
        for a in sorted(mem, reverse=True):
            d = mem[a]
            if a <= addr and addr + n <= a + len(d):
                return d[addr - a:addr - a + n]
        return b"\x00" * n

    monkeypatch.setattr(S.P, "write_mem", fake_write)
    monkeypatch.setattr(S.P, "read_mem", fake_read)
    monkeypatch.setattr(S.time, "sleep", lambda _s: None)
    return writes, mem


class _StubPoller:
    samples = []
    error = None

    def start(self):
        pass

    def stop(self):
        pass

    def join(self, timeout=None):
        pass


def _live_with_mem(sample, mem):
    """The live sample, with whatever the controller has written since.

    The fake address space is the only memory there is, so a write the
    controller makes has to be visible to the next read -- that is what makes
    the read-back check in set_aim/set_power meaningful.
    """
    s = dict(sample)
    aim = mem.get(s["holder"] + SS.HOLDER_AIM)
    if aim:
        s["aim_rad"] = struct.unpack("<d", aim)[0]
        s["angle_deg"] = math.degrees(s["aim_rad"]) % 360.0
    power = mem.get(s["shot"] + SS.SHOT_POWER_RAW)
    if power:
        s["power_raw"] = struct.unpack("<d", power)[0]
    eng = mem.get(s["english_ctrl"] + SS.ENGLISH_VAL)
    if eng:
        s["english"] = struct.unpack("<2d", eng)
    return s


def test_take_actuator_reports_a_failed_call_instead_of_pretending(fakemem):
    """`--actuator take` must surface the failure, not fall through to velocity."""
    writes, mem = fakemem

    class Ctl(FakeCtl):
        def _call_take(self, table, raw, aim_deg, english):
            raise RuntimeError("no gadget in range")

        def gate_ptr(self, table):
            return 0x780300000000

        def gate_byte(self, table):
            return 0

        def _poller(self, cue_addr):
            return _StubPoller()

        def _holdbyte(self, gate, on):
            # The cleanup always calls this with on=False; starting holdbyte
            # (on=True) would mean the velocity path ran.
            assert not on, "the velocity path must not run"

        def rack(self):
            return {}

        def read(self):
            return _live_with_mem(self._sample, mem)

    r = Ctl(_live()).fire(angle=90, power=0.5, actuator="take")
    assert not r["fired"] and not r["ok"]
    assert "no gadget in range" in r["error"]


# ---------------------------------------------------------------- the safety net

def test_a_fire_never_writes_a_ball_state(fakemem):
    """Every write is recorded; none may land on cue+0xA4.

    State 2 is the poison value: the engine sees a ball it did not put in
    motion and relocates or pockets it.  Restoring the bytes afterwards does
    not undo that, which is why the rule is "never write the field", not
    "restore it afterwards".
    """
    writes, mem = fakemem

    class Ctl(FakeCtl):
        def gate_ptr(self, table):
            return 0x780300000000

        def gate_byte(self, table):
            return 0

        def rack(self):
            return {0: {"id": 0, "x": 0.0, "y": 0.0, "vx": 0.0, "vy": 0.0,
                        "state": 1}}

        def _holdbyte(self, gate, on):
            pass

        def _poller(self, cue_addr):
            return _StubPoller()

        def read(self):
            return _live_with_mem(self._sample, mem)

    ctl = Ctl(_live())
    r = ctl.fire(angle=90, power=0.5, english=(0.2, 0.0), verify=True,
                 actuator="velocity")

    assert r["fired"], r
    assert r["v_requested"] > 0
    cue = 0x780200000000
    state_addr = cue + S.P.BALL_STATE
    assert all(addr != state_addr for addr, _ in writes)
    # The launch itself must have been written: velocity, and spin for english.
    vel = [d for a, d in writes if a == cue + S.P.BALL_VEL]
    spin = [d for a, d in writes if a == cue + S.P.BALL_SPIN]
    assert vel and len(vel[0]) == 16
    assert spin and len(spin[0]) == 24
    vx, vy = struct.unpack("<2d", vel[0])
    # v_requested is reported rounded to 3 decimals, the vector is not.
    assert math.hypot(vx, vy) == pytest.approx(r["v_requested"], abs=0.01)
    assert math.degrees(math.atan2(vy, vx)) == pytest.approx(90.0, abs=1e-3)
