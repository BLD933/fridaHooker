"""The sampler's own accounting: does a record stream decode, and does a rate line parse.

Both are pure, so a byte-layout mistake is caught here instead of being reported as
physics. That is the failure this file exists to prevent: `parse_readsnap` returning []
for a stream it did not understand reads downstream as "nothing moved", which is a
perfectly plausible shot result.
"""
import os
import struct
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import sample_traj as ST   # noqa: E402


def _ball(x, y, vx, vy, state=1, ident=0):
    """One 0x180-byte ball struct with the fields parse_ball reads."""
    blob = bytearray(ST.BALL)
    struct.pack_into("<d", blob, 0x10, 136.0)      # halfwidth: the self-validator
    struct.pack_into("<dd", blob, 0x20, x, y)
    struct.pack_into("<dd", blob, 0x30, vx, vy)
    # Reference the real offsets so a build that moves them cannot leave this
    # fixture silently writing a layout nobody reads.
    import predict_shot as P
    struct.pack_into("<i", blob, P.BALL_STATE, state)
    struct.pack_into("<i", blob, P.BALL_ID, ident)
    return bytes(blob)


def _block(balls):
    return b"".join(balls)


def _record(t_us, block):
    return struct.pack("<QI", t_us, len(block)) + block


def test_a_record_stream_decodes_to_sixteen_balls_and_keeps_its_clock(tmp_path):
    balls = [_ball(float(i), 2.0 * i, 10.0, -5.0, ident=i) for i in range(16)]
    block = _block(balls)
    path = tmp_path / "traj.bin"
    path.write_bytes(_record(1_000, block) + _record(2_000, block))

    got = ST.parse_readsnap(str(path))

    assert len(got) == 2, "both records should survive"
    t_us, parsed = got[0]
    assert t_us == 1_000
    assert len(parsed) == 16
    # The decoder must agree with parse_ball field for field, not just in length.
    assert parsed[3]["id"] == 3
    assert parsed[3]["x"] == 3.0
    assert parsed[3]["vy"] == -5.0
    assert parsed[3]["state"] == 1


def test_a_torn_tail_ends_the_stream_instead_of_inventing_a_record(tmp_path):
    balls = [_ball(0.0, 0.0, 1.0, 0.0, ident=i) for i in range(16)]
    block = _block(balls)
    good = _record(500, block)
    # a header claiming more bytes than the file has
    torn = struct.pack("<QI", 900, len(block))
    path = tmp_path / "torn.bin"
    path.write_bytes(good + torn)

    got = ST.parse_readsnap(str(path))

    assert len(got) == 1, "the short tail is not a usable sample"
    assert got[0][0] == 500


def test_a_block_that_is_not_a_rack_is_rejected_not_reported_as_a_ball(tmp_path):
    """A block read from the wrong address must not reach the caller as a trajectory.

    `sane` is the guard here -- finite fields and a plausible table position. A block
    read at an offset lands a ball 500 units off the table, which is what this feeds.
    (Halfwidth 136.0 is the stronger validator, but it is checked where the ARRAY is
    validated, not per record: see sample_traj.py:555.)
    """
    balls = [_ball(0.0, 0.0, 0.0, 0.0, ident=i) for i in range(16)]
    balls[7] = _ball(500.0, 0.0, 0.0, 0.0, ident=7)     # off the table, |x| > 200
    path = tmp_path / "garbage.bin"
    path.write_bytes(_record(1, _block(balls)))

    assert ST.parse_readsnap(str(path)) == []


def test_a_non_finite_field_is_rejected(tmp_path):
    balls = [_ball(0.0, 0.0, 0.0, 0.0, ident=i) for i in range(16)]
    blob = bytearray(balls[3])
    struct.pack_into("<d", blob, 0x20, float("nan"))
    balls[3] = bytes(blob)
    path = tmp_path / "nan.bin"
    path.write_bytes(_record(1, _block(balls)))

    assert ST.parse_readsnap(str(path)) == []


@pytest.mark.parametrize("msg,expect", [
    ("readsnap: 12345 samples in 1.140 s (10829 Hz), 24691234 bytes",
     (12345, 1.14, 10829.0)),
    ("readsnap: 5 samples in 2.000 s (2 Hz), 1544 bytes", (5, 2.0, 2.0)),
])
def test_the_achieved_rate_line_is_parsed(msg, expect):
    assert ST.parse_rate(msg) == expect


def test_a_run_with_no_rate_line_reports_none_rather_than_a_number():
    """readsnap killed before it printed says nothing; that is not '0 Hz achieved'."""
    assert ST.parse_rate("") is None
    assert ST.parse_rate("readsnap: out of memory") is None
    assert ST.parse_rate(None) is None


# --------------------------------------------------------------------- ask_traj
# ask_traj lives in ask/ and imports nothing device-side at module level.

sys.path.insert(0, os.path.join(ROOT, "ask"))
import ask_traj as AT   # noqa: E402


def test_a_ball_that_never_moved_has_no_direction(tmp_path):
    """THE BUG THIS PINS. A clone keeps whatever velocity was written into it even when
    the engine never stepped it, so a velocity-based reading reported "direction 90.0,
    speed 250.0" for a ball that stayed exactly where it was. The tell was travelled
    0.0 alongside a confident direction."""
    still = [[0.0, -63.5, 0.0, 0.0, 250.0, 1],       # velocity present, position fixed
             [10.0, -63.5, 0.0, 0.0, 250.0, 1],
             [20.0, -63.5, 0.0, 0.0, 250.0, 1]]
    assert AT.direction(still) is None


def test_a_ball_that_moved_reports_the_velocity_at_that_moment():
    moving = [[0.0, -63.5, 0.0, 0.0, 250.0, 1],
              [1.0, -63.5, 2.5, 0.0, 250.0, 1],      # position changed
              [2.0, -63.5, 5.0, 0.0, 250.0, 1]]
    got = AT.direction(moving)
    assert got is not None
    deg, speed, idx = got
    assert abs(deg - 90.0) < 1e-6
    assert speed == 250.0
    assert idx == 1


def test_the_slow_sampler_uses_the_same_clock_as_readsnap():
    """Both streams must be CLOCK_MONOTONIC, in microseconds.

    readsnap writes CLOCK_MONOTONIC us. The host sampler read /proc/uptime, which is
    CLOCK_BOOTTIME -- 51,825 s apart on this device after accumulated suspend. The
    offset fit in cross_check spans +-2000 s, so it could not align them and reported
    a 181-unit "same instant" deviation next to a 0.000 path deviation.

    This pins the two things that broke: the clock source, and the unit.
    """
    src = open(os.path.join(ROOT, "sample_traj.py")).read()
    assert "procread --clock" in src, "the slow sampler must read CLOCK_MONOTONIC"
    # Check for the SHELL COMMAND, not the word: the comments deliberately explain
    # what /proc/uptime was and why it was wrong, and matching prose would forbid
    # documenting the bug.
    assert "cut -d' ' -f1 /proc/uptime" not in src, (
        "/proc/uptime is CLOCK_BOOTTIME, a different clock from readsnap's")
    # and the unit conversion: us -> ms is a divide by 1000
    assert "((t - t0) / 1000.0, balls) for t, balls in slow" in src, (
        "slow samples are microseconds; the old code multiplied by 1000 as if seconds")


def test_cross_check_aligns_two_streams_on_one_clock():
    """With both streams in the same clock, the offset fit finds them and agrees."""
    import sample_traj as S

    def block(x, y):
        return {0: {"x": x, "y": y}, 1: {"x": 100.0, "y": 0.0}}

    # fast: 200 samples at 1 ms; slow: 10 samples every 20 ms, offset by 5000 us
    fast = [(1000 + i * 1000, block(float(i), 0.0)) for i in range(200)]
    slow = [(6000 + i * 20000, block(float((6000 + i * 20000 - 1000) / 1000.0), 0.0))
            for i in range(10)]

    cc = S.cross_check(fast, slow, [0])
    assert cc is not None
    r = cc[0]
    assert r["path_max_dev"] < 1.0, "path match should be tight on a linear ball"
    assert r["same_instant_max_dev"] < 2.0, (
        "same-instant should agree once both streams share a clock; got %.2f"
        % r["same_instant_max_dev"])


def test_a_real_recording_animates_through_the_same_loader(tmp_path):
    """fire_real --record writes a readsnap16 stream; animate_traj must draw it.

    The loader lives in probes/ while capture_real.py lives at the repo root, so the
    import only works if the loader adds the root to sys.path itself. It did not, and
    every real recording raised ModuleNotFoundError -- which is a "no animation" that
    looks like a missing feature rather than a one-line path bug.
    """
    sys.path.insert(0, os.path.join(ROOT, "probes"))
    import animate_traj as AT

    # readsnap16's COMPACT record (48 bytes/ball), not the 0x180 struct block.
    def snap16(t_us):
        payload = b"".join(struct.pack("<ddddd", 0.0, 0.0, 10.0, 0.0, 0.0)
                           + struct.pack("<ii", 1, i) for i in range(16))
        return struct.pack("<QI", t_us, len(payload)) + payload

    recs = b"".join(snap16(1000 * k) for k in range(1, 4))
    path = tmp_path / "real.bin"
    path.write_bytes(recs)

    # Reproduce the real condition: capture_real is NOT importable on the bare path.
    # Otherwise this test passes with the loader's sys.path fix deleted, because the
    # test file itself put the repo root on sys.path at import time.
    saved_modules = sys.modules.pop("capture_real", None)
    saved_path = list(sys.path)
    sys.path[:] = [p for p in sys.path if os.path.abspath(p or ".") != ROOT]
    try:
        traj = AT.load(str(path))
    finally:
        sys.path[:] = saved_path
        if saved_modules is not None:
            sys.modules["capture_real"] = saved_modules

    assert traj["source"].startswith("real"), traj["source"]
    assert len(traj["balls"]) == 16, "every ball in the recording should be animatable"
    assert traj["balls"][0]["samples"][0][0] == 0.0, "first sample is t=0, not raw us"
    trk = AT.track(traj["balls"][0])
    assert [r[0] for r in trk] == [0.0, 1.0, 2.0], "ms of the recording clock"


def test_parked_balls_are_not_drawn_and_not_reported_as_moving(tmp_path):
    """A ball already in a pocket is parked outside the rail; the engine still nudges
    it. Drawing it, or calling that motion "on table", invents physics."""
    sys.path.insert(0, os.path.join(ROOT, "probes"))
    import animate_traj as AT

    def snap16(t_us):
        payload = b"".join(struct.pack("<ddddd", 144.0, -10.0 * i, 6.9, 0.0, 0.0)
                           + struct.pack("<ii", 1, i) for i in range(16))
        return struct.pack("<QI", t_us, len(payload)) + payload

    path = tmp_path / "parked.bin"
    path.write_bytes(b"".join(snap16(1000 * k) for k in range(3)))
    traj = AT.load(str(path))
    traj["parked"] = [3, 4]

    # render one frame: the parked ids must not be drawn
    drawn = []
    orig = AT.draw_ball
    AT.draw_ball = lambda d, cx, cy, r, bid, btype: drawn.append(bid)
    try:
        W, H = 400, 260
        area = (20, 40, W - 20, H - 40)
        proj, cush = AT.make_proj(traj["table"], area)
        tracks = {b["id"]: AT.track(b) for b in traj["balls"]}
        AT.render_frame(traj, proj, cush, W, H, 1.0, tracks, 500.0, "t")
    finally:
        AT.draw_ball = orig
    assert 3 not in drawn and 4 not in drawn, "a parked ball was drawn on the table"
    assert 0 in drawn, "the balls that are in play must still be drawn"


def test_a_teleport_is_not_drawn_as_a_fast_roll():
    """A real recording contains a disposal: after the shot the game re-places the
    cue at its default spot. 42.1 units in 12.1 ms is 3480 units/s -- the engine's
    shot speeds are ~450. Interpolated, that is a cue sliding across the table.
    """
    sys.path.insert(0, os.path.join(ROOT, "probes"))
    import animate_traj as AT

    trk = [(0.0, -76.0, 40.0, 1), (12.0, -63.5, 0.0, 1)]
    assert AT.at_time(trk, 6.0, 250.0)[:2] == (-76.0, 40.0), (
        "interpolated across a re-placement")

    # a real shot at the engine's own speed must still interpolate
    fast = [(0.0, 0.0, 0.0, 1), (12.0, 5.4, 0.0, 1)]      # 450 units/s
    assert abs(AT.at_time(fast, 6.0, 250.0)[0] - 2.7) < 1e-9
