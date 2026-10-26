"""The engine's recorded shot trajectory: payload layout and trace decoding.

The drawn path stopped being three analytic segments and became the engine's own
per-tick positions, so two things now have to agree or the picture is a lie:
`src/step_loop_payload.c`'s trace layout and `game/engine_verifier.py`'s.  These
tests check the decoder against a buffer built to the C layout, and check that a
ball which never moved contributes nothing to the drawing.
"""
import math
import os
import re
import struct
import sys

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import game.engine_verifier as EV


def build_trace(ticks, paths):
    """A child-style shared page: (ticks+1) records of 16 [x, y] pairs.

    `paths` maps slot -> callable(k) -> (x, y).  Unlisted slots hold still.
    """
    raw = bytearray(EV.TRACE_TICKS * EV.TRACE_STRIDE)
    for k in range(ticks + 1):
        for slot in range(EV.N):
            fn = paths.get(slot)
            x, y = fn(k) if fn else (10.0 + slot, -20.0)
            struct.pack_into("<dd", raw, k * EV.TRACE_STRIDE + slot * EV.TRACE_REC,
                             x, y)
    return bytes(raw)


def test_trace_layout_matches_the_payload_source():
    src = open(os.path.join(HERE, "src", "step_loop_payload.c")).read()
    off = re.search(r"#define TRACE_OFF \(([^)]*)\)", src)
    size = re.search(r"#define SHM_SIZE \(([^)]*)\)", src)
    assert off and size, "the payload lost its trace layout defines"
    # 16 + NBALLS * BALL, with NBALLS 16 and BALL 0x180
    assert EV.TRACE_OFF == 16 + 16 * 0x180
    assert "TRACE_OFF + TRACE_BYTES" in size.group(1)
    # one record per ball per tick, two doubles
    assert EV.TRACE_STRIDE == EV.N * 2 * 8


def test_trace_records_the_curve_it_was_given():
    ticks = 40
    raw = build_trace(ticks, {0: lambda k: (-60.0 + k * 2.0,
                                            math.sin(k * 0.3) * 5.0)})
    tr = EV.trace_from(raw, ticks, max_points=160)
    assert list(tr.keys()) == [0]
    series = tr[0]
    assert series[0] == [0, -60.0, 0.0]
    assert len(series) == ticks + 1
    # the sampled points sit on the curve that was written
    for k, x, y in series:
        assert x == pytest.approx(-60.0 + k * 2.0, abs=1e-3)
        assert y == pytest.approx(math.sin(k * 0.3) * 5.0, abs=1e-3)


def test_a_ball_that_never_moved_is_not_in_the_trace():
    ticks = 20
    raw = build_trace(ticks, {0: lambda k: (-60.0 + k, 0.0)})
    tr = EV.trace_from(raw, ticks)
    assert 0 in tr
    for slot in range(1, EV.N):
        assert slot not in tr, "a still ball was drawn as a path"


def test_decimation_keeps_the_endpoints():
    ticks = 511
    raw = build_trace(ticks, {3: lambda k: (-100.0 + k * 0.4, k * 0.1)})
    tr = EV.trace_from(raw, ticks, max_points=40)
    series = tr[3]
    assert len(series) <= 42                    # cap respected (plus endpoint)
    assert series[0][0] == 0                    # first tick kept
    assert series[-1][0] == ticks               # final rest position kept


def test_a_truncated_buffer_yields_no_trace():
    # A buffer shorter than the tick count says the read came back short, and a
    # short read would draw a path that stops mid-table.  Report nothing.
    raw = build_trace(200, {0: lambda k: (-60.0 + k, 0.0)})[:4 * EV.TRACE_STRIDE]
    assert EV.trace_from(raw, 200) == {}
    # ...and a read of nothing at all is still not an error.
    assert EV.trace_from(b"", 200) == {}


def test_trace_reports_only_moving_balls_by_id():
    # 16 slots, but a real verdict keys by the ball's NUMBER (+0xa8), not its
    # slot; the caller maps slot -> id, so this checks the slot indices are the
    # ones the caller can map.
    raw = build_trace(10, {2: lambda k: (0.0 + k, 0.0),
                           7: lambda k: (5.0, 0.0 + k)})
    tr = EV.trace_from(raw, 10)
    assert sorted(tr.keys()) == [2, 7]
