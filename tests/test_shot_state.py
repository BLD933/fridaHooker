"""game/shot_state.py -- the engine-truth aim/power reader.

These tests pin the parts that must not drift: the raw-power -> HUD mapping,
the radian -> degree convention, the object-graph validation, and the three
checks that make a stale read return None instead of a confident wrong answer.
No device is involved: a fake address space stands in for /proc reads.
"""
import math
import struct
import sys
import os

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from game import shot_state as S


BASE = 0x780000000000            # engine image, above the 4 GB pointer floor
GM_OBJ = 0x780100000000
TABLE_OBJ = 0x780110000000
SHOT_OBJ = 0x780120000000
HOLDER = 0x780130000000


class FakeMem:
    """A tiny address space; later writes win, like real memory."""

    def __init__(self):
        self.blocks = []         # (start, bytes), applied in write order

    def write(self, addr, data):
        self.blocks.append((addr, bytes(data)))

    def read(self, pid, addr, n, tries=3):
        buf = bytearray(n)
        covered = bytearray(n)
        for start, data in self.blocks:
            lo = max(addr, start)
            hi = min(addr + n, start + len(data))
            if lo < hi:
                buf[lo - addr:hi - addr] = data[lo - start:hi - start]
                covered[lo - addr:hi - addr] = b"\x01" * (hi - lo)
        return bytes(buf) if all(covered) else None


def put_u64(fm, addr, value):
    fm.write(addr, struct.pack("<Q", value))


def put_f64(fm, addr, value):
    fm.write(addr, struct.pack("<d", value))


@pytest.fixture
def world(monkeypatch):
    fm = FakeMem()
    gm_cls = BASE + S.GM_CLASS_OFF
    table_cls = BASE + S.TABLE_CLASS_OFF
    cue_cls = BASE + S.CUE_CLASS_OFF
    for cls in (gm_cls, table_cls, cue_cls):
        fm.write(cls, b"\x00" * 0x48)       # meta/parent/name all zero

    fm.write(GM_OBJ, struct.pack("<Q", gm_cls) + b"\x00" * 0x3F8)
    gm_tail = bytearray(S.GM_SHOT - S.GM_TABLE + 8)
    struct.pack_into("<Q", gm_tail, 0, TABLE_OBJ)
    struct.pack_into("<Q", gm_tail, S.GM_SHOT - S.GM_TABLE, SHOT_OBJ)
    fm.write(GM_OBJ + S.GM_TABLE, gm_tail)
    put_u64(fm, TABLE_OBJ, table_cls)

    aim = 4.236392653589793                  # 242.7274 deg, live sample
    put_u64(fm, SHOT_OBJ, cue_cls)
    cue = bytearray(S.SHOT_POWER_SCALE - S.SHOT_AIM_HOLDER + 8)
    struct.pack_into("<Q", cue, 0, HOLDER)
    struct.pack_into("<d", cue, S.SHOT_POWER_RAW - S.SHOT_AIM_HOLDER, 0.0)
    struct.pack_into("<d", cue, S.SHOT_POWER_SCALE - S.SHOT_AIM_HOLDER, 100.0)
    fm.write(SHOT_OBJ + S.SHOT_AIM_HOLDER, cue)

    holder = bytearray(S.HOLDER_AIM + 8)
    struct.pack_into("<Q", holder, S.HOLDER_BACKREF, TABLE_OBJ)
    struct.pack_into("<d", holder, S.HOLDER_AIM, aim)
    fm.write(HOLDER, holder)

    monkeypatch.setattr(S.P, "read_mem", fm.read)
    return fm


def reader():
    r = S.ShotStateReader(pid=1, base=BASE)
    r.gm, r.table, r.shot = GM_OBJ, TABLE_OBJ, SHOT_OBJ
    r.ready = True
    return r


def test_power_and_angle_conversions():
    assert S.power_to_hud(0.0) == 100.0
    assert S.power_to_hud(1.0) == 1000.0
    assert S.power_to_hud(0.5) == pytest.approx(550.0)
    assert S.power_to_hud(2.0) == 1000.0          # clamped, never over 1000
    assert S.aim_to_deg(4.236392653589793) == pytest.approx(242.7274, abs=1e-3)
    assert S.aim_to_deg(-math.pi / 2) == pytest.approx(270.0)


def test_validate_walks_the_live_object_graph(world):
    r = S.ShotStateReader(pid=1, base=BASE)
    v = r._validate(GM_OBJ)
    assert v == {"gm": GM_OBJ, "table": TABLE_OBJ,
                 "shot": SHOT_OBJ, "holder": HOLDER}


def test_validate_rejects_a_wrong_class(world):
    put_u64(world, GM_OBJ, BASE + 0x999999)      # not a GameManager
    assert S.ShotStateReader(pid=1, base=BASE)._validate(GM_OBJ) is None


def test_sample_reads_the_engine_values(world):
    st = reader().sample()
    assert st is not None
    assert st["angle_deg"] == pytest.approx(242.7274, abs=1e-3)
    assert st["power_raw"] == 0.0
    assert st["power_hud"] == 100.0
    assert st["pulling"] is False
    assert st["table"] == TABLE_OBJ and st["holder"] == HOLDER


def test_pulled_power_maps_and_flags(world):
    put_f64(world, SHOT_OBJ + S.SHOT_POWER_RAW, 0.5)
    st = reader().sample()
    assert st["pulling"] is True
    assert st["power_hud"] == pytest.approx(550.0)
    assert st["power_percent"] == pytest.approx(50.0)


def test_holder_backref_mismatch_is_not_a_reading(world):
    put_u64(world, HOLDER, 0x780140000000)       # a different table
    r = reader()
    assert r.sample() is None
    assert "Table" in r.last_error


def test_out_of_range_power_is_not_a_reading(world):
    put_f64(world, SHOT_OBJ + S.SHOT_POWER_RAW, 1.4)
    r = reader()
    assert r.sample() is None
    assert "raw power" in r.last_error


def test_moved_shot_pointer_is_not_a_reading(world):
    put_u64(world, GM_OBJ + S.GM_SHOT, SHOT_OBJ + 8)
    r = reader()
    assert r.sample() is None
    assert "changed" in r.last_error


def test_nan_aim_is_not_a_reading(world):
    put_f64(world, HOLDER + S.HOLDER_AIM, float("nan"))
    r = reader()
    assert r.sample() is None
    assert "aim" in r.last_error
