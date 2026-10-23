"""Tests for Live Struct Mutation Watcher (hooker/diff.py)."""
import struct
import pytest
from hooker.diff import Mutation, StructWatcher


class MockMem:
    def __init__(self, data: bytearray):
        self.data = data
        self.pid = "1234"

    def read(self, addr: int, n: int, pid=None) -> bytes | None:
        return bytes(self.data[addr:addr+n])


def test_mutation_summary():
    m = Mutation(
        offset=0x18,
        type_name="f64",
        old_val=1.0,
        new_val=2.5,
        delta=1.5,
    )
    s = m.summary()
    assert "+0x18 (f64):" in s
    assert "1.0  ->  2.5" in s
    assert "[DELTA: +1.5000]" in s


def test_struct_watcher_no_changes():
    buf = bytearray(b"\x00" * 0x80)
    mem = MockMem(buf)
    watcher = StructWatcher(mem, addr=0, size=0x80)

    diffs = watcher.diff()
    assert diffs == []
    report = watcher.show()
    assert "no mutations detected" in report


def test_struct_watcher_detects_mutations():
    # Construct struct with baseline data:
    # +0x00: float64 = 10.0
    # +0x08: pointer = 0x70001000
    # +0x10: uint32 state = 0, hi = 0
    # +0x18: float32 = 1.25, hi = 0
    buf = bytearray(0x80)
    struct.pack_into("<d", buf, 0x00, 10.0)
    struct.pack_into("<Q", buf, 0x08, 0x70001000)
    struct.pack_into("<II", buf, 0x10, 0, 0)
    struct.pack_into("<fI", buf, 0x18, 1.25, 0)

    mem = MockMem(buf)
    watcher = StructWatcher(mem, addr=0, size=0x80)

    # Mutate memory in place:
    # +0x00: float64 -> 15.5 (+5.5)
    # +0x08: pointer -> 0x70001080 (+0x80)
    # +0x10: uint32 state -> 1 (transition 0 -> 1)
    # +0x18: float32 -> 2.5 (+1.25)
    struct.pack_into("<d", buf, 0x00, 15.5)
    struct.pack_into("<Q", buf, 0x08, 0x70001080)
    struct.pack_into("<II", buf, 0x10, 1, 0)
    struct.pack_into("<fI", buf, 0x18, 2.5, 0)

    diffs = watcher.diff()
    assert len(diffs) == 4

    m_f64 = diffs[0]
    assert m_f64.offset == 0x00
    assert m_f64.type_name == "f64"
    assert m_f64.old_val == 10.0
    assert m_f64.new_val == 15.5
    assert pytest.approx(m_f64.delta) == 5.5

    m_ptr = diffs[1]
    assert m_ptr.offset == 0x08
    assert m_ptr.type_name == "ptr"
    assert m_ptr.old_val == "0x70001000"
    assert m_ptr.new_val == "0x70001080"
    assert m_ptr.delta == "+0x80"

    m_state = diffs[2]
    assert m_state.offset == 0x10
    assert m_state.type_name == "u32"
    assert m_state.old_val == 0
    assert m_state.new_val == 1
    assert "STATE TRANSITION" in m_state.note

    m_f32 = diffs[3]
    assert m_f32.offset == 0x18
    assert m_f32.type_name == "f32"
    assert pytest.approx(m_f32.old_val) == 1.25
    assert pytest.approx(m_f32.new_val) == 2.5

    report = watcher.show(diffs)
    assert "Live Struct Mutations" in report
    assert "4 fields changed" in report


def test_struct_watcher_snapshot_resets_diff():
    buf = bytearray(0x80)
    mem = MockMem(buf)
    watcher = StructWatcher(mem, addr=0, size=0x80)

    struct.pack_into("<d", buf, 0x00, 42.0)
    assert len(watcher.diff()) == 1

    # Updating snapshot advances baseline
    watcher.snapshot()
    assert len(watcher.diff()) == 0
