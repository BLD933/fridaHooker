"""Unit tests for MemoryScanner (CheatEngine-Style Snapshot Scanner).
"""
import os
import struct
import sys
import time
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hooker.scanner import MemoryScanner


class MockDevice:
    def __init__(self, memory_map: dict[int, bytearray], maps_text: str = ""):
        self._mem = memory_map
        self.maps_text = maps_text
        self.pid = "1234"

    def sh(self, cmd, timeout=60):
        if "maps" in cmd:
            return self.maps_text
        return ""

    def read_mem(self, pid, addr, count):
        buf = bytearray()
        for i in range(count):
            a = addr + i
            page = a & ~0xFFF
            off = a & 0xFFF
            if page in self._mem and off < len(self._mem[page]):
                buf.append(self._mem[page][off])
            else:
                buf.append(0)
        return bytes(buf)

    def write_mem(self, pid, addr, data):
        for i, b in enumerate(data):
            a = addr + i
            page = a & ~0xFFF
            off = a & 0xFFF
            if page in self._mem and off < len(self._mem[page]):
                self._mem[page][off] = b


class MockMemory:
    def __init__(self, dev: MockDevice):
        self.device = dev
        self.pid = dev.pid

    def read_bytes(self, addr, count, pid=None):
        return self.device.read_mem(self.pid, addr, count)

    def write_bytes(self, addr, data, pid=None):
        return self.device.write_mem(self.pid, addr, data)


@pytest.fixture
def test_env():
    # Setup two 4KB pages: 0x1000 and 0x2000
    page1 = bytearray(4096)
    page2 = bytearray(4096)
    maps = (
        "00001000-00002000 rw-p 00000000 00:00 0 [anon:test1]\n"
        "00002000-00003000 rw-p 00001000 00:00 0 [anon:test2]\n"
    )
    dev = MockDevice({0x1000: page1, 0x2000: page2}, maps_text=maps)
    mem = MockMemory(dev)
    return mem, page1, page2


def test_scanner_invalid_datatype(test_env):
    mem, _, _ = test_env
    with pytest.raises(ValueError, match="unsupported data_type"):
        MemoryScanner(mem, data_type="invalid_type")


def test_scanner_exact_first_pass_int(test_env):
    mem, page1, page2 = test_env
    # Plant int32 = 1337 at 0x1020 and 0x2040
    struct.pack_into("<i", page1, 0x20, 1337)
    struct.pack_into("<i", page2, 0x40, 1337)
    struct.pack_into("<i", page1, 0x80, 9999)

    scanner = MemoryScanner(mem, data_type="i32", region="anon")
    scanner.first(value=1337)

    res = scanner.results()
    addrs = [a for a, _ in res]
    assert 0x1020 in addrs
    assert 0x2040 in addrs
    assert 0x1080 not in addrs
    assert len(scanner) == 2


def test_scanner_exact_first_pass_float(test_env):
    mem, page1, _ = test_env
    # Plant f32 = 3.14159 at 0x1010
    struct.pack_into("<f", page1, 0x10, 3.14159)
    struct.pack_into("<f", page1, 0x30, 2.71828)

    scanner = MemoryScanner(mem, data_type="f32", region="anon")
    scanner.first(value=3.14159)

    res = scanner.results()
    assert len(res) == 1
    assert res[0][0] == 0x1010
    assert pytest.approx(res[0][1], rel=1e-4) == 3.14159


def test_scanner_unknown_initial_snapshot_and_differential_filters(test_env):
    mem, page1, _ = test_env
    # Plant baseline values
    struct.pack_into("<f", page1, 0x100, 100.0)  # will decrease (health)
    struct.pack_into("<f", page1, 0x104, 50.0)   # will increase (score)
    struct.pack_into("<f", page1, 0x108, 25.0)   # will stay unchanged
    struct.pack_into("<f", page1, 0x10C, 10.0)   # will increase by exact 5.0

    # 1. Capture snapshot with unknown initial value
    scanner = MemoryScanner(mem, data_type="f32", region="anon")
    scanner.first()
    assert scanner._is_snapshot is True

    # 2. Modify memory in "game"
    struct.pack_into("<f", page1, 0x100, 85.0)   # decreased by 15
    struct.pack_into("<f", page1, 0x104, 75.0)   # increased by 25
    struct.pack_into("<f", page1, 0x108, 25.0)   # unchanged
    struct.pack_into("<f", page1, 0x10C, 15.0)   # increased by 5.0

    # Test "decreased"
    s_dec = MemoryScanner(mem, data_type="f32", region="anon")
    s_dec._snapshots = list(scanner._snapshots)
    s_dec._is_snapshot = True
    s_dec.next(comparison="decreased")
    addrs_dec = [a for a, _ in s_dec.results()]
    assert 0x1100 in addrs_dec
    assert 0x1104 not in addrs_dec

    # Test "increased_by"
    s_inc_by = MemoryScanner(mem, data_type="f32", region="anon")
    s_inc_by._snapshots = list(scanner._snapshots)
    s_inc_by._is_snapshot = True
    s_inc_by.next(comparison="increased_by", delta=5.0)
    addrs_inc_by = [a for a, _ in s_inc_by.results()]
    assert 0x110C in addrs_inc_by
    assert 0x1104 not in addrs_inc_by


def test_scanner_successive_refinement(test_env):
    mem, page1, _ = test_env
    # Setup three candidates with initial value 100
    struct.pack_into("<i", page1, 0x10, 100)
    struct.pack_into("<i", page1, 0x20, 100)
    struct.pack_into("<i", page1, 0x30, 100)

    scanner = MemoryScanner(mem, data_type="i32", region="anon")
    scanner.first(value=100)
    assert len(scanner) == 3

    # Action 1: player 1 and 2 take damage (decrease), player 3 healed (increase)
    struct.pack_into("<i", page1, 0x10, 80)
    struct.pack_into("<i", page1, 0x20, 90)
    struct.pack_into("<i", page1, 0x30, 110)

    scanner.next(comparison="decreased")
    assert len(scanner) == 2
    assert 0x1010 in scanner._candidates
    assert 0x1020 in scanner._candidates
    assert 0x1030 not in scanner._candidates

    # Action 2: player 1 takes more damage to reach exactly 50
    struct.pack_into("<i", page1, 0x10, 50)
    struct.pack_into("<i", page1, 0x20, 85)

    scanner.next(comparison="exact", value=50)
    assert len(scanner) == 1
    assert 0x1010 in scanner._candidates


def test_scanner_write_all(test_env):
    mem, page1, _ = test_env
    struct.pack_into("<i", page1, 0x10, 50)
    struct.pack_into("<i", page1, 0x20, 50)

    scanner = MemoryScanner(mem, data_type="i32", region="anon")
    scanner.first(value=50)
    assert len(scanner) == 2

    written = scanner.write_all(999)
    assert written == 2
    assert struct.unpack_from("<i", page1, 0x10)[0] == 999
    assert struct.unpack_from("<i", page1, 0x20)[0] == 999


def test_scanner_freeze(test_env):
    mem, page1, _ = test_env
    struct.pack_into("<i", page1, 0x10, 100)

    scanner = MemoryScanner(mem, data_type="i32", region="anon")
    scanner.freeze(0x1010, 777, interval=0.01)

    time.sleep(0.03)
    assert struct.unpack_from("<i", page1, 0x10)[0] == 777

    # Emulate game trying to rewrite the value
    struct.pack_into("<i", page1, 0x10, 200)
    time.sleep(0.03)
    # Freeze should have rewritten 777
    assert struct.unpack_from("<i", page1, 0x10)[0] == 777

    scanner.unfreeze(0x1010)
    # After unfreeze, writes persist
    struct.pack_into("<i", page1, 0x10, 200)
    time.sleep(0.03)
    assert struct.unpack_from("<i", page1, 0x10)[0] == 200


def test_swap_backed_mappings_are_never_scanned():
    """A swap-backed mapping costs a page-in per page read, not a memory read.

    The scanner reads every writable span in 1 MB chunks, so it hits these on the
    first pass. On this device 303 MB of the game's 2214 writable MB are swap-backed,
    and sweeping ranges like these is what drove the phone into LMK five times. This
    is the same filter mem_scan already applies in hookerd.c and transport.py.
    """
    page1 = bytearray(4096)
    page2 = bytearray(4096)
    maps = (
        "00001000-00002000 rw-p 00000000 00:00 0 [anon:live]\n"
        "00002000-00003000 rw-s 00001000 00:00 0 [anon:swapped]\n"
    )
    dev = MockDevice({0x1000: page1, 0x2000: page2}, maps_text=maps)
    mem = MockMemory(dev)

    # Plant the same value in both, so a miss cannot be blamed on the value.
    struct.pack_into("<i", page1, 0x20, 1337)
    struct.pack_into("<i", page2, 0x20, 1337)

    scanner = MemoryScanner(mem, data_type="i32", region="all")
    scanner.first(value=1337)
    addrs = [a for a, _ in scanner.results()]

    assert 0x1020 in addrs, "the ordinary mapping must still be scanned"
    assert 0x2020 not in addrs, (
        "a swap-backed mapping was scanned; that faults its pages in from swap and is "
        "how this device was pushed into LMK")
