"""Unit tests for memory scanning, StructView, ThreadWatcher, and code patching."""
import os
import struct
import sys
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hooker.memory import parse_aob, Memory
from hooker.types import Struct, Field, StructView, U32, F64, Ptr
from hooker.watch import ThreadWatcher, ThreadInfo, Watch
from hooker.transport import BaseTransport, SocketTransport, CMD_MEM_SCAN, STATUS_OK, STATUS_NOTFOUND


def test_parse_aob_basic():
    pat, mask = parse_aob("48 89 5c 24 08")
    assert pat == bytes([0x48, 0x89, 0x5c, 0x24, 0x08])
    assert mask == bytes([0xff, 0xff, 0xff, 0xff, 0xff])


def test_parse_aob_wildcards():
    pat, mask = parse_aob("48 ?? 5c ? 08")
    assert pat == bytes([0x48, 0x00, 0x5c, 0x00, 0x08])
    assert mask == bytes([0xff, 0x00, 0xff, 0x00, 0xff])


def test_struct_view_basic():
    class DummyMem:
        def __init__(self):
            # 0x00: u32 id = 42
            # 0x08: ptr = 0x7000123450
            # 0x10: f64 x = 12.5
            # 0x18: f64 y = -30.0
            self.data = bytearray(0x40)
            struct.pack_into("<I", self.data, 0x00, 42)
            struct.pack_into("<Q", self.data, 0x08, 0x7000123450)
            struct.pack_into("<d", self.data, 0x10, 12.5)
            struct.pack_into("<d", self.data, 0x18, -30.0)

        def read(self, addr, size, pid=None):
            return bytes(self.data[addr:addr + size])

        def write(self, addr, val, pid=None):
            self.data[addr:addr + len(val)] = val

    mem = DummyMem()

    schema = Struct("Player", 0x20, [
        U32(0x00, "id"),
        Ptr(0x08, "owner"),
        F64(0x10, "pos_x"),
        F64(0x18, "pos_y"),
    ])

    v = schema.at(mem, 0)
    assert v.id == 42
    assert v.owner == 0x7000123450
    assert abs(v.pos_x - 12.5) < 1e-6
    assert abs(v.pos_y - (-30.0)) < 1e-6

    # Modify in place
    v.pos_x = 99.5
    assert abs(v.pos_x - 99.5) < 1e-6
    # Verify underlying memory was written
    unpacked_x = struct.unpack_from("<d", mem.data, 0x10)[0]
    assert abs(unpacked_x - 99.5) < 1e-6

    # Test repr dump
    r = repr(v)
    assert "Player @ 0x0" in r
    assert "pos_x" in r


def test_declarative_struct_view():
    class Monster(StructView):
        size = 0x30
        hp = U32(0x00)
        speed = F64(0x08)

    class DummyMem:
        def __init__(self):
            self.data = bytearray(0x30)
            struct.pack_into("<I", self.data, 0x00, 500)
            struct.pack_into("<d", self.data, 0x08, 3.75)

        def read(self, addr, size, pid=None):
            return bytes(self.data[addr:addr + size])

        def write(self, addr, val, pid=None):
            self.data[addr:addr + len(val)] = val

    mem = DummyMem()
    m = Monster.at(mem, 0)
    assert m.hp == 500
    assert abs(m.speed - 3.75) < 1e-6

    m.hp = 250
    assert m.hp == 250
    assert struct.unpack_from("<I", mem.data, 0x00)[0] == 250


def test_thread_watcher_parsing():
    class DummyDevice:
        def sh(self, cmd):
            return (
                "1001 UnityMain\n"
                "1002 JobWorker0\n"
                "1003 JobWorker1\n"
                "1004 RenderThread\n"
            )

    class DummyWatch:
        def __init__(self):
            self.device = DummyDevice()

    tw = ThreadWatcher(DummyWatch(), 1001)
    threads = tw.list_threads()
    assert len(threads) == 4
    assert threads[0] == ThreadInfo(1001, "UnityMain")
    assert threads[1] == ThreadInfo(1002, "JobWorker0")

    workers = tw.find_threads("JobWorker.*")
    assert len(workers) == 2
    assert [w.tid for w in workers] == [1002, 1003]

    render = tw.find_threads("Render.*")
    assert len(render) == 1
    assert render[0].tid == 1004


def test_socket_transport_mem_scan_packet():
    class MockSocketTransport(SocketTransport):
        def __init__(self):
            self._adb = ["adb"]
            self.serial = ""
            self.port = 19842
            self.sukey = ""
            self.auto_start = False
            self._sock = None
            self._seq = 1
            self._forwarded = True
            self.last_sent = None

        def _send_recv(self, cmd, payload, timeout=15.0):
            self.last_sent = (cmd, payload)
            # Return STATUS_OK with two 64-bit addresses: 0x70001000, 0x70002000
            resp_payload = struct.pack("<QQ", 0x70001000, 0x70002000)
            return STATUS_OK, resp_payload

    t = MockSocketTransport()
    res = t.mem_scan(1234, lo=0x7000000000, hi=0x8000000000, pattern=b"\x14\x00\x00\x14", max_hits=10)
    assert res == [0x70001000, 0x70002000]

    cmd, payload = t.last_sent
    assert cmd == CMD_MEM_SCAN
    pid, lo, hi, pat_len, max_hits = struct.unpack_from("<IQQII", payload, 0)
    assert pid == 1234
    assert lo == 0x7000000000
    assert hi == 0x8000000000
    assert pat_len == 4
    assert max_hits == 10
    assert payload[28:32] == b"\x14\x00\x00\x14"
    assert payload[32:36] == b"\xff\xff\xff\xff"


def test_memory_scan_helpers():
    class MockDevice:
        def __init__(self):
            self.calls = []

        def mem_scan(self, pid, pattern, mask=None, lo=0, hi=0, max_hits=64):
            self.calls.append((pid, pattern, mask, lo, hi, max_hits))
            return [0x5000]

    dev = MockDevice()
    mem = Memory(dev).bind(1337)

    # scan with string AOB
    hits = mem.scan("AA ?? BB", region=(0x1000, 0x2000), max_hits=5)
    assert hits == [0x5000]
    pid, pat, mask, lo, hi, max_hits = dev.calls[-1]
    assert pid == "1337"
    assert pat == bytes([0xAA, 0x00, 0xBB])
    assert mask == bytes([0xFF, 0x00, 0xFF])
    assert lo == 0x1000
    assert hi == 0x2000
    assert max_hits == 5

    # scan_float
    mem.scan_float(3.14159)
    pid, pat, mask, lo, hi, max_hits = dev.calls[-1]
    assert pat == struct.pack("<d", 3.14159)

    # scan_int
    mem.scan_int(0x1337, width=4)
    pid, pat, mask, lo, hi, max_hits = dev.calls[-1]
    assert pat == struct.pack("<i", 0x1337)

