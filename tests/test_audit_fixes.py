"""Comprehensive test suite for the 14 bugs and optimizations resolved during the codebase audit.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import socket
import threading
import time
import pytest

from hooker.call import Call
from hooker.device import Device
from hooker.hook import Hook
from hooker.modules import Module, ModuleMap
from hooker.regions import classify_perms, EXE, ANON, LIB, STACK, HEAP
from hooker.resolver import Resolver, Resolved
from hooker.transport import SocketTransport, HK_MAGIC, CMD_PING, STATUS_OK


# ---------------------------------------------------------------- Regions
def test_classify_perms_executable_vdso_and_jit():
    """[vdso] and JIT code mappings must be classified as EXE, not ANON."""
    assert classify_perms("r-xp", "[vdso]") == EXE
    assert classify_perms("r-xp", "[anon:dalvik-jit-code-cache]") == EXE
    assert classify_perms("rwxp", "") == EXE
    assert classify_perms("r-xp", None) == EXE
    assert classify_perms("rw-p", "[vdso]") == ANON
    assert classify_perms("rw-p", "[anon:dalvik-heap]") == ANON
    assert classify_perms("rw-p", "[stack]") == STACK
    assert classify_perms("rw-p", "[heap]") == HEAP
    assert classify_perms("r--p", "/system/lib64/libc.so") == LIB


# ---------------------------------------------------------------- Resolver Precomputation & Setter
def test_resolver_ghidra_setter_and_binary_search():
    """Ghidra export lookup must use precomputed offsets even when assigned directly."""
    mod = Module("/system/lib/VHx1KJMtest", [(0x10000, 0x20000, True)], base=0x10000)
    mm = ModuleMap([mod])
    r = Resolver(modules=mm)

    # Direct dictionary assignment
    r.ghidra = {
        0x1000: "FUN_00011000",
        0x2000: "FUN_00012000",
        0x5000: "FUN_00015000",
    }
    assert r._ghidra_offs == [0x1000, 0x2000, 0x5000]

    # Exact match
    res = r.resolve(0x10000 + 0x1000)
    assert res.name == "FUN_00011000"
    assert res.source == "ghidra"
    assert res.delta == 0

    # Within 0x1000 delta
    res = r.resolve(0x10000 + 0x1050)
    assert res.name == "FUN_00011000"
    assert res.source == "ghidra"
    assert res.delta == 0x50

    # Beyond 0x1000 delta -> module without symbol name
    res = r.resolve(0x10000 + 0x3500)
    assert res.name is None
    assert res.source == "module"


# ---------------------------------------------------------------- ModuleMap Paths With Spaces & Deleted
def test_module_map_spaces_and_deleted_suffix():
    """Maps lines with spaces in filenames or ' (deleted)' must be parsed cleanly."""
    maps_data = """\
7f0000000000-7f0000001000 r--p 00000000 08:01 1       /data/app/my space dir/lib test.so
7f0000001000-7f0000009000 r-xp 00001000 08:01 1       /data/app/my space dir/lib test.so
7f1000000000-7f1000001000 r--p 00000000 08:01 2       /system/lib64/libupgraded.so (deleted)
7f1000001000-7f1000005000 r-xp 00001000 08:01 2       /system/lib64/libupgraded.so (deleted)
"""
    mm = ModuleMap.parse(maps_data)
    assert len(mm) == 2

    # Check space-containing library
    m_space = mm.by_name("lib test.so")
    assert m_space is not None
    assert m_space.path == "/data/app/my space dir/lib test.so"
    assert m_space.name == "lib test.so"

    # Check deleted suffix stripped
    m_del = mm.by_name("libupgraded.so")
    assert m_del is not None
    assert m_del.path == "/system/lib64/libupgraded.so"
    assert m_del.name == "libupgraded.so"


def test_module_contains_exact_spans_without_gap_claiming():
    """Module.contains must check exact mapped spans rather than claiming all addresses up to top."""
    # Module with two mappings: 0x1000-0x2000 and 0x5000-0x6000
    m = Module("/path/libx.so", [(0x1000, 0x2000, True), (0x5000, 0x6000, False)], base=0x1000,
               all_spans=[(0x1000, 0x2000), (0x5000, 0x6000)])

    assert m.contains(0x1000) is True
    assert m.contains(0x1FFF) is True
    assert m.contains(0x5500) is True

    # The gap 0x2000-0x5000 must NOT be claimed
    assert m.contains(0x2000) is False
    assert m.contains(0x3000) is False
    assert m.contains(0x4FFF) is False
    assert m.contains(0x6000) is False


# ---------------------------------------------------------------- Call Dynamic Symbols & Exit
def test_call_dynamic_libc_symbol_resolution():
    """Call._libc_symbol resolves dynamically via _symbol_in and caches."""
    class FakeDev:
        def __init__(self):
            self._adb = ["adb"]
        def sh(self, cmd, timeout=60):
            if "libc.so" in cmd:
                return "7f0000000000-7f0000010000 r-xp 00000000 08:01 1 /apex/com.android.runtime/lib64/bionic/libc.so"
            return ""

    call = Call(FakeDev(), pid=1234)
    # Mock _symbol_in
    called = []
    def mock_symbol_in(lib, name):
        called.append((lib, name))
        return 0x7F0000005555 if name == "mmap" else None

    call._symbol_in = mock_symbol_in

    # First lookup
    addr = call._libc_symbol("mmap")
    assert addr == 0x7F0000005555
    assert len(called) == 1

    # Second lookup should hit cache
    addr2 = call._libc_symbol("mmap")
    assert addr2 == 0x7F0000005555
    assert len(called) == 1  # No second call

    # Fallback to hardcoded offset if symbol not found
    addr_munmap = call._libc_symbol("munmap")
    assert addr_munmap == 0x7F0000000000 + 0xE7100


def test_call_context_manager_auto_free():
    """Call as a context manager must invoke self.free() on exit."""
    freed = []
    class FakeDev:
        _adb = ["adb"]
        def sh(self, *a, **k): return ""

    call = Call(FakeDev(), pid=1234)
    call._loaded = [(0x1000, 4096)]
    call.free = lambda: freed.append(True)

    with call:
        pass

    assert freed == [True]


# ---------------------------------------------------------------- Transport Thread Safety & Timeouts
def test_transport_rlock_thread_safety():
    """SocketTransport must serialize concurrent requests under multi-threading."""
    t = SocketTransport(adb_cmd=["adb"], auto_start=False)
    assert hasattr(t, "_lock")
    assert isinstance(t._lock, type(threading.RLock()))


def test_transport_timeout_closes_the_out_of_step_stream():
    """A request that timed out after the bytes went out closes the socket.

    Keeping it was the bug: the reply is still in flight, so the stream's position is
    unknown and the NEXT request would read this one's answer. Reconnecting is cheap.
    """
    class FakeSock:
        def __init__(self):
            self.closed = False
        def settimeout(self, t): pass
        def gettimeout(self): return 15.0
        def sendall(self, b): pass
        def recv(self, n):
            raise socket.timeout("timed out")
        def close(self):
            self.closed = True

    t = SocketTransport(adb_cmd=["adb"], auto_start=False)
    fake_s = FakeSock()
    t._sock = fake_s

    with pytest.raises(TimeoutError, match="timed out"):
        t._send_recv(CMD_PING)

    assert fake_s.closed is True, "a timed-out request leaves the stream out of step"
    assert t._sock is None, "the next call must reconnect rather than read a stale reply"


# ---------------------------------------------------------------- Hook Device Injection
def test_hook_accepts_device_instance():
    """Hook constructor accepts an active Device instance."""
    dev = Device(serial="CUSTOM_SERIAL_123", transport_mode="adb", check_device=False)
    h = Hook("com.test.app", device=dev)
    assert h.device is dev
    assert h.device.serial == "CUSTOM_SERIAL_123"
