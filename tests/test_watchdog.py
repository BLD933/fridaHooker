"""Unit tests for the Watchdog / ANR Safety Guard in Call and PtraceLeave."""
import os
import sys
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hooker.call import Call, CallError, CALL_TIMEOUT
from hooker.ptraceleave import PtraceLeave, PtraceLeaveError


class DummyTransport:
    def __init__(self):
        self.last_call = None

    def call_func(self, pid, tid, func, gadget, args=(), fp=False, timeout=15.0):
        self.last_call = {
            "pid": pid,
            "tid": tid,
            "func": func,
            "gadget": gadget,
            "args": args,
            "fp": fp,
            "timeout": timeout,
        }
        return 42, 0.0


class DummyDevice:
    def __init__(self):
        self.transport = DummyTransport()
        self._adb = ["adb"]

    def sh(self, cmd, timeout=60):
        return ""


def test_call_refuses_main_thread_by_default():
    dev = DummyDevice()
    c = Call(device=dev, pid=1234, tid=None)
    c.gadget = 0x7000001000

    with pytest.raises(CallError, match="Refusing to execute on main thread.*ANR watchdog"):
        c.call(func=0x7000002000)


def test_call_explicit_main_thread_refused_without_override():
    dev = DummyDevice()
    c = Call(device=dev, pid=1234, tid=1234)
    c.gadget = 0x7000001000

    with pytest.raises(CallError, match="Refusing to execute on main thread"):
        c.call(func=0x7000002000)


def test_call_permits_main_thread_with_allow_main_and_clamps_timeout():
    dev = DummyDevice()
    c = Call(device=dev, pid=1234, tid=None, allow_main=True)
    c.gadget = 0x7000001000

    res = c.call(func=0x7000002000)
    assert res == 42
    assert dev.transport.last_call is not None
    # Default 15s timeout must be clamped to 3.0s on the main thread
    assert dev.transport.last_call["timeout"] == 3.0


def test_call_worker_thread_does_not_require_allow_main():
    dev = DummyDevice()
    c = Call(device=dev, pid=1234, tid=5678, allow_main=False)
    c.gadget = 0x7000001000

    res = c.call(func=0x7000002000)
    assert res == 42
    assert dev.transport.last_call["tid"] == 5678
    assert dev.transport.last_call["timeout"] == CALL_TIMEOUT


def test_ptraceleave_refuses_main_thread_by_default():
    dev = DummyDevice()
    p = PtraceLeave(device=dev, target="victim", entry=0x1000, tid=None)
    p.pid = 9999
    p.base = 0x7000000000
    p.hi = 0x7000010000

    with pytest.raises(PtraceLeaveError, match="Refusing to single-step on main thread.*ANR watchdog"):
        p.arm(wait_for_loop=False, settle=0)


def test_ptraceleave_allows_main_thread_with_override(monkeypatch):
    dev = DummyDevice()
    p = PtraceLeave(device=dev, target="victim", entry=0x1000, tid=None, allow_main=True)
    p.pid = 9999
    p.base = 0x7000000000
    p.hi = 0x7000010000

    executed = []
    monkeypatch.setattr(p, "sh", lambda cmd: executed.append(cmd) or "")
    monkeypatch.setattr("time.sleep", lambda s: None)

    p.arm(wait_for_loop=False, settle=0)
    assert p._attached is True
    assert any("9999" in cmd for cmd in executed)


def test_ptraceleave_worker_thread_allowed_without_allow_main(monkeypatch):
    dev = DummyDevice()
    p = PtraceLeave(device=dev, target="victim", entry=0x1000, tid=8888, allow_main=False)
    p.pid = 9999
    p.base = 0x7000000000
    p.hi = 0x7000010000

    executed = []
    monkeypatch.setattr(p, "sh", lambda cmd: executed.append(cmd) or "")
    monkeypatch.setattr("time.sleep", lambda s: None)

    p.arm(wait_for_loop=False, settle=0)
    assert p._attached is True
    # argv must use worker tid 8888
    assert any("8888" in cmd for cmd in executed)


# ---------------------------------------------------------------- ModuleMap dunders

def test_deepcopy_of_a_module_map_does_not_recurse():
    """`copy.deepcopy` asks for __deepcopy__, __getattr__ forwarded it to by_name(),
    by_name read self._mods, which does not exist on the half-built clone, which
    called __getattr__ again. Any deepcopy or copy.copy of a real map was a
    RecursionError -- and __dir__ had the same shape."""
    import copy
    from hooker.modules import ModuleMap

    mm = ModuleMap.parse("7f0000000000-7f0000100000 r-xp 00000000 fd:00 1 /x/libc.so")
    assert len(copy.deepcopy(mm)) == 1

    half = ModuleMap.__new__(ModuleMap)          # what copy builds before settattr
    copy.deepcopy(half)                          # must not recurse
    assert list(dir(ModuleMap.__new__(ModuleMap)))  # __dir__ must not recurse either


def test_module_attribute_access_still_works():
    from hooker.modules import ModuleMap

    mm = ModuleMap.parse("7f0000000000-7f0000100000 r-xp 00000000 fd:00 1 /x/libc.so")
    assert mm.libc_so.base == 0x7F0000000000
    assert mm["libc.so"] is mm.libc_so
    try:
        mm.does_not_exist
    except AttributeError:
        pass
    else:
        assert False, "a missing module must raise AttributeError"
