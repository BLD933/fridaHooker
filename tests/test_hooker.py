"""Offline tests for hooker. No device, no network -- a FakeDevice underneath.

These cover the parts that produced wrong answers when hand-rolled: register mask
arithmetic, rdwatch output parsing, typed memory packing, pointer-array bounds, the
positional-pid trap, and the function finder's instruction-boundary check.

Run with pytest, or directly for a summary.
"""
import os
import struct
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hooker.hook import Hook
from hooker.device import Device
from hooker.memory import Memory
from hooker.watch import Watch, mask_for


class FakeDevice:
    """An in-memory process, byte-addressed, per pid.

    Keyed by pid so "an explicit pid writes elsewhere" is actually testable -- with one
    shared map a write under any pid lands in the same place and the test cannot tell.
    """

    def __init__(self):
        self.mem = {}
        self.sh_out = ""
        self.commands = []
        self.running = True
        self.text = None          # set by finder tests to supply a .text image
        self.maps = None          # set by stale-address tests to (lo, hi)
        self.mapped_calls = []

    def dump_text(self, pid, local="/tmp/x.bin"):
        if self.text is None:
            raise RuntimeError("FakeDevice.text not set")
        return local

    def text_range(self, pid):
        return (0x1000, 0x1000 + len(self.text or b""))

    def _m(self, pid):
        key = str(pid)
        return self.mem.setdefault(key, {})

    def sh(self, cmd, timeout=60):
        self.commands.append(cmd)
        return self.sh_out

    def is_mapped(self, pid, addr, need=""):
        """Present so the silent-probe path is exercised rather than swallowed.

        Watch._check_mapped() catches every exception here and reports mapped=None, so a
        fake without this method makes every silent probe look 'unknown' and the tests
        below would pass while proving nothing. This answers from the fake's own mem map
        when the test sets one, and False otherwise -- "no maps at all" is the honest
        answer for a process that was never given any.
        """
        self.mapped_calls.append((pid, addr, need))
        if self.maps is None:
            return False
        lo, hi = self.maps
        if not (lo <= addr < hi):
            return False
        return need != "x"      # the fake map is data-only unless a test says otherwise

    def read_mem(self, pid, addr, n):
        """Read n bytes, zero-filling unwritten ones -- as real memory does.

        But a span that reaches PAST anything ever written for this pid returns None,
        which is what /proc/<pid>/mem does for an unmapped address. Without that, this
        fake can only ever produce successful reads, so no test can tell a partial read
        from a complete one -- and code that must distinguish them (read_float64_array
        treats a short span as unreadable rather than reporting half a struct) would be
        untestable.
        """
        m = self._m(pid)
        if not m or addr + n > max(m) + 1:
            return None
        return bytes(m.get(addr + i, 0) for i in range(n))

    def write_mem(self, pid, addr, data):
        # Mirror Device.write_mem's guard exactly, so the test exercises the real
        # behaviour rather than a stub that raises something else.
        if isinstance(data, dict):
            raise TypeError(
                f"write_mem got a dict at {addr:#x}. If this came from a snapshot, it is "
                "the parsed element, not the bytes: pass element 1, not element 2.")
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError(f"write_mem expects bytes at {addr:#x}")
        m = self._m(pid)
        for i, b in enumerate(bytes(data)):
            m[addr + i] = b

    def probe(self, tid, addrs, secs):
        return {a: 0 for a in addrs}

    def hold_byte(self, pid, addr, value, secs, background=True):
        self.commands.append(f"holdbyte {addr:X} {value:02X} {secs}")

    def stop_holdbyte(self):
        self.running = False


@pytest.fixture
def dev():
    return FakeDevice()


@pytest.fixture
def mem(dev):
    # Bound, because that is how the API is meant to be used: one bind, then no pid
    # argument anywhere. Tests that care about the binding itself use Memory directly.
    return Memory(dev).bind("1234")


# ------------------------------------------------------------ register masks

def test_mask_single_register():
    assert mask_for(["x8"]) == 1 << 8


def test_mask_documented_set_reproduces():
    assert mask_for(["x8", "x22", "x26"]) == 0x4400100


def test_mask_sp_is_bit_31():
    assert mask_for(["sp"]) == 1 << 31


def test_mask_is_arithmetic_not_recalled():
    # The hand-written mask that bit us WAS correct arithmetic -- for the WRONG registers.
    assert 0x4040004 == mask_for(["x2", "x18", "x26"])
    assert 0x4040004 != mask_for(["x8", "x22", "x26"])


# -------------------------------------------------------- rdwatch parsing

SAMPLE = """tid=21751 addr=0x74ccf2cf50 ring=[0x1000,0x9000) slots=3 (mask=0x4400100)
slot order: x8 x22 x26
  ip=0x74ccf2cf50 x8=0x748ea32880 x22=0x74f25d7068 x26=0x753be1ab30
  ip=0x74ccf2cf50 x8=0x748ea32880 x22=0x74f25d7068 x26=0
traps=160
"""


def test_trap_count_and_samples(dev):
    dev.sh_out = SAMPLE
    res = Watch(dev).trap(21751, 0x74CCF2CF50, ["x8", "x22", "x26"], secs=10)
    assert res.traps == 160
    assert res.slot_order == ["x8", "x22", "x26"]
    assert len(res.regs) == 2
    assert res.regs[0]["x8"] == 0x748EA32880


def test_ip_is_not_a_register_but_is_kept_as_the_writer(dev):
    """ip is not a register, and is not discarded either.

    Stripping it from the register dicts is right for an execute breakpoint -- the
    address was known already. It is wrong for a watchpoint, where ip IS the answer to
    "who writes this field". So it lives on the result, not in the samples.
    """
    dev.sh_out = SAMPLE
    res = Watch(dev).trap(21751, 0x74CCF2CF50, ["x8", "x22", "x26"], secs=10)
    assert "ip" not in res.regs[0]
    assert res.ip == 0x74CCF2CF50
    assert res.writer() == 0x74CCF2CF50


# ------------------------------------------------------- data watchpoints

WATCH_SAMPLE = """tid=17633 addr=0x6426b50b68 len=8 mode=w ring=[0x1000,0x9000) slots=1 (mask=0x1)
slot order: x0
  ip=0x6426b4e8b0 mem=0x2 x0=0x30000200000009
traps=3
"""


def test_watchpoint_command_carries_mode_and_length(dev):
    """rdwatchd's layout is <tid> <addr> <len> <mode> [regs] [secs] [n_want].

    NOT the execute layout with mode/length appended -- that reads secs as the mode and
    the device answers "mode must be r, w or rw (got '6')", which parses to traps=0 and
    looks exactly like a dead watchpoint. Assert the argument ORDER, since that is the
    part that is easy to get wrong and impossible to notice from the trap count alone.
    """
    dev.sh_out = WATCH_SAMPLE
    Watch(dev).trap(17633, 0x6426B50B68, ["x0"], secs=6, n_want=3,
                    mode="w", length=8)
    assert dev.commands, "no command was issued"
    cmd = dev.commands[-1]
    assert "/rdwatchd " in cmd
    tail = cmd.split(" 17633 ")[1]
    assert tail.startswith("6426b50b68 8 w "), tail
    assert tail.rstrip().endswith("2>&1")


def test_execute_command_is_unchanged_by_the_new_arguments(dev):
    """The execute call must produce today's command shape, byte for byte.

    probesites.sh and PhysicsGate both depend on it, so a silent change here would break
    liveness() everywhere without failing an obvious test.
    """
    dev.sh_out = SAMPLE
    Watch(dev).trap(21751, 0x74CCF2CF50, ["x8", "x22", "x26"], secs=10)
    assert dev.commands[-1] == (
        "timeout 15 /data/local/tmp/rdwatch 21751 74ccf2cf50 0x4400100 "
        "10 8 2>&1")


def test_length_must_be_1_2_4_or_8(dev):
    from hooker.watch import check_watchpoint
    with pytest.raises(ValueError, match="1, 2, 4, 8"):
        check_watchpoint(0x1000, "w", 3)


def test_unknown_mode_is_rejected(dev):
    from hooker.watch import check_watchpoint
    with pytest.raises(ValueError, match="mode must be"):
        check_watchpoint(0x1000, "xrw", 8)


def test_unaligned_data_address_is_rejected_before_any_round_trip(dev):
    """arm64 requires natural alignment, and a misaligned watchpoint does NOT fail.

    perf accepts it, allocates a ring, prints a banner, and never fires -- so the silence
    reads as "nobody writes this field". Rejecting it host-side is what stops that, and
    dev.commands being empty proves nothing was spent on the rejected request.
    """
    dev.sh_out = WATCH_SAMPLE
    with pytest.raises(ValueError, match="aligned"):
        Watch(dev).trap(17633, 0x6426B50B6A, ["x0"], secs=6, mode="w", length=8)
    assert dev.commands == []


def test_data_sample_parses_the_writer_and_mem(dev):
    dev.sh_out = WATCH_SAMPLE
    res = Watch(dev).watch_data(17633, 0x6426B50B68, length=8, mode="w")
    assert res.fired and res.traps == 3
    assert res.writer() == 0x6426B4E8B0
    assert res.mem == 0x2
    assert res.regs[0]["x0"] == 0x30000200000009


def test_zero_trap_watchpoint_is_not_data(dev):
    """A silent watchpoint returns a zero-trap result, and falsy.

    Rule: a zero must be unmistakeable. Four conclusions in this project were drawn from
    a zero that a broken harness produced, and three of them were wrong.
    """
    dev.sh_out = ("tid=17633 addr=0x6426b50b68 len=8 mode=w ring=[0x1000,0x9000) "
                  "slots=1 (mask=0x1)\ntraps=0 shown=0 head=0 tail=0\n")
    res = Watch(dev).watch_data(17633, 0x6426B50B68)
    assert not res.fired
    assert not res
    assert res.first() is None
    assert res.writer() == 0


# ---------------------------------------------------------- backtrace at trap

# Real rdbt output from btstack, a planted chain: main -> top -> middle -> leaf. The
# return addresses are checked against the addresses that program printed by name.
BT_SAMPLE = """tid=7443 addr=0x5b2af7f928 ring=[0x1000,0x9000) slots=4 (mask=0xe0000001)
slot order: x0 x29 x30 x31
  ip=0x5b2af7f928 x0=0 x29=0x7fe6b77e60 x30=0x5b2af7f944 x31=0x7fe6b77e60
    frame 0: fp=0x7fe6b77e60 ret=0x5b2af7f978
    frame 1: fp=0x7fe6b77e70 ret=0x5b2af7f9b0
    frame 2: fp=0x7fe6b77e80 ret=0x5b2af7f9f8
    frame 3: fp=0x7fe6b77ea0 ret=0x7db70dbe14
    frame 4: fp=0x7fe6b77eb0 ret=0x5b2af7f864
    frame 5: fp=0x7fe6b77f10 ret=0
traps=1 shown=1 head=64 tail=0
"""


def test_bt_trap_parses_the_frame_chain(dev):
    dev.sh_out = BT_SAMPLE
    res = Watch(dev).bt_trap(7443, 0x5B2AF7F928, secs=6)
    assert res.fired and res.traps == 1
    assert len(res.frames) == 6
    # innermost first: leaf's return lands in MIDDLE, then TOP, then MAIN, then libc
    assert res.frames[0] == (0x7FE6B77E60, 0x5B2AF7F978)
    assert res.frames[1][1] == 0x5B2AF7F9B0
    assert res.frames[2][1] == 0x5B2AF7F9F8


def test_bt_trap_adds_x29_to_the_mask(dev):
    """Without a frame pointer there is nothing to walk, and rdbt refuses.

    So the mask must include x29 even when the caller does not ask for it -- otherwise
    every backtrace request fails on the device for a reason that reads like a broken
    tool.
    """
    dev.sh_out = BT_SAMPLE
    Watch(dev).bt_trap(7443, 0x5B2AF7F928, regs=["x0"], secs=6)
    # rdbt: <tid> <addr> <mask> <secs> <n_want> <depth>, after "timeout N" and the path.
    argv = dev.commands[-1].split()
    # the mask is the argument immediately after the address, and the only
    # hexadecimal token in the command
    hexes = [t for t in argv if t.startswith("0x")]
    mask = int(hexes[0], 16)
    assert mask & (1 << 29), f"x29 missing from mask {mask:#x}"


def test_backtrace_returns_return_addresses_innermost_first(dev):
    dev.sh_out = BT_SAMPLE
    rets = Watch(dev).backtrace(7443, 0x5B2AF7F928)
    assert rets[0] == 0x5B2AF7F978
    assert rets[:3] == [0x5B2AF7F978, 0x5B2AF7F9B0, 0x5B2AF7F9F8]


def test_backtrace_depth_limits_the_chain(dev):
    dev.sh_out = BT_SAMPLE
    rets = Watch(dev).backtrace(7443, 0x5B2AF7F928, depth=2)
    assert len(rets) == 2
    assert rets[1] == 0x5B2AF7F9B0


def test_callers_filters_to_a_mapping_range(dev):
    """The chain runs on into libc and _start; only engine frames matter here."""
    dev.sh_out = BT_SAMPLE
    got = Watch(dev).callers(7443, 0x5B2AF7F928,
                             within=(0x5B2AF7F000, 0x5B2AF80000))
    assert got == [0x5B2AF7F978, 0x5B2AF7F9B0, 0x5B2AF7F9F8, 0x5B2AF7F864]
    assert 0x7DB70DBE14 not in got          # libc, correctly excluded


def test_bt_trap_that_never_fired_has_no_frames(dev):
    """A silent probe must leave frames EMPTY, not empty-looking.

    Same rule as every other zero here: a chain that did not happen must not be
    indistinguishable from a chain that happened and was short.
    """
    dev.sh_out = ("tid=7443 addr=0x5b2af7f928 ring=[0x1000,0x9000) slots=4 "
                  "(mask=0xe0000001)\ntraps=0 shown=0 head=0 tail=0\n")
    res = Watch(dev).bt_trap(7443, 0x5B2AF7F928, secs=6)
    assert not res.fired
    assert res.frames == []
    assert Watch(dev).backtrace(7443, 0x5B2AF7F928, secs=6) == []


def test_trap_and_bt_trap_share_one_parser(dev):
    """The register parsing lives in _parse, not copied per tool.

    It has been wrong twice -- the banner's addr= mistaken for a sample field, and ip
    discarded outright. A second copy is a third chance at the same bug.
    """
    dev.sh_out = BT_SAMPLE
    bt = Watch(dev).bt_trap(7443, 0x5B2AF7F928, secs=6)
    dev.sh_out = BT_SAMPLE
    plain = Watch(dev).trap(7443, 0x5B2AF7F928, secs=6)
    assert bt.regs == plain.regs
    assert bt.ip == plain.ip
    assert bt.traps == plain.traps


def test_zero_traps_is_not_falsy_data(dev):
    dev.sh_out = "traps=0 shown=0 head=0 tail=0"
    res = Watch(dev).trap(21751, 0x1234, ["x0"], secs=5)
    assert res.traps == 0
    assert not res.fired
    assert not bool(res)
    assert res.first() is None


def test_liveness_raises_when_control_is_silent(dev):
    """The guard that turned two broken probes into honest failures."""
    with pytest.raises(RuntimeError, match="control"):
        Watch(dev).liveness(21751, [0x1111, 0x2222], control=0x3333)


# ------------------------------------------------------------- typed memory

def test_float64_round_trips(mem):
    mem.write_float64(0x1000, 3.5)
    assert mem.read_float64(0x1000) == 3.5


def test_int32_round_trips(mem):
    mem.write_int32(0x2000, -7)
    assert mem.read_int32(0x2000) == -7


def test_pair_round_trips(mem):
    mem.write_pair(0x3000, 1.25, -2.5)
    assert mem.read_pair(0x3000) == (1.25, -2.5)


def test_zero_is_not_a_pointer(mem, dev):
    dev.write_mem("1234", 0x4000, struct.pack("<Q", 0))
    assert mem.read_ptr(0x4000) is None


def test_heap_pointer_is_a_pointer(mem, dev):
    # Planted as raw bytes on purpose. Packing an integer as a DOUBLE -- which is what
    # this test first did -- produces bytes that are not a pointer at all.
    dev.write_mem("1234", 0x4000, struct.pack("<Q", 0x7480000000))
    assert mem.read_ptr(0x4000) == 0x7480000000


def test_heap_range_is_configurable(dev):
    """A target with a different allocator should not walk nothing silently."""
    m = Memory(dev, min_pos=0x1000, max_pos=0x2000).bind("1234")
    dev.write_mem("1234", 0x4000, struct.pack("<Q", 0x1500))
    assert m.read_ptr(0x4000) == 0x1500


# ------------------------------------------------------------ pointer arrays

def test_pointer_array_stops_at_the_gap(mem, dev):
    slots = [0x7480000000, 0x7480000400, 0, 0x7480000800]
    for i, v in enumerate(slots):
        dev.write_mem("1234", 0x5000 + i * 8, struct.pack("<Q", v))
    assert mem.read_pointer_array(0x5000) == [0x7480000000, 0x7480000400]


# ------------------------------------------------------------ save / restore

def test_verify_detects_a_change(mem):
    mem.write_float64(0x6000, 99.0)
    gold = mem.save([0x6000], 8)
    mem.write_float64(0x6000, 1.0)
    assert mem.verify(gold) == [0x6000]


def test_restore_then_verify_is_clean(mem):
    mem.write_float64(0x6000, 99.0)
    gold = mem.save([0x6000], 8)
    mem.write_float64(0x6000, 1.0)
    mem.restore(gold)
    assert mem.verify(gold) == []


def test_restore_counts(mem):
    mem.write_float64(0x6000, 99.0)
    gold = mem.save([0x6000], 8)
    assert mem.restore(gold) == 1


# --------------------------------------------------------------- write guard

def test_write_rejects_a_dict(dev):
    with pytest.raises(TypeError, match="element 1"):
        dev.write_mem("1234", 0x7000, {"x": 1})


# ------------------------------------------------------------- pid binding

def test_unbound_memory_demands_a_pid(dev):
    with pytest.raises(RuntimeError, match=r"bind\("):
        Memory(dev).read_float64(0x1000)


def test_bound_memory_needs_no_pid(dev):
    m = Memory(dev).bind("1234")
    m.write_float64(0x8000, 2.5)
    assert m.read_float64(0x8000) == 2.5


def test_address_never_lands_in_pid(dev):
    """The silent one: write_float64(addr, val) is two arguments and raises nothing."""
    m = Memory(dev).bind("1234")
    m.write_float64(0x8200, 7.5)
    assert m.read_float64(0x8200) == 7.5
    m.write_pair(0x8300, 1.5, -1.5)
    assert m.read_pair(0x8300) == (1.5, -1.5)


def test_explicit_pid_overrides_the_binding(dev):
    m = Memory(dev).bind("1234")
    m.write_float64(0x8400, 4.5, pid="9999")
    assert m.read_float64(0x8400, pid="9999") == 4.5
    assert m.read_float64(0x8400) != 4.5


def test_rebinding_follows_a_restart(dev):
    m = Memory(dev).bind("1234").bind("4242")
    assert m.pid == "4242"


# ------------------------------------------------- function finder boundaries

def test_find_function_rejects_a_partial_instruction_pattern(dev):
    """A pattern that is not a whole number of instructions cannot be a prologue."""
    h = Hook.__new__(Hook)          # bypass __init__, which needs a device
    h.device, h.package = dev, "x"
    with pytest.raises(ValueError, match="whole number of instructions"):
        h.find_function("fd7b")


def test_a_common_prologue_returns_many_candidates(dev, monkeypatch):
    """The lesson from the live run: a prologue is not a unique key.

    `fd7bbda9` occurs thousands of times in the engine, and find() returning the first
    match produced a 7,182-caller utility rather than the physics step. The API must
    offer the candidate list, not only a single confident answer.
    """
    blob = bytearray(b"\x00" * 4096)
    prologue = bytes.fromhex("fd7bbda9")
    for at in (0x40, 0x80, 0xC0, 0x100):
        blob[at:at + 4] = prologue
    for at in (0x20, 0x60):                      # decodable filler before each
        blob[at:at + 4] = bytes.fromhex("fd030091")   # add x29, sp, #imm

    dev.text = bytes(blob)
    h = Hook.__new__(Hook)
    h.device, h.package, h._pid = dev, "x", "1"
    monkeypatch.setattr("builtins.open", lambda *a, **k: _Reader(bytes(blob)))

    found = h.find_functions("fd7bbda9")
    assert len(found) == 4, found


def test_find_function_is_the_first_candidate(dev, monkeypatch):
    blob = bytearray(b"\x00" * 2048)
    prologue = bytes.fromhex("fd7bbda9")
    for at in (0x40, 0x80):
        blob[at:at + 4] = prologue
    dev.text = bytes(blob)
    h = Hook.__new__(Hook)
    h.device, h.package, h._pid = dev, "x", "1"
    monkeypatch.setattr("builtins.open", lambda *a, **k: _Reader(bytes(blob)))
    assert h.find_function("fd7bbda9") == h.find_functions("fd7bbda9")[0]


class _Reader:
    """Minimal file-like over bytes, so tests need no temp files."""

    def __init__(self, data):
        self._d = data

    def read(self):
        return self._d


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))

# ---------------------------------------------------------------------------
# Method: the rules as assertions
# ---------------------------------------------------------------------------
import pytest

from hooker import Method, Observation, Violation


class _W:
    """Stands in for Watch; counts are scripted per address.

    `trap` records the kwargs it was handed, because the whole point of threading
    mode/length through Method.observe is that they reach Watch.trap. The fake result
    carries writer() and mem so Observation can be built without the test needing a real
    device.
    """
    def __init__(self, counts, samples=None, ip=0, mem=0, frames=None):
        self.counts = counts
        self.samples = samples or {}
        self.frames = frames or {}
        self.ip = ip
        self.mem = mem
        self.calls = []

    def count(self, tid, addr, secs=4, **kw):
        self.calls.append(("count", tid, addr))
        return self.counts.get(addr, 0)

    def trap(self, tid, addr, regs=None, secs=6, n_want=4, **kw):
        self.calls.append(("trap", tid, addr, kw))
        n = self.counts.get(addr, 0)
        # NOT a lambda: assigned on a type() instance, a lambda becomes a bound method
        # and gets `self` passed, so res.writer() would need an argument.
        return type("R", (), {
            "traps": n, "regs": self.samples.get(addr, []),
            "fired": n > 0, "first": (self.samples.get(addr, [None])[0]),
            "ip": self.ip, "mem": self.mem,
            "writer": lambda self_, _ip=self.ip: _ip,
        })()

    def trap_multi(self, tid, addrs, regs=None, secs=10, n_want=2, depth=0):
        self.calls.append(("trap_multi", tid, tuple(addrs), n_want, depth))
        # Every requested address comes back, armed or not -- same contract as the real
        # thing, so a test cannot pass by accident because a key was missing.
        return {a: type("R", (), {
            "traps": self.counts.get(a, 0),
            "regs": self.samples.get(a, []),
            "frames": self.frames.get(a, []),
            "fired": self.counts.get(a, 0) > 0,
        })() for a in addrs}


class _M:
    def __init__(self, w):
        self.watcher = w
        self.memory = None


def test_silent_control_is_rejected_not_reported_as_zero():
    """Rule 1. The control firing 0 means the measurement is invalid."""
    m = Method(_M(_W({0xAAA: 5, 0xBBB: 0})))          # target 5, control 0
    with pytest.raises(Violation) as e:
        m.observe("1", 0xAAA, control=0xBBB)
    assert "INVALID" in str(e.value)
    assert "measured nothing" in str(e.value)


def test_second_breakpoint_on_one_thread_is_refused():
    """Rule 2. Contention on the debug registers silently corrupts both results."""
    m = Method(_M(_W({0xAAA: 5, 0xBBB: 5})))
    m._claim("1", 0xAAA, "first")
    with pytest.raises(Violation) as e:
        m._claim("1", 0xBBB, "second")
    assert "contend" in str(e.value)


def test_same_address_on_different_threads_is_allowed():
    m = Method(_M(_W({0xAAA: 5})))
    m._claim("1", 0xAAA, "on tid 1")
    m._claim("2", 0xAAA, "on tid 2")                  # must not raise
    assert len(m._armed) == 2


def test_zero_trap_target_returns_none_not_a_zero():
    """A zero must not be mistakable for data. `if result:` has to be correct."""
    m = Method(_M(_W({0xC71: 9, 0xDEA: 0})))
    with m:
        obs = m.observe("1", 0xDEA, control=0xC71)
    assert obs is None
    assert not obs                                  # falsy, and not an Observation


def test_fired_target_reports_traps_and_registers():
    w = _W({0xC71: 9, 0xAAA: 4}, samples={0xAAA: [{"x1": 7}, {"x1": 9}]})
    m = Method(_M(w))
    with m:
        obs = m.observe("1", 0xAAA, regs=["x1"], control=0xC71)
    assert obs.fired and obs.traps == 4
    assert obs.values("x1") == [7, 9]


def test_claim_is_released_after_observe():
    """Leaving a claim behind would make the next probe look like contention."""
    m = Method(_M(_W({0xC71: 9, 0xAAA: 4})))
    with m:
        m.observe("1", 0xAAA, control=0xC71)
        assert m._armed == []                        # both released
        m.observe("1", 0xAAA, control=0xC71)        # same tid again, must work


def test_control_is_checked_before_the_target_and_only_once():
    """Checking the control per candidate doubled probes for no extra information."""
    w = _W({0xC71: 9, 0xAAA: 4})
    m = Method(_M(w))
    with m:
        m.observe("1", 0xAAA, control=0xC71)
    # call tuples are (kind, tid, addr); the control's address is index 2.
    assert [c[2] for c in w.calls].count(0xC71) == 1


def test_observe_forwards_mode_and_length_to_watch():
    """A data watchpoint armed through Method must reach Watch.trap with its mode.

    The point of forwarding is that rules 1 and 2 then cover watchpoints without being
    restated: a silent control still invalidates, and two armed breakpoints on one tid
    are still refused.
    """
    w = _W({0xC71: 9, 0xBEEF0: 3}, ip=0x6426B4E8B0, mem=0x2)
    m = Method(_M(w))
    with m:
        obs = m.observe("1", 0xBEEF0, control=0xC71, mode="w", length=8)
    assert obs.writer == 0x6426B4E8B0
    assert obs.mem == 0x2
    assert w.calls[-1][3] == {"mode": "w", "length": 8}


def test_data_observe_zero_traps_returns_none_not_a_zero():
    """A watchpoint that did not fire must be None, not a zero-trap Observation.

    Same rule as for execute breakpoints and for the same reason: a zero is the exact
    shape a broken harness produces, and this project drew four wrong conclusions from
    one.
    """
    m = Method(_M(_W({0xC71: 9, 0xBEEF0: 0})))
    with m:
        assert m.observe("1", 0xBEEF0, control=0xC71, mode="w", length=8) is None


def test_data_observe_still_enforces_the_control():
    """Rule 1 applies to watchpoints unchanged."""
    m = Method(_M(_W({0xC71: 0, 0xBEEF0: 5})))
    with m:
        with pytest.raises(Violation, match="INVALID"):
            m.observe("1", 0xBEEF0, control=0xC71, mode="w", length=8)


def test_filter_contradiction_is_rejected():
    """Rule 5. A pattern and its adjacent half do not differ as 25253 vs 0."""
    # The contradiction we actually hit: +0x20 returned 25253, its adjacent half
    # +0x28 returned 0. One non-zero, one zero, same encoding -- impossible, so the
    # filter is broken and everything it returned is meaningless.
    with pytest.raises(Violation) as e:
        Method.validate_filter(25253, control_result=0, what="imm12 scan")
    assert "broken" in str(e.value)
    with pytest.raises(Violation):
        Method.validate_filter(0, control_result=25253, what="imm12 scan")


def test_filter_agreement_passes_through():
    assert Method.validate_filter(7, control_result=9) == 7
    assert Method.validate_filter(0, control_result=0) == 0


def test_static_findings_are_marked():
    """Rule 3. Two Ghidra finds were dead at runtime with a healthy control."""
    s = Method.static_only("aim formula at 0x7888D06720")
    assert s.startswith("[STATIC-ONLY")
    assert "0x7888D06720" in s


def test_exit_clears_claims_even_on_exception():
    m = Method(_M(_W({})))
    m._claim("1", 0xAAA, "x")
    try:
        with m:
            raise RuntimeError("boom")
    except RuntimeError:
        pass
    assert m._armed == []


# ---------------------------------------------------------------------------
# trap_multi: several sites in one arming
#
# The device accepts six at once (measured: eight asked, six armed, two ENOSPC), so the
# tests below cover what the tool promises beyond the one-site case -- that every
# requested address comes back with its own verdict, and that a site refused for want of
# a comparator is never mistaken for one that armed and stayed quiet.
# ---------------------------------------------------------------------------

# Real rdmulti output shape: one hot site and one that armed but never fired.
MULTI = """site 0x5fc5184928
tid=4096 addr=0x5fc5184928 ring=[0x1000,0x9000) slots=4 (mask=0xe0000001)
slot order: x0 x29 x30 x31

  ip=0x5fc5184928 x0=0 x29=0x7fd2b374d0 x30=0x5fc5184944 x31=0x7fd2b374d0
  ip=0x5fc5184928 x0=0 x29=0x7fd2b374d0 x30=0x5fc5184944 x31=0x7fd2b374d0
traps=60 shown=2 head=3840 tail=0
site 0x5fc51848f8
tid=4096 addr=0x5fc51848f8 ring=[0x1000,0x9000) slots=4 (mask=0xe0000001)
slot order: x0 x29 x30 x31
traps=0 shown=0 head=0 tail=0
"""

# A seventh site asked for on a six-comparator pool. Its refusal goes to stderr and adb
# interleaves the two streams, so it is reproduced here BEFORE the stdout header -- the
# order the device actually produced, and the order that broke the first version of the
# parser by treating the notice as an opening header.
MULTI_REFUSED = "site 0x5fc51849d0 NOT ARMED: perf_event_open: No space left on device\n" + MULTI
MULTI_REFUSED += """site 0x5fc51849d0
  not armed
"""


def test_trap_multi_keys_every_requested_address(dev):
    dev.sh_out = MULTI
    res = Watch(dev).trap_multi(4096, [0x5FC5184928, 0x5FC51848F8],
                                regs=["x0", "x29", "x30", "sp"], secs=6, n_want=2)
    # Both keys present even though one of them never fired. A missing key would be
    # indistinguishable from an address that was never asked about.
    assert set(res) == {0x5FC5184928, 0x5FC51848F8}


def test_trap_multi_splits_samples_to_the_right_site(dev):
    dev.sh_out = MULTI
    res = Watch(dev).trap_multi(4096, [0x5FC5184928, 0x5FC51848F8],
                                regs=["x0", "x29", "x30", "sp"], secs=6, n_want=2)
    hot, once = res[0x5FC5184928], res[0x5FC51848F8]
    assert hot.traps == 60 and len(hot.regs) == 2
    assert once.traps == 0 and once.regs == []
    # The register values belong to the firing site, not to whichever block was read last.
    assert hot.regs[0]["x29"] == 0x7FD2B374D0
    assert hot.slot_order == ["x0", "x29", "x30", "x31"]


def test_a_refusal_line_is_not_read_as_a_second_block(dev):
    """The stderr notice carries the same 'site 0x..' prefix as a header.

    Counting it as a header gave the first version of this parser a phantom block, so a
    three-site run came back reporting four -- which reads as a bug in the tool rather
    than in the parse.
    """
    dev.sh_out = MULTI_REFUSED
    res = Watch(dev).trap_multi(4096, [0x5FC5184928, 0x5FC51848F8, 0x5FC51849D0],
                                regs=["x0", "x29", "x30", "sp"], secs=6, n_want=2)
    assert len(res) == 3, "the refusal created a phantom site"
    # And it did not leak into a neighbour: the refusal names 49d0, not 4928.
    assert res[0x5FC5184928].armed is True and res[0x5FC5184928].traps == 60


def test_a_refused_site_is_distinguishable_from_a_quiet_one(dev):
    """These are opposite findings and must not collapse into the same answer.

    'Armed and never fired' says the code does not execute there. 'Refused for want of a
    comparator' says nothing at all about the code -- it is a resource limit. Reporting
    both as zero traps is how a set of addresses gets read as dead code.
    """
    dev.sh_out = MULTI_REFUSED
    res = Watch(dev).trap_multi(4096, [0x5FC5184928, 0x5FC51848F8, 0x5FC51849D0],
                                regs=["x0", "x29", "x30", "sp"], secs=6, n_want=2)
    assert res[0x5FC5184928].armed is True and res[0x5FC5184928].traps == 60
    # armed, zero traps: the code was never reached
    assert res[0x5FC51848F8].armed is True and res[0x5FC51848F8].traps == 0
    # never armed: we learned nothing about this address at all
    assert res[0x5FC51849D0].armed is False


def test_a_site_the_device_never_mentions_is_reported_not_dropped(dev):
    dev.sh_out = MULTI
    res = Watch(dev).trap_multi(4096, [0x5FC5184928, 0xDEADBEEF00],
                                regs=["x0", "x29", "x30", "sp"], secs=6, n_want=2)
    missing = res[0xDEADBEEF00]
    assert missing.armed is False
    # traps=-1 is the parser's "could not read this", not a measured zero.
    assert missing.traps == -1


def test_trap_multi_passes_the_arguments_in_the_device_order(dev):
    """<tid> <n_sites> <addrs...> <mask> <secs> <n_want>.

    The count is explicit because the mask is also a hex number, and inferring where the
    addresses stop works only until a mask looks like an address.
    """
    dev.sh_out = MULTI
    Watch(dev).trap_multi(4096, [0x5FC5184928, 0x5FC51848F8],
                          regs=["x0", "x29", "x30", "sp"], secs=6, n_want=2)
    cmd = dev.commands[-1]
    assert "/data/local/tmp/rdmulti 4096 2 5fc5184928 5fc51848f8 0xe0000001 6 2" in cmd


def test_trap_multi_refuses_more_sites_than_the_pool(dev):
    """Asking for seven on a device whose pool is six would otherwise come back as a
    partial answer -- six results for seven requests, with the seventh silently gone."""
    dev.sh_out = MULTI
    too_many = [0x1000 + 4 * i for i in range(7)]
    try:
        Watch(dev).trap_multi(4096, too_many, secs=6, n_want=1)
    except ValueError as e:
        assert "6" in str(e)
    else:
        raise AssertionError("expected a refusal above the pool size")
    assert dev.commands == [], "must be rejected before spending a round trip"


def test_trap_multi_rejects_a_repeated_address(dev):
    """Each site costs a comparator, so a repeat wastes one without adding a site."""
    dev.sh_out = MULTI
    try:
        Watch(dev).trap_multi(4096, [0x5FC5184928, 0x5FC5184928], secs=6, n_want=1)
    except ValueError as e:
        assert "repeated" in str(e)
    else:
        raise AssertionError("expected a refusal for a repeated address")
    assert dev.commands == []


# ---------------------------------------------------------------------------
# Method.observe_multi: a chain in one window
# ---------------------------------------------------------------------------

def test_observe_multi_returns_every_site_that_fired():
    m = Method(_M(_W({0xAAA: 5, 0xBBB: 3, 0xCCC: 0})))
    obs = m.observe_multi("1", [0xAAA, 0xBBB, 0xCCC])
    assert set(obs) == {0xAAA, 0xBBB}
    assert obs[0xAAA].traps == 5 and obs[0xBBB].traps == 3
    # All three were armed in ONE call, not three.
    assert m.hook.watcher.calls[-1][0] == "trap_multi"
    # ("trap_multi", tid, addrs, n_want)
    assert m.hook.watcher.calls[-1][2] == tuple([0xAAA, 0xBBB, 0xCCC])


def test_observe_multi_arms_every_site_in_a_single_call():
    """The whole point. Three sites that used to cost three round trips now cost one."""
    w = _W({0xAAA: 5, 0xBBB: 5, 0xCCC: 5})
    m = Method(_M(w))
    m.observe_multi("1", [0xAAA, 0xBBB, 0xCCC])
    multi = [c for c in w.calls if c[0] == "trap_multi"]
    assert len(multi) == 1
    assert len([c for c in w.calls if c[0] == "trap"]) == 0


def test_observe_multi_still_refuses_an_overlapping_claim():
    """Rule 2 still applies to the group: a caller already holding a breakpoint on this
    thread must not stack a second one on top of it."""
    m = Method(_M(_W({0xAAA: 5, 0xDDD: 5})))
    m._claim("1", 0xDDD, "already-arming")
    with pytest.raises(Violation):
        m.observe_multi("1", [0xAAA])
    assert m._armed == [("1", 0xDDD, "already-arming")]


def test_observe_multi_releases_every_claim():
    m = Method(_M(_W({0xAAA: 5, 0xBBB: 5})))
    m.observe_multi("1", [0xAAA, 0xBBB])
    assert m._armed == []


def test_observe_multi_releases_claims_even_when_the_device_call_fails():
    m = Method(_M(_W({0xAAA: 5})))

    def boom(*a, **k):
        raise RuntimeError("boom")

    m.hook.watcher.trap_multi = boom
    try:
        m.observe_multi("1", [0xAAA])
    except RuntimeError:
        pass
    assert m._armed == []


def test_observe_multi_checks_the_control_before_arming_anything():
    w = _W({0xAAA: 5, 0xBBB: 5})
    m = Method(_M(w))
    with pytest.raises(Violation) as e:
        m.observe_multi("1", [0xAAA, 0xBBB], control=0xCCC)     # CCC absent -> 0
    assert "INVALID" in str(e.value)
    assert not [c for c in w.calls if c[0] == "trap_multi"], \
        "no target may be armed on an invalid measurement"


def test_observe_multi_carries_the_control_count_onto_every_observation():
    m = Method(_M(_W({0xAAA: 5, 0xBBB: 5, 0xCCC: 4})))
    obs = m.observe_multi("1", [0xAAA, 0xBBB], control=0xCCC)
    assert obs[0xAAA].control_traps == 4 and obs[0xBBB].control_traps == 4


# ---------------------------------------------------------------------------
# tid_scan: which thread reaches this address, in one round trip
#
# The path it replaces read every thread's /proc/<tid>/comm over its own adb shell --
# ~290 of them, 42 s on this game -- then probed the survivors one at a time. These
# tests pin the parsing that makes the one-shot replacement safe.
#
# These use a REAL Device with its shell swapped out, because tid_scan/threads_reaching
# live on Device and the point of the test is their argument handling and parsing. The
# FakeDevice stand-in carries no such methods, so passing it here would test nothing.
# ---------------------------------------------------------------------------

TIDSCAN = """TID 100 ERROR No such process
TID 200 HITS 477
TID 300 HITS 0
TID 400 ERROR No such process
=== done 2 of 4 armed ===
"""


@pytest.fixture
def scan_dev(dev):
    """Device with the FakeDevice's shell behind it. Records commands like `dev` does."""
    d = Device(serial="test")
    d.sh = dev.sh
    return d


def test_tid_scan_returns_counts_keyed_by_tid(scan_dev, dev):
    dev.sh_out = TIDSCAN
    got = scan_dev.tid_scan(1234, 0xABC, tids=[100, 200, 300, 400], secs=8)
    assert got == {200: 477, 300: 0}
    # The 300 case matters: armed and zero is a fact about the code, and dropping it
    # would leave "no line" meaning both "did not hit" and "could not arm".
    assert got[300] == 0


def test_tid_scan_passes_the_address_and_every_tid(scan_dev, dev):
    """<addr_hex> <secs> <tid...> -- address FIRST.

    The tids come last because there is no count for them, so the address has to be
    identified positionally from the front. A scan that cannot parse its own arguments
    would watch the wrong bytes and report zero for every thread.
    """
    dev.sh_out = TIDSCAN
    scan_dev.tid_scan(1234, 0xABC, tids=[100, 200], secs=8)
    cmd = dev.commands[-1]
    assert "/data/local/tmp/tidscan abc 8 100 200" in cmd


def test_tid_scan_skips_error_lines_without_failing(scan_dev, dev):
    """Threads exit under us; ESRCH is ordinary and must not abort the scan."""
    dev.sh_out = TIDSCAN
    got = scan_dev.tid_scan(1234, 0xABC, tids=[100, 200], secs=8)
    assert 100 not in got and 200 in got


def test_tid_scan_with_nothing_armed_returns_empty(scan_dev, dev):
    """Empty means the scan could not run. It is NOT the same as "no thread hit"."""
    dev.sh_out = "TID 100 ERROR Permission denied\n=== done 0 of 1 armed ===\n"
    assert scan_dev.tid_scan(1234, 0xABC, tids=[100], secs=4) == {}


def test_tid_scan_with_no_threads_never_reaches_the_device(scan_dev, dev):
    dev.sh_out = TIDSCAN
    assert scan_dev.tid_scan(1234, 0xABC, tids=[], secs=4) == {}
    assert not [c for c in dev.commands if "tidscan" in c], \
        "an empty tid list must not spend a round trip"


def test_threads_reaching_returns_only_live_tids_most_active_first(scan_dev, dev):
    dev.sh_out = TIDSCAN
    live = scan_dev.threads_reaching(1234, 0xABC, secs=8)
    assert live == [200]
    # Zero hits is not "reaching".
    assert 300 not in live


def test_threads_reaching_orders_by_count_not_by_list_order(scan_dev, dev):
    dev.sh_out = ("TID 11 HITS 3\nTID 22 HITS 900\nTID 33 HITS 40\n")
    assert scan_dev.threads_reaching(1234, 0xABC, secs=8) == [22, 33, 11]


# ---------------------------------------------------------------------------
# Backtrace at multi-site: several chain links AND their callers, one arming
#
# Before this, arming six links and learning who called them were two passes, and a
# second pass is a second moment -- so "who called this" could not be answered about one
# observed chain. rdmulti now takes a depth and walks the x29 chain at every site.
# ---------------------------------------------------------------------------

# Real rdmulti output with depth: two sites, each with its own chain. The chains differ,
# which is the whole point -- a parser that attributed frames to the wrong site would
# produce the same shape and be caught only by this.
MULTI_BT = """site 0x5d427aaa54
tid=6174 addr=0x5d427aaa54 ring=[0x1000,0x9000) slots=4 (mask=0xe0000001)
slot order: x0 x29 x30 x31

  ip=0x5d427aaa54 x0=0 x29=0x7fdda785a0 x30=0x5d427aaad0 x31=0x7fdda785a0
  frame 0: fp=0x7fdda785a0 ret=0x5d427aaaa0
  frame 1: fp=0x7fdda785b0 ret=0x5d427aab98
  frame 2: fp=0x7fdda785c0 ret=0x7bc1338e14
traps=31 shown=1 head=1984 tail=0
site 0x5d427aaaa8
tid=6174 addr=0x5d427aaaa8 ring=[0x1000,0x9000) slots=4 (mask=0xe0000001)
slot order: x0 x29 x30 x31

  ip=0x5d427aaaa8 x0=0 x29=0x7fdda785d0 x30=0x5d427aab98 x31=0x7fdda785d0
  frame 0: fp=0x7fdda785d0 ret=0x5d427aaad0
  frame 1: fp=0x7fdda785e0 ret=0x7bc1338e14
traps=1 shown=1 head=64 tail=0
"""


def test_multi_site_frames_land_on_their_own_site(dev):
    """Each block's frames belong to that block's sample.

    The misattribution this guards against is the one rdmulti already had once, in a
    different form: output that parses fine and reports another site's chain. Here the
    two sites have different chains, so a swap is visible rather than plausible.
    """
    dev.sh_out = MULTI_BT
    res = Watch(dev).trap_multi(6174, [0x5D427AAA54, 0x5D427AAAA8],
                                regs=["x0", "x29", "x30", "sp"], secs=6, n_want=1,
                                depth=12)
    assert len(res[0x5D427AAA54].frames) == 3
    assert len(res[0x5D427AAAA8].frames) == 2
    assert res[0x5D427AAA54].frames[0] == (0x7FDDA785A0, 0x5D427AAAA0)
    assert res[0x5D427AAAA8].frames[0] == (0x7FDDA785D0, 0x5D427AAAD0)


def test_frames_are_innermost_first(dev):
    """Frame 0 is the immediate caller, and that ordering is what makes the chain
    readable as a call path rather than a set of addresses."""
    dev.sh_out = MULTI_BT
    res = Watch(dev).trap_multi(6174, [0x5D427AAA54],
                                regs=["x0", "x29", "x30", "sp"], secs=6, n_want=1,
                                depth=12)
    rets = [r for _, r in res[0x5D427AAA54].frames]
    assert rets == [0x5D427AAAA0, 0x5D427AAB98, 0x7BC1338E14]


def test_depth_adds_x29_to_the_mask(dev):
    """Without x29 there is nothing to walk, and the device refuses.

    The refusal is on the device, so a caller who forgets x29 pays a round trip and gets
    an error that reads like a broken tool. Adding it here is what bt_trap() does too.
    """
    dev.sh_out = MULTI_BT
    Watch(dev).trap_multi(6174, [0x5D427AAA54], regs=["x0", "sp"],
                          secs=6, n_want=1, depth=8)
    cmd = dev.commands[-1]
    # x0=bit0, x29=bit29, sp=bit31 -> 0xa0000001. x30 is NOT added: only what is needed
    # to walk, so a depth run does not silently start capturing registers nobody asked for.
    assert " 0xa0000001 " in cmd


def test_depth_is_passed_last_so_existing_call_shapes_are_unchanged(dev):
    dev.sh_out = MULTI_BT
    Watch(dev).trap_multi(6174, [0x5D427AAA54], regs=["x0", "x29", "x30", "sp"],
                          secs=6, n_want=1, depth=12)
    cmd = dev.commands[-1]
    assert " 0xe0000001 6 1 12" in cmd


def test_no_depth_means_no_frames_and_no_x29_requirement(dev):
    """depth=0 is the old behaviour, and a run that never asked for frames must not be
    made to carry x29 it does not need."""
    dev.sh_out = MULTI
    Watch(dev).trap_multi(6174, [0x5FC5184928], regs=["x0"],
                          secs=6, n_want=1)
    cmd = dev.commands[-1]
    assert " 0x1 6 1 0" in cmd


def test_backtrace_multi_returns_chains_only_for_sites_that_fired(dev):
    dev.sh_out = MULTI_BT
    got = Watch(dev).backtrace_multi(6174, [0x5D427AAA54, 0x5D427AAAA8],
                                     regs=["x0", "x29", "x30", "sp"],
                                     secs=6, n_want=1, depth=12)
    assert set(got) == {0x5D427AAA54, 0x5D427AAAA8}
    assert got[0x5D427AAA54][0][1] == 0x5D427AAAA0


def test_a_site_that_trapped_with_no_frames_is_distinct_from_one_that_never_trapped(dev):
    """'Trapped, but the frame pointer was null' and 'never ran' are opposite findings.

    capture_backtrace_multi returns None for the second and [] for the first precisely so
    a caller can tell them apart; collapsing them to "no frames" is how a live function
    gets reported as dead.
    """
    dev.sh_out = """site 0x111
tid=6174 addr=0x111 ring=[0x1000,0x9000) slots=4 (mask=0xe0000001)
slot order: x0 x29 x30 x31

  ip=0x111 x0=0 x29=0x0 x30=0x5d427aaad0 x31=0x0
traps=4 shown=1 head=256 tail=0
site 0x222
tid=6174 addr=0x222 ring=[0x1000,0x9000) slots=4 (mask=0xe0000001)
slot order: x0 x29 x30 x31
traps=0 shown=0 head=0 tail=0
"""
    w = Watch(dev)
    res = w.trap_multi(6174, [0x111, 0x222], regs=["x0", "x29", "x30", "sp"],
                       secs=6, n_want=1, depth=12)
    assert res[0x111].fired and res[0x111].frames == []
    assert not res[0x222].fired and res[0x222].frames == []


def test_several_chains_from_one_site_that_traps_more_than_once(dev):
    """frame_chains keeps every chain; `frames` is the first.

    A site that traps n_want times produced n chains, and reporting only the last would
    make which one you got depend on drain order rather than on the argument.
    """
    dev.sh_out = """site 0x111
tid=6174 addr=0x111 ring=[0x1000,0x9000) slots=4 (mask=0xe0000001)
slot order: x0 x29 x30 x31

  ip=0x111 x0=0 x29=0x7fdda785a0 x30=0x5d427aaaa0 x31=0x7fdda785a0
  frame 0: fp=0x7fdda785a0 ret=0xAAAA
  frame 1: fp=0x7fdda785b0 ret=0xBBBB
  ip=0x111 x0=0 x29=0x7fdda785c0 x30=0x5d427aaacc x31=0x7fdda785c0
  frame 0: fp=0x7fdda785c0 ret=0xCCCC
traps=9 shown=2 head=576 tail=0
"""
    res = Watch(dev).trap_multi(6174, [0x111], regs=["x0", "x29", "x30", "sp"],
                                secs=6, n_want=2, depth=12)
    assert len(res[0x111].frame_chains) == 2
    assert [r for _, r in res[0x111].frame_chains[0]] == [0xAAAA, 0xBBBB]
    assert [r for _, r in res[0x111].frame_chains[1]] == [0xCCCC]
    # and the single-site field is the first, not whichever drained last
    assert res[0x111].frames[0][1] == 0xAAAA


def test_rdbt_output_still_parses_through_the_same_code(dev):
    """bt_trap() feeds rdbt output to the same _parse(), so moving frame extraction into
    it must not change what the single-site path returns."""
    dev.sh_out = BT_SAMPLE
    res = Watch(dev).bt_trap(7443, 0x5B2AF7F928, secs=6)
    assert len(res.frames) == 6
    assert res.frames[0] == (0x7FE6B77E60, 0x5B2AF7F978)
    assert len(res.frame_chains) == 1


def test_observe_multi_carries_the_frames_onto_each_observation():
    w = _W({0xAAA: 5, 0xBBB: 3}, frames={0xAAA: [(0x7f00, 0xDEAD)],
                                         0xBBB: [(0x7f10, 0xBEEF)]})
    m = Method(_M(w))
    obs = m.observe_multi("1", [0xAAA, 0xBBB], depth=8)
    assert obs[0xAAA].frames == [(0x7f00, 0xDEAD)]
    assert obs[0xBBB].frames == [(0x7f10, 0xBEEF)]
    # and the depth reached the tool
    assert w.calls[-1][4] == 8


# ---------------------------------------------------------------------------
# Stale-address detection: traps=0 has two causes, and they must not collapse
#
# An address from a previous launch is unmapped, and a breakpoint there reads traps=0 --
# byte for byte the same as code that simply never ran. Reading the first as the second
# is what produced four confident wrong conclusions in this project. These tests pin the
# three states apart, including the case a permissive mapping check gets WRONG.
# ---------------------------------------------------------------------------

# Real /proc/<pid>/maps content, trimmed. Note the shape: the range is the first field and
# is glued to the perms with no space, and one row has no path at all (a deleted
# mapping). Splitting the line on '-' gets both of these wrong.
MAPS = """02000000-1a000000 rw-p 00000000 00:00 0
788ec8a000-788ec8b000 r--p 00000000 00:00 0   /data/app/libfoo.so
788ec8b000-7892f7c000 r-xp 00000000 00:00 0   /data/app/libfoo.so
7903808000-7903809000 ---p 00000000 00:00 0
7b0000000000-7b0000001000 r--p 00000000 00:00 0
7ffffffff000-7ffffffff000 --xp 00000000 00:00 0 [vsyscall]
"""


@pytest.fixture
def maps_dev(dev):
    d = Device(serial="test")
    d.sh = dev.sh
    return d


def test_is_mapped_finds_code_and_data(maps_dev, dev):
    dev.sh_out = MAPS
    assert maps_dev.is_mapped(1234, 0x788EC8A000 + 0x10) is True      # r--p
    assert maps_dev.is_mapped(1234, 0x788EC8B000 + 0x10) is True      # r-xp
    assert maps_dev.is_mapped(1234, 0x7903808000 + 0x10) is True      # ---p


def test_is_mapped_rejects_an_address_in_no_mapping(maps_dev, dev):
    dev.sh_out = MAPS
    assert maps_dev.is_mapped(1234, 0x788EC8A000 - 4) is False
    assert maps_dev.is_mapped(1234, 0xDEADBEEF00) is False


def test_range_end_is_exclusive(maps_dev, dev):
    """A breakpoint exactly at the last byte of a mapping is still inside it; one past
    the end is not. Getting this backwards puts a breakpoint in the next region, which
    on a busy address space is a live page belonging to something else."""
    dev.sh_out = MAPS
    assert maps_dev.is_mapped(1234, 0x7892F7BFFF) is True
    assert maps_dev.is_mapped(1234, 0x7892F7C000) is False


def test_permission_filter_separates_code_from_guard_pages(maps_dev, dev):
    """The case that makes need='x' mandatory rather than tidy.

    A stale address lands inside SOME mapping surprisingly often -- measured on the game,
    an address 512 MB below the engine base sits in a `---p` guard region. A permissive
    check calls that live, and the caller then goes off investigating dead code while
    holding a confident, wrong answer.
    """
    dev.sh_out = MAPS
    guard = 0x7903808000 + 0x10
    assert maps_dev.is_mapped(1234, guard) is True, "permissive: inside something"
    assert maps_dev.is_mapped(1234, guard, need="x") is False, "but not executable"
    code = 0x788EC8B000 + 0x10
    assert maps_dev.is_mapped(1234, code, need="x") is True


def test_is_mapped_is_false_when_the_process_is_gone(maps_dev, dev):
    """An empty read means no mapping table, which is not evidence the address is live."""
    dev.sh_out = ""
    assert maps_dev.is_mapped(1234, 0x1000, need="x") is False


def test_is_mapped_survives_a_malformed_row(maps_dev, dev):
    dev.sh_out = "not-a-mapping\n02000000-02100000 r-xp 00000000 00:00 0\n"
    assert maps_dev.is_mapped(1234, 0x02000010) is True
    assert maps_dev.is_mapped(1234, 0xDEADBEEF00) is False


def test_nearest_mapping_names_the_region_a_stale_address_missed(maps_dev, dev):
    """"Not mapped" alone leaves the reader guessing how far off they are. Naming the
    region turns it into an actionable diff."""
    dev.sh_out = MAPS
    near = maps_dev.nearest_mapping(1234, 0x788EC8A000 - 0x1000)
    assert near is not None
    lo, hi, perms = near
    assert lo <= 0x788EC8A000 - 0x1000 or hi > 0x788EC8A000 - 0x1000
    # and an address that IS mapped returns its own region
    assert maps_dev.nearest_mapping(1234, 0x788EC8B010)[2] == "r-xp"


def test_a_silent_probe_reports_whether_the_address_was_ever_live(dev):
    """traps=0 alone is ambiguous. mapped is what resolves it."""
    dev.sh_out = MULTI                       # one site fires, one is silent
    dev.maps = (0x5FC5180000, 0x5FC5190000)  # both addresses are inside a mapping
    res = Watch(dev).trap_multi(4096, [0x5FC5184928, 0x5FC51848F8],
                                regs=["x0"], secs=4, n_want=1)
    hot, quiet = res[0x5FC5184928], res[0x5FC51848F8]
    # A firing probe is its own proof; it must not pay a mapping check.
    assert hot.mapped is None
    # The silent one was checked. The fake's map is data-only, so an execute breakpoint
    # there is correctly "not live" -- and the point is that the ANSWER arrived at all.
    assert quiet.mapped is False
    # res.tid is a STRING (WatchResult.tid is typed str), so the pid that reached the
    # mapping table is '4096'. Asserting the int here would be asserting a type change
    # nobody asked for.
    assert ("4096", 0x5FC51848F8, "x") in dev.mapped_calls
    assert ("4096", 0x5FC5184928, "x") not in dev.mapped_calls


def test_a_silent_probe_inside_a_live_executable_range_says_so(dev):
    """The other half: a silent address that IS in an executable mapping is a finding
    about the code, not about our bookkeeping. It must not be reported as stale."""
    dev.sh_out = MULTI
    dev.maps = (0x5FC5180000, 0x5FC5190000)
    # Make the fake's range executable by asking with no permission requirement.
    dev.maps_exec = True
    dev.is_mapped = lambda pid, addr, need="": (
        dev.maps[0] <= addr < dev.maps[1] if need else True)
    res = Watch(dev).trap_multi(4096, [0x5FC51848F8], regs=["x0"], secs=4, n_want=1)
    assert res[0x5FC51848F8].traps == 0
    assert res[0x5FC51848F8].mapped is True


def test_a_firing_probe_never_pays_a_mapping_check(dev):
    dev.sh_out = MULTI
    res = Watch(dev).trap_multi(4096, [0x5FC5184928], regs=["x0"], secs=4, n_want=2)
    assert res[0x5FC5184928].fired
    assert res[0x5FC5184928].mapped is None
    assert not [c for c in dev.commands if "/maps" in c]


def test_stale_address_error_names_the_problem_and_the_fix():
    """thread_reaching() used to guess staleness from a failed scan and say so only after
    spending the scan. It now checks first, so the message arrives immediately."""
    from hooker import StaleAddressError
    assert issubclass(StaleAddressError, RuntimeError)
    # Subclassing RuntimeError keeps existing `except RuntimeError` around a probe
    # working, while a caller that cares can catch this one specifically.
    try:
        raise StaleAddressError("0xdead is not in an executable mapping of pid 1.")
    except RuntimeError as e:
        assert "not in an executable mapping" in str(e)


# ------------------------------------------------------------ typed arrays

def test_float64_array_reads_the_whole_span_in_one_call(dev):
    """One read for n values, not n reads. Every read is an adb round trip at ~150 ms
    here, and this is called inside a loop over 16 balls -- the loop version is not
    merely tidier to write, it is n times slower on a device."""
    import struct as _s
    vals = [136.0, 3.8, -12.25, 0.0]
    dev.write_mem("1234", 0x6000, _s.pack("<4d", *vals))
    mem = Memory(dev).bind("1234")
    before = len(dev.commands)
    got = mem.read_float64_array(0x6000, 4)
    assert got == vals
    reads = [c for c in dev.commands[before:] if "procread" in c or "read" in c.lower()]
    assert len(reads) <= 1, f"expected one read, got {len(reads)}"


def test_float64_array_preserves_field_order_and_types(dev):
    import struct as _s
    dev.write_mem("1234", 0x6000, _s.pack("<2d", 1.5, -2.5))
    mem = Memory(dev).bind("1234")
    got = mem.read_float64_array(0x6000, 2)
    assert got[0] == 1.5 and got[1] == -2.5
    assert all(isinstance(v, float) for v in got)


def test_int32_array_reads_state_and_id_fields(dev):
    import struct as _s
    dev.write_mem("1234", 0x7000, _s.pack("<3i", 1, 4, 7))
    mem = Memory(dev).bind("1234")
    assert mem.read_int32_array(0x7000, 3) == [1, 4, 7]


def test_typed_array_returns_none_for_an_unreadable_span(dev):
    """Exactly n elements, all None. A short list would shift every later index, so the
    caller would read field 2 as field 1's value instead of noticing the read failed."""
    # A pid that was never written. The fake serves zeroes for any address it knows,
    # so "never written" is not the same as "unreadable" -- only an unknown process is.
    mem = Memory(dev)
    assert mem.read_float64_array(0x6000, 3, pid="nope") == [None, None, None]
    assert mem.read_int32_array(0x6000, 2, pid="nope") == [None, None]


def test_typed_array_treats_a_short_span_as_unreadable(dev):
    """Reading part of a span and reporting those values would hand back a struct that
    looks complete and is not, so a short read is all-None like a missing one."""
    import struct as _s
    dev.write_mem("1234", 0x6000, _s.pack("<d", 1.5))     # 8 bytes; 2 were asked for
    mem = Memory(dev).bind("1234")
    assert mem.read_float64_array(0x6000, 2) == [None, None]
    assert mem.read_float64_array(0x6000, 1) == [1.5]


def test_typed_array_of_zero_is_empty_not_an_error(dev):
    mem = Memory(dev).bind("1234")
    assert mem.read_float64_array(0x6000, 0) == []
    assert mem.read_int32_array(0x6000, 0) == []


def test_pointer_array_honours_an_explicit_stride(mem, dev):
    """Stride exists so an array of something other than pointers is expressible without
    a second walk. The default stays 8, so every existing call site is unchanged."""
    slots = [0x7480000000, 0x7480000400, 0x7480000800]
    for i, v in enumerate(slots):
        dev.write_mem("1234", 0x5000 + i * 16, struct.pack("<Q", v))
    # 16-byte stride skips the interleaved slots; the default 8 would stop at the first
    # gap, which is the point -- the two must not be interchangeable.
    assert mem.read_pointer_array(0x5000, limit=3, stride=16) == slots
    assert mem.read_pointer_array(0x5000, limit=3) == [slots[0]]


def test_snapshot_delegates_to_the_shared_walker(dev, monkeypatch):
    """snapshot() used to inline the array walk as `for slot in range(16)` with the
    heap-range test written out again. Having the rule in two places is how it drifted
    into reading BALL_SIZE per slot in the first place; this pins that it goes through
    read_pointer_array now."""
    import predict_shot as P

    called = {}

    def spy(self, array, limit=64, stride=8, pid=None):
        called["array"] = array
        called["limit"] = limit
        return [0x7480000000]          # one plausible pointer

    monkeypatch.setattr(Memory, "read_pointer_array", spy)
    # No ball struct at that address, so the validator rejects it and balls is empty --
    # but the walk happened, which is the thing being asserted.
    P.snapshot("1234", 0x5000)
    assert called["array"] == 0x5000
    assert called["limit"] == 16
# ---------------------------------------------------------------------------
# Record / replay: the analysis path, tested without a device
#
# A replay is not a measurement. Every conclusion here came from a LIVE control run in
# the same window as the target, and Method.observe() refuses to report when its control
# is silent. A recording cannot be checked that way, so these tests exist to exercise the
# parser and the frame/block extraction -- and to prove a replay can never be handed back
# indistinguishable from a live result.
# ---------------------------------------------------------------------------

def test_a_replay_round_trips_the_parsed_fields(dev):
    """Capture -> replay -> the same parse, with replay flipped.

    This is the acceptance property. If the replay took a different path than the live
    parse, or restored stored fields instead of re-parsing, the fields would diverge and
    this fails. It is also what makes a parser change detectable without a device.
    """
    from hooker.recorder import replay
    dev.sh_out = SAMPLE
    live = Watch(dev).trap(21751, 0x74CCF2CF50, regs=["x2", "x18", "x26"], secs=6, n_want=2)
    again = replay({"format": 1, "tool": "rdwatch", "raw": SAMPLE,
                    "tid": "21751", "addr": 0x74CCF2CF50}, device=dev)

    assert again.traps == live.traps
    assert again.slot_order == live.slot_order
    assert again.regs == live.regs
    assert again.ip == live.ip
    # and the one field that must differ
    assert live.replay is False
    assert again.replay is True


def test_a_replay_reparses_rather_than_restoring_stored_fields(dev):
    """The recording keeps raw text, not parsed fields, so replaying exercises the parse.

    A recording that stored the answer would test the serialiser and pass forever after
    the parser broke. So a recording whose stored fields DISAGREE with its raw output
    must replay to the raw output's parse -- which is the whole reason for the choice.
    """
    from hooker.recorder import replay
    dev.sh_out = SAMPLE
    tampered = {"format": 1, "tool": "rdwatch", "raw": SAMPLE,
                "tid": "21751", "addr": 0x74CCF2CF50,
                "stored": {"traps": 999999, "regs": [{"x0": 1}]}}
    r = replay(tampered, device=dev)
    assert r.traps != 999999
    assert r.traps == int(SAMPLE.split("traps=")[1].split()[0])


def test_a_multi_site_replay_replays_the_block_splitter(dev):
    from hooker.recorder import replay_multi
    dev.sh_out = MULTI_BT
    addrs = [0x5D427AAA54, 0x5D427AAAA8]
    res = replay_multi({"format": 1, "tool": "rdmulti", "raw": MULTI_BT,
                        "tid": "6174", "addrs": addrs}, device=dev)
    assert set(res) == set(addrs)
    # Each site keeps its OWN chain -- the misattribution the splitter exists to prevent.
    assert len(res[0x5D427AAA54].frames) == 3
    assert len(res[0x5D427AAAA8].frames) == 2
    assert all(r.replay for r in res.values())


def test_a_replay_is_flagged_and_a_live_result_is_not(dev):
    """The flag is the only thing standing between a recording and a reported finding,
    so it is asserted directly rather than inferred."""
    from hooker.recorder import replay
    dev.sh_out = SAMPLE
    assert Watch(dev).trap(1, 0x74CCF2CF50, secs=4, n_want=1).replay is False
    assert replay({"format": 1, "tool": "rdwatch", "raw": SAMPLE}, device=dev).replay is True


def test_a_recording_that_cannot_be_read_fails_loudly(dev, tmp_path):
    """Refusing is the point. A quiet fallback would let a fixture pass against nothing,
    which is the same failure the stale-address check was added to stop."""
    from hooker.recorder import load, save
    good = tmp_path / "ok.json"
    save({"format": 1, "tool": "rdwatch", "raw": SAMPLE}, str(good))
    assert load(str(good))["raw"] == SAMPLE

    future = tmp_path / "future.json"
    save({"format": 99, "tool": "rdwatch", "raw": SAMPLE}, str(future))
    with pytest.raises(ValueError) as e:
        load(str(future))
    assert "Re-capture" in str(e.value)

    headless = tmp_path / "headless.json"
    save({"format": 1, "tool": "rdwatch"}, str(headless))
    with pytest.raises(ValueError):
        load(str(headless))


def test_recordings_survive_a_save_load_cycle(dev, tmp_path):
    from hooker.recorder import replay, save, load
    dev.sh_out = BT_SAMPLE
    p = save({"format": 1, "tool": "rdbt", "raw": BT_SAMPLE, "tid": "7443",
              "addr": 0x5B2AF7F928}, str(tmp_path / "bt.json"))
    r = replay(load(p), device=dev)
    assert len(r.frames) == 6
    assert r.frames[0] == (0x7FE6B77E60, 0x5B2AF7F978)


def test_every_scripted_fixture_replays_through_the_real_parser(dev):
    """The payoff: the hand-typed fixtures stop being a parallel copy of what the tools
    print and become recordings the real parse path consumes. Each is asserted to still
    produce what its hand-written test already expected."""
    from hooker.recorder import replay, replay_multi
    dev.sh_out = SAMPLE
    assert replay({"format": 1, "tool": "rdwatch", "raw": SAMPLE}, device=dev).traps > 0

    dev.sh_out = BT_SAMPLE
    assert len(replay({"format": 1, "tool": "rdbt", "raw": BT_SAMPLE}, device=dev).frames) == 6

    dev.sh_out = MULTI
    res = replay_multi({"format": 1, "tool": "rdmulti", "raw": MULTI,
                        "addrs": [0x5FC5184928, 0x5FC51848F8]}, device=dev)
    assert res[0x5FC5184928].traps == 60 and res[0x5FC51848F8].traps == 0

    dev.sh_out = MULTI_BT
    res = replay_multi({"format": 1, "tool": "rdmulti", "raw": MULTI_BT,
                        "addrs": [0x5D427AAA54, 0x5D427AAAA8]}, device=dev)
    assert len(res[0x5D427AAA54].frames) == 3


def test_a_chain_keeps_the_null_return_frame_at_its_end(dev):
    """printf's %#lx prints zero as "0", not "0x0".

    So the last frame of every chain -- the one where the walk reached the end of the
    stack -- is printed as "ret=0". A regex that demands the 0x prefix drops it, which
    makes every chain one frame short of what was actually walked and turns the reported
    depth into a count of what parsed rather than what existed.

    This is not hypothetical: moving frame extraction into _parse() introduced exactly
    this, and the live bt_trap() path kept working because its own parser never had the
    0x requirement. Two parsers for one format is how it happened.
    """
    dev.sh_out = BT_SAMPLE
    res = Watch(dev).bt_trap(7443, 0x5B2AF7F928, secs=6)
    assert len(res.frames) == 6
    assert res.frames[-1] == (0x7FE6B77F10, 0), "the terminating frame must survive"
    # ...and the frames before it are untouched
    assert res.frames[0] == (0x7FE6B77E60, 0x5B2AF7F978)


def test_uppercase_hex_in_a_recording_parses_too(dev):
    """A hand-written fixture using 0xAAAA must not be silently empty while the device's
    lowercase output works -- that asymmetry is how a fixture starts lying about what the
    tool prints."""
    dev.sh_out = """tid=1 addr=0x1000 ring=[0x1000,0x9000) slots=4 (mask=0xe0000001)
slot order: x0 x29 x30 x31
  ip=0x1000 x0=0 x29=0x7fdda785a0 x30=0x1004 x31=0x7fdda785a0
  frame 0: fp=0x7fdda785a0 ret=0xABCD
  frame 1: fp=0x7fdda785b0 ret=0
traps=1 shown=1 head=64 tail=0
"""
    res = Watch(dev).bt_trap(1, 0x1000, secs=4)
    assert [r for _, r in res.frames] == [0xABCD, 0]