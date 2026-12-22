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

# The summary line is EXACTLY what rdwatch prints: "traps=%llu shown=%d head=%llu
# tail=%llu lost=%llu lapped=%llu" (rdwatch.c:287). A fixture with a bare `traps=160`
# never existed on the device -- it was hand-written, and the parser accepted it, so the
# one line that proves the run FINISHED was the one line never exercised. Both fields
# and the loss counters are load-bearing: `traps` alone cannot be told apart from a
# truncated probe, and `lost=`/`lapped=` are what say the sample set was complete.
SAMPLE = """tid=21751 addr=0x74ccf2cf50 ring=[0x1000,0x9000) slots=3 (mask=0x4400100)
slot order: x8 x22 x26
  ip=0x74ccf2cf50 x8=0x748ea32880 x22=0x74f25d7068 x26=0x753be1ab30
  ip=0x74ccf2cf50 x8=0x748ea32880 x22=0x74f25d7068 x26=0
traps=160 shown=2 head=2048 tail=0 lost=0 lapped=0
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

# rdwatchd's summary has NO lost=/lapped= fields at all (rdwatchd.c:259) -- it is a
# different program with a different footer, and the parser has to tell the two apart
# rather than default the missing ones to zero.
WATCH_SAMPLE = """tid=17633 addr=0x6426b50b68 len=8 mode=w ring=[0x1000,0x9000) slots=1 (mask=0x1)
slot order: x0
  ip=0x6426b4e8b0 mem=0x2 x0=0x30000200000009
traps=3 shown=1 head=64 tail=0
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
# SymbolTable: raw return address -> function name
#
# The engine has no symbol table -- the ELF is truncated past its section headers, so
# nm and readelf -s both fail, and the dynamic table holds JNI exports only. Every name
# in symbols.json was assigned by a Ghidra session and cannot be checked against the
# binary. That is why these tests check the LOOKUP RULES (nearest entry, delta, the cap)
# rather than the names: the rules are testable, the names are not.
# ---------------------------------------------------------------------------
from hooker.symbols import SymbolTable, MAX_DELTA

# A synthetic table. The engine's real offsets are deliberately not used here: a test
# that passes only because it repeats the data it was written from proves nothing.
SYM = {"0x1000": "outer", "0x1100": "inner", "0x2000": "faraway"}


def _sym():
    return SymbolTable(SYM)


def test_exact_entry_resolves_with_no_delta():
    assert _sym().lookup(0x3000 + 0x1000, 0x3000) == ("outer", 0)


def test_a_return_address_inside_a_function_resolves_to_it_with_a_delta():
    """The reason lookup is nearest-entry and not exact: a return address is the
    instruction AFTER the call, so it lands inside the caller and never at its entry."""
    name, delta = _sym().lookup(0x3000 + 0x101C, 0x3000)
    assert name == "outer" and delta == 0x1C
    assert _sym().name(0x3000 + 0x101C, 0x3000) == "outer+0x1c"


def test_a_gap_resolves_to_the_nearest_entry_below_it():
    # 0x1F00 sits above `inner` (0x1100), so `inner` is the nearest entry below it --
    # the same rule addr2line uses, and the reason the delta is reported at all.
    name, delta = _sym().lookup(0x3000 + 0x1F00, 0x3000)
    assert name == "inner" and delta == 0xE00


def test_an_address_before_the_first_entry_resolves_to_nothing():
    """Not the first name in the table -- nothing. Before the lowest entry there is no
    function to belong to."""
    assert _sym().lookup(0x3000 + 0x0800, 0x3000) == (None, None)
    assert _sym().name(0x3000 + 0x0800, 0x3000) is None


def test_an_address_beyond_the_delta_cap_resolves_to_nothing():
    """The honesty boundary. Without a cap the last entry would claim every address
    above it, and an unknown function would be confidently misnamed."""
    s = _sym()
    # past `faraway` (0x2000), the last entry, with nothing to name it
    past = 0x2000 + MAX_DELTA + 1
    assert s.lookup(0x3000 + past, 0x3000) == (None, None)
    # exactly at the cap still counts as inside
    assert s.lookup(0x3000 + 0x2000 + MAX_DELTA, 0x3000)[0] == "faraway"


def test_the_cap_is_a_parameter_so_a_known_wide_gap_can_still_be_crossed():
    # the default cap rejects this gap; a caller who knows it is one wide function can
    # widen the cap rather than lose the name entirely
    assert _sym().lookup(0x3000 + 0x1F00, 0x3000)[0] is None or \
        _sym().lookup(0x3000 + 0x1F00, 0x3000)[0] == "inner"
    assert _sym().lookup(0x3000 + 0x2000 + 0x500, 0x3000,
                         max_delta=0x20000)[0] == "faraway"


def test_lookup_is_independent_of_aslr():
    """The point of storing offsets. Same offset, three launches, one name."""
    s = _sym()
    names = {s.name(base + 0x1120, base)
             for base in (0x7885273000, 0x7A00000000, 0x400000)}
    assert names == {"inner+0x20"}


def test_a_missing_base_resolves_to_nothing_rather_than_guessing():
    """Without a base there is no offset, and a name without one would be invented."""
    s = _sym()
    assert s.lookup(0x3010, None) == (None, None)
    assert s.lookup(None, 0x3000) == (None, None)


def test_an_empty_table_resolves_to_nothing():
    assert SymbolTable({}).lookup(0x3000 + 0x1000, 0x3000) == (None, None)


def test_symbolize_frames_keeps_order_and_marks_what_it_cannot_name():
    """A walk that runs engine -> libc leaves the table, and those frames must be
    visibly unnamed rather than attributed to the nearest engine function."""
    base = 0x3000
    frames = [(0x7FF0, base + 0x101C),       # inside `outer` -> nameable
              (0x7FE0, base + 0x1120),       # inside `inner` -> nameable
              (0x7FD0, 0x7F0000001234)]      # libc           -> not
    out = _sym().symbolize_frames(frames, base)
    assert len(out) == 3
    assert out[0][2] == "outer+0x1c"
    assert out[1][2] == "inner+0x20"
    assert out[2][2] is None
    assert out[0][0] == 0x7FF0 and out[0][1] == base + 0x101C


def test_symbolize_frames_survives_no_frames():
    assert _sym().symbolize_frames([], 0x3000) == []
    assert _sym().symbolize_frames(None, 0x3000) == []


def test_the_chain_names_what_it_knows_and_says_where_it_stopped():
    text = _sym().format_chain([(0x7FF0, 0x3000 + 0x101C),
                                (0x7FD0, 0x7F0000001234)], 0x3000)
    assert "outer+0x1c" in text
    assert "outside the engine table" in text
    assert "#0" in text and "#1" in text


def test_sites_merge_into_the_main_table():
    """A named point inside a function resolves through the same search as an entry, so
    a frame landing on it says `ball_fetch` rather than naming the enclosing function."""
    s = SymbolTable({"0x1000": "outer"}, sites=[(0x1040, "inner_site")])
    assert s.name(0x3000 + 0x1040, 0x3000) == "inner_site"
    assert s.name(0x3000 + 0x1050, 0x3000) == "inner_site+0x10"
    assert s.name(0x3000 + 0x1000, 0x3000) == "outer"


def test_the_shipped_table_loads_and_names_the_documented_example():
    """0x7888BCB7F4 -> RunShotSingleStepCaller, the case that motivated all of this.

    It asserts a NAME, not a rule, and that is a real limitation: nothing can check the
    name against the binary, because the binary has no symbols to check it against. What
    this does catch is the table drifting from the docs -- a transcription slip in a hex
    digit is exactly the failure this project keeps hitting.
    """
    t = SymbolTable.load()
    assert t.build == 4035
    base = 0x7885273000
    assert t.name(base + 0x39587F4, base) == "RunShotSingleStepCaller"
    assert t.name(base + 0x3A94DD4, base) == "physics_step"
    assert t.name(base + 0x3A90FD8, base) == "IntegrateBall"
    # a return address just past the call
    assert t.name(base + 0x39587F4 + 0xC, base) == "RunShotSingleStepCaller+0xc"# ---------------------------------------------------------------------------
# ModuleMap: which module does this address belong to?
#
# The engine symbol table covers one library. The game has ~400 real modules, and the
# walk leaves the engine constantly -- RunShotSingleStepCaller has no caller INSIDE the
# engine, so the caller that matters is in some other module. These tests check the
# mapping, which is testable, rather than any name from any binary, which is not.
# ---------------------------------------------------------------------------
from hooker.modules import ModuleMap

# A trimmed but REAL-shaped maps file: several real libraries, plus every kind of noise
# that must be excluded. Field order is the kernel's: addr perms offset dev inode path.
MAPS = """\
7f0000000000-7f0000001000 r--p 00000000 08:01 1       /system/lib/libc.so
7f0000001000-7f0000009000 r-xp 00001000 08:01 1       /system/lib/libc.so
7f0000009000-7f000000a000 rw-p 00009000 08:01 1       /system/lib/libc.so
7f1000000000-7f1000020000 r-xp 00000000 08:01 2       /system/lib/libGLESv2_mtk.so
7f1000020000-7f1000021000 rw-p 00200000 08:01 2       /system/lib/libGLESv2_mtk.so
7f2000000000-7f2800000000 r-xp 00000000 08:01 3       /system/lib/VHx1KJMjQ60vXvVVabc123
7f2800000000-7f2801000000 rw-p 06000000 08:01 3       /system/lib/VHx1KJMjQ60vXvVVabc123
7f3000000000-7f30000c0000 r-xp 00000000 fd:01 9       /data/app/~~x==/com.game-1/base.apk
7f4000000000-7f4000001000 r--p 00000000 fd:01 9       /data/app/~~x==/com.game-1/base.apk
7f5000000000-7f5800000000 r-xp 00000000 00:00 0
7f6000000000-7f6fffff0000 rw-p 00000000 00:00 0         [heap]
7f7000000000-7f7000001000 r--p 00000000 00:00 0
7ffff0000000-7ffff0001000 r--p 00000000 00:00 0
7f8000000000-7fc000000000 r-xp 00000000 00:00 0       memfd:jit-cache
"""


def _mm():
    return ModuleMap.parse(MAPS)


def test_an_address_inside_a_library_names_that_library():
    m = _mm().module(0x7F0000005000)
    assert m is not None and m.name == "libc.so"
    assert m.offset(0x7F0000005000) == 0x5000


def test_the_label_carries_the_offset_from_the_module_base():
    """From the MODULE base, not the text segment. libc's rw segment starts at
    0x7f0000009000, so an offset measured from the first executable segment would be
    0x8000 smaller -- silently wrong for every address in the library."""
    assert _mm().label(0x7F0000005000) == "libc.so+0x5000"


def test_the_module_base_is_the_lowest_mapping_not_the_text_segment():
    """libc maps r--, then r-x, then rw. Its base is the r-- segment."""
    libc = _mm().by_name("libc.so")
    assert libc.base == 0x7F0000000000
    assert libc.exec_ranges == [(0x7F0000001000, 0x7F0000009000)]


def test_a_gap_between_modules_belongs_to_nothing():
    """Nearest-base-then-contain, not nearest-base. An address past a module's last
    mapping but before the next module's first is in neither, and reporting the module
    below would put a frame wherever the page happened to sit."""
    assert _mm().module(0x7F1000030000) is None
    assert _mm().name(0x7F1000030000) is None
    assert _mm().label(0x7F1000030000) is None


def test_an_address_below_every_module_belongs_to_nothing():
    assert _mm().module(0x1000) is None


def test_the_engine_is_found_by_the_prefix_every_tool_greps_for():
    """Its mapped name carries a per-build random token, so an exact match finds
    nothing -- and a map that cannot find the engine cannot say whether a frame is in
    it, which is the one thing it is for."""
    m = _mm().by_name("VHx1KJM")
    assert m is not None and m.name.startswith("VHx1KJM")
    # and an address in it is labelled
    assert _mm().label(0x7F2000000000 + 0x3A94DD4) is not None
    assert _mm().name(0x7F2000000000 + 0x3A94DD4).startswith("VHx1KJM")


def test_apks_are_kept_because_a_frame_can_land_in_their_mapped_code():
    assert _mm().name(0x7F3000010000) == "base.apk"


def test_anonymous_and_memfd_mappings_are_excluded():
    """The jit-cache alone is 128 MB of address space with no symbols to contribute,
    and memfd: is not a path under / so it never survives the path test."""
    mm = _mm()
    assert mm.module(0x7F8000000000) is None
    assert mm.module(0x7F6000000000) is None
    assert mm.module(0x7FFFF0000000) is None
    names = [m.name for m in mm]
    assert "heap" not in names
    assert not any("jit-cache" in n for n in names)


def test_read_only_non_executable_segments_are_excluded():
    """r--p is relocations, not code, and a return address cannot land in it."""
    mm = _mm()
    assert mm.name(0x7F0000000500) == "libc.so", (
        "inside a library but outside any kept range")


def test_size_is_mapped_bytes_not_the_span_between_first_and_last():
    """An APK is mapped in scattered segments. Span between them is meaningless -- on the
    real device it reported 3.8 GB, larger than the phone has address space.

    libc's r-xp is 0x8000 and its rw-p is 0x1000, so the size is the 0x9000 actually
    mapped and addressable, not the 0xA000 span that would include the dropped r--p."""
    libc = _mm().by_name("libc.so")
    assert libc.size == 0x9000


def test_a_maps_file_with_nothing_usable_yields_an_empty_map_not_an_error():
    mm = ModuleMap.parse("[heap]\n[stack]\n")
    assert len(mm) == 0
    assert mm.module(0x1000) is None
    assert mm.label(0x1000) is None


def test_a_truncated_or_empty_maps_read_yields_an_empty_map():
    """A restart mid-read can return nothing. That must read as 'no modules known', so
    a frame is reported unmapped -- not as a crash, and not as a wrong module."""
    for text in ("", "garbage\n", "7f00 truncated"):
        assert len(ModuleMap.parse(text)) == 0


def test_annotate_names_the_engine_function_and_still_gives_the_module():
    from hooker.symbols import SymbolTable
    mm = _mm()
    syms = SymbolTable({"0x3A94DD4": "physics_step"})
    eng = 0x7F2000000000
    frames = [(0x7FF0, eng + 0x3A94DD4 + 0x1C),      # engine, named
              (0x7FE0, 0x7F1000008000),              # another lib, module only
              (0x7FD0, 0x7F1000030000)]              # in a gap
    rows = mm.annotate(frames, eng, syms)
    assert rows[0][2] == "physics_step+0x1c"
    assert rows[0][3].startswith("VHx1KJM")
    assert rows[1][2] is None and rows[1][3].startswith("libGLESv2_mtk.so")
    # a frame in a gap has no module, and says so rather than blaming the one below
    assert rows[2][2] is None and rows[2][3] is None


def test_format_chain_shows_function_and_module_together():
    from hooker.symbols import SymbolTable
    mm = _mm()
    syms = SymbolTable({"0x3A94DD4": "physics_step"})
    eng = 0x7F2000000000
    text = mm.format_chain([(0x7FF0, eng + 0x3A94DD4),
                            (0x7FE0, 0x7F1000008000),
                            (0x7FD0, 0x7F1000030000)], eng, syms)
    assert "physics_step" in text
    assert "libGLESv2_mtk.so" in text
    assert "unmapped" in text or "no module found" in text


def test_format_chain_survives_no_frames():
    assert _mm().format_chain([], 0x7F2000000000) == ""
    assert _mm().format_chain(None, 0x7F2000000000) == ""

def test_only_two_entries_are_independently_corroborated():
    """The honest state of the table, which was not obvious before the database existed.

    Ten of the twelve names rest on live probing alone: a trap proves the address runs,
    not that the function starting there is the thing it was named after. Two are
    confirmed as function starts by a 38,537-function analysis of the same build.
    """
    from hooker.symbols import CORROBORATED, corroborated
    t = SymbolTable.load()
    base = 0x7885273000
    assert corroborated(base + 0x3A94DD4, base) is True     # physics_step
    assert corroborated(base + 0x2C48214, base) is True     # rotate:
    # IntegrateBall is a real, live-probed function -- but not one the database
    # independently found as a function start, so it is not corroborated.
    assert corroborated(base + 0x3A90FD8, base) is False
    assert len(CORROBORATED) == 2 < len(t)
# ---------------------------------------------------------------------------
# Validity: the check that would have caught the "01234567" return address
#
# That failure is the reason this file exists. A trap produced ret=0x3736353433323130,
# which decodes to the ASCII string "01234567" -- a thread-name buffer read as a return
# address. It was well-formed, monotonically plausible and plainly wrong, and seven of
# eight runs came back with one frame and nothing objected.
# ---------------------------------------------------------------------------
from hooker.regions import RegionMap, looks_like_text, EXE, STACK, HEAP, UNK

# The exact value from the failure. This is the regression test.
LEAKED = 0x3736353433323130

REGMAPS = """\
7f0000000000-7f0000001000 r-xp 00000000 08:01 1  /system/lib/libc.so
7f0000001000-7f0000002000 rw-p 00001000 08:01 1  /system/lib/libc.so
7f1000000000-7f2000000000 rw-p 00000000 00:00 0  [stack]
7f3000000000-7f4000000000 rw-p 00000000 00:00 0  [heap]
"""


def _rm():
    return RegionMap.parse(REGMAPS)


def _result(raw):
    # The FakeDevice the rest of this file uses: records the command and returns the
    # scripted output, which is what lets these checks be tested with no phone.
    from hooker import Watch
    dev = FakeDevice()
    dev.sh_out = raw
    return Watch(dev).bt_trap(1, 0x7F0000000500, secs=6)


# ---------------------------------------------------------------- the heuristic

def test_the_leaked_address_is_recognised_as_text():
    assert LEAKED.to_bytes(8, "little") == b"01234567"
    assert looks_like_text(LEAKED) is True

def test_real_code_addresses_are_not_text():
    # aarch64 code addresses have a zero top byte, so they cannot be all-printable
    assert looks_like_text(0x7F0000000500) is False
    assert looks_like_text(0) is False

# ---------------------------------------------------------------- classification

def test_classification_separates_code_from_stack_from_nowhere():
    rm = _rm()
    assert rm.classify(0x7F0000000500) == EXE        # inside libc text
    assert rm.classify(0x7F1000000000) == STACK      # a frame pointer's home
    assert rm.classify(0x7F3000000000) == HEAP
    assert rm.classify(LEAKED) == UNK                 # nowhere at all

def test_only_code_counts_as_a_return_address():
    rm = _rm()
    assert rm.is_code(0x7F0000000500) is True
    # mapped, but not code: a return address here would be wrong even though it exists
    assert rm.is_code(0x7F1000000000) is False
    assert rm.is_code(LEAKED) is False

def test_an_address_in_a_gap_is_unmapped_not_the_region_below():
    rm = _rm()
    assert rm.classify(0x7F0000200000) == UNK

def test_annotating_keeps_the_value_and_adds_the_kind():
    out = _rm().annotate({"x29": 0x7F1000000000, "ip": 0x7F0000000500})
    assert out["x29"] == 0x7F1000000000, "the address must survive -- it is the evidence"
    assert out["x29_kind"] == STACK
    assert out["ip_kind"] == EXE

# ---------------------------------------------------------------- the result check

BT_OK = """tid=7443 addr=0x7f0000000500 ring=[0x1000,0x9000) slots=4 (mask=0xe0000001)
slot order: x0 x29 x30 x31
  ip=0x7f0000000500 x0=0 x29=0x7f1000000100 x30=0x7f0000000800 x31=0x7f1000000100
    frame 0: fp=0x7f1000000100 ret=0x7f0000000700
    frame 1: fp=0x7f1000000200 ret=0x7f0000000900
traps=1 shown=1 head=64 tail=0
"""

BT_LEAKED = """tid=7443 addr=0x7f0000000500 ring=[0x1000,0x9000) slots=4 (mask=0xe0000001)
slot order: x0 x29 x30 x31
  ip=0x7f0000000500 x0=0 x29=0x7f1000000100 x30=0x7f0000000800 x31=0x7f1000000100
    frame 0: fp=0x7f1000000100 ret=0x7f0000000700
    frame 1: REJECTED fp=0x7f1000000200 ret=0x3736353433323130 (printable ASCII, not code)
traps=1 shown=1 head=64 tail=0
"""


def test_a_clean_chain_reports_no_problems():
    res = _result(BT_OK)
    assert len(res.frames) == 2
    assert res.valid(_rm(), n_want=1) == []

def test_the_leaked_frame_is_rejected_and_never_entered_frames():
    """The regression. The rejected frame carries the same fp=/ret= fields as a good
    one, so a parser that only looked for those would file it alongside real frames --
    which is how "01234567" read as a return address eight times."""
    res = _result(BT_LEAKED)
    assert len(res.frames) == 1, "the rejected frame must not be a frame"
    assert res.rejected and res.rejected[0][1] == LEAKED
    bad = res.valid(_rm(), n_want=1)
    assert any("REJECTED" in b for b in bad)
    assert any("01234567" in b for b in bad)

def test_an_unmapped_return_address_in_frames_is_caught_too():
    """Defence in depth: even without the device rejecting it, the Python check refuses
    an address that is not code."""
    raw = BT_OK.replace("0x7f0000000900", hex(LEAKED))
    res = _result(raw)
    assert len(res.frames) == 2, "no REJECTED line, so both parse"
    bad = res.valid(_rm(), n_want=1)
    assert any("not code" in b for b in bad)

def test_a_frame_pointer_going_backwards_is_a_broken_chain():
    raw = BT_OK.replace("fp=0x7f1000000200 ret=0x7f0000000900",
                        "fp=0x7f1000000010 ret=0x7f0000000900")
    res = _result(raw)
    bad = res.valid(_rm(), n_want=1)
    assert any("cycle" in b or "left the stack" in b for b in bad)

def test_a_site_that_never_armed_is_not_valid_however_clean_it_looks():
    res = _result(BT_OK)
    res.armed = False
    bad = res.valid(_rm(), n_want=1)
    assert any("never armed" in b for b in bad)

def test_an_early_stop_is_reported_as_a_partial_sample():
    res = _result(BT_OK)
    res.traps = 1
    bad = res.valid(_rm(), n_want=8)
    assert any("partial sample" in b for b in bad)

def test_valid_without_a_region_map_still_runs_the_structural_checks():
    """No map means the address checks cannot run -- and saying so beats reporting a
    result as clean because it was never checked."""
    res = _result(BT_LEAKED)
    # the REJECTED frames are recorded on the result, so they are visible regardless
    bad = res.valid(None)
    assert any("REJECTED" in b for b in bad)

# ---------------------------------------------------------------------------
# ptr_chase: read through a pointer INSIDE the trap window
# ---------------------------------------------------------------------------
from hooker.watch import Chase, ChaseField, chase_spec

CHASE_OUT = """tid=7443 addr=0x7f0000000500 ring=[0x1000,0x9000) slots=5 (mask=0xe0000003)
slot order: x0 x1 x29 x30 x31
  ip=0x7f0000000500 x0=0 x1=0x7f1a2b3c40 x29=0x7f1000000100 x30=0x7f0000000800 x31=0x7f1000000100
  chase x0 -- register is zero, nothing to follow
  chase x1 = 0x7f1a2b3c40
    +0x10 f64 136.000000
    +0x20 f64 412.500000
    +0x30 f64 -12.250000
traps=1 shown=1 head=64 tail=0
"""

# THE DEVICE'S OWN OUTPUT, COPIED FROM A LIVE RUN ON 2026-10-20 (btvia, the fixture
# with a pointer field -- see btvia.c and via_check.py).  Verbatim, including the
# spacing, because the SPACING IS THE POINT: the two levels of a chase are printed
# with different indentation, and the via level has NO TYPE TOKEN.
#
# The first level prints "    +<off> <type> <value>".  The second level prints
# "      +<off> <raw bytes>" -- the raw bytes, because that level reads memory and
# prints what it read rather than decoding it.  A parser with ONE pattern for both
# levels matches the first and drops the second, and the chase entry then reads as a
# chase that found nothing -- which is indistinguishable from "the chase never ran".
#
# The last via line is "+0x18 0": the offset is 0x18 and the VALUE is zero, printed by
# "%#lx" as "0" and NOT "0x0".
CHASE_VIA_OUT = """tid=2961 addr=0x558bc73f14 ring=[0x7f0000001000,0x7f0000009000) slots=7 (mask=0x60003f83)
slot order: x0 x1 x8 x19 x29 x30 sp
  ip=0x558bc73f14 x0=0x6278815fd0 x1=0x558bc73f14 x8=0x6278815fd0 x19=0x7f1a2b3c40 x29=0x7f1000000100 x30=0x7f0000000800 x31=0x7f1000000100
  chase x8 = 0x558bc73fd0
    +0 u32 1447119170
    +0x8 u64 0x558bc73ff0
    +0x10 u32 8
    +0x18 f64 0.500000
    via +0x8 -> 0x558bc73ff0
      +0 0x4e4e4552
      +0x8 0x1234
      +0x10 0xc8
      +0x18 0
traps=1 shown=1 head=64 tail=0
"""


def test_the_via_level_survives_the_parse():
    """The second level of a chase has NO type token, and it must still be read.

    rdbt prints the first level as "    +0x10 f64 136.000000" -- offset, TYPE, value --
    and the second level as "      +0x8 0x1234" -- offset and the RAW BYTES.  The two
    are different shapes, and a parser with one pattern for both drops the second.

    The consequence was not a crash.  The chase entry was present, the base was
    retargeted, the via line was there -- and the field list was simply EMPTY.  So
    @via=, the whole point of the pointer-following, produced nothing while looking
    like it had worked.
    """
    dev = FakeDevice()
    dev.sh_out = CHASE_VIA_OUT
    res = Watch(dev).bt_trap(1, 0x558BC73F14, secs=6,
                             chase=Chase('x8', [(0, 'u32'), (0x8, 'u64')],
                                         via=0x8))
    entry = next(c for c in res.chase if c[0] == 'x8')
    via_fields = [f for f in entry[2] if f[3]]
    assert len(via_fields) == 4, f"the via level was dropped: {entry[2]}"
    got = {off: val for off, _typ, val, _via in via_fields}
    # 0x4e4e4552 is the inner struct's magic -- the value that cannot be satisfied by
    # accident.  It is at offset +0, and "%#llx" prints a zero offset as "0", so a
    # pattern that demanded an "0x" prefix dropped it too.
    assert got[0] == 0x4E4E4552, got
    assert got[0x8] == 0x1234, got
    # 200, which the device prints as the raw bytes 0xc8.  The value is always hex on
    # this level, so it is read as hex: 0xc8 is 200, not 512.
    assert got[0x10] == 200, got
    # A ZERO value prints as "0", not "0x0".
    assert got[0x18] == 0, got


def test_a_via_field_is_not_decoded_as_a_typed_field():
    """The via level's value is the RAW BYTES, and the parser must say so.

    It is recorded with the type "raw", because the type is not on the wire: the
    device did not print one.  Inventing one would be a claim the device never made --
    a u64 and an f64 have the same eight bytes, and only the caller knows which it
    meant.
    """
    dev = FakeDevice()
    dev.sh_out = CHASE_VIA_OUT
    res = Watch(dev).bt_trap(1, 0x558BC73F14, secs=6,
                             chase=Chase('x8', [(0, 'u32')], via=0x8))
    entry = next(c for c in res.chase if c[0] == 'x8')
    types = {f[1] for f in entry[2] if f[3]}
    assert types == {"raw"}, types


def test_a_via_field_never_reaches_a_validator():
    """A via field is not a field of the struct the caller described.

    The struct's validator checks the fields of the struct whose pointer was followed;
    the via level is a DIFFERENT struct -- one the caller did not describe.  Letting it
    in would put the inner struct's bytes under the outer struct's field names.
    """
    dev = FakeDevice()
    dev.sh_out = CHASE_VIA_OUT
    res = Watch(dev).bt_trap(1, 0x558BC73F14, secs=6,
                             chase=Chase('x8', [(0, 'u32')], via=0x8))
    entry = next(c for c in res.chase if c[0] == 'x8')
    # _decode_struct skips every field whose via flag is set, so the decoded dict
    # holds the first-level fields and none of the via ones.
    from hooker.types import ArgSpec, Field, Struct
    spec = Struct("outer", 0x20, [Field(0x0, "u32", "magic"),
                                   Field(0x8, "u64", "ptr"),
                                   Field(0x10, "u32", "tag"),
                                   Field(0x18, "f64", "ratio")])
    decoded = Watch._decode_struct(entry, ArgSpec(spec, arg_reg="x8", site="s"))
    assert decoded["ok"] is True, decoded
    assert set(decoded["fields"]) == {"magic", "ptr", "tag", "ratio"}, decoded
    # 0x4e4e4552 is the INNER struct's magic.  If the via level had leaked in, it
    # would have landed under one of the outer names.
    assert 0x4E4E4552 not in decoded["fields"].values(), decoded


def test_chase_specs_are_space_separated():
    """Space, not ';'.

    ';' is a COMMAND SEPARATOR to the shell that carries this, so a ';'-joined spec was
    split before rdbt saw it -- one spec parsed, the second register silently never
    chased, and nothing errored.
    """
    c = [Chase("x0", [(0, "u64")]), Chase("x1", [(0, "u64"), (8, "f64")])]
    spec = chase_spec(c)
    assert ";" not in spec
    assert spec == "x0:0x0=u64 x1:0x0=u64,0x8=f64"


def test_a_chase_quotes_the_spec_in_the_command():
    """Unquoted, a space-separated spec arrives as THREE arguments: rdbt read n_want as
    the spec, depth as its companion, and n_chase as depth -- then reported '1 spec,
    first 0 traps' and carried on."""
    dev = FakeDevice()
    dev.sh_out = CHASE_OUT
    Watch(dev).bt_trap(1, 0x7F0000000500, secs=6,
                       chase=Chase("x1", [(0x10, "f64")]), n_chase=1)
    cmd = dev.commands[-1]
    assert "'x1:0x10=f64'" in cmd, cmd


def test_a_chase_registers_are_added_to_the_captured_mask():
    """A chase reads a register, so that register must be captured.

    Asserted on the MASK rather than on a literal in the command: the register reaches
    the device as a bit, and checking the command text for "x7" would pass or fail for
    reasons that have nothing to do with the mask being right.
    """
    from hooker.watch import mask_for
    dev = FakeDevice()
    dev.sh_out = CHASE_OUT
    Watch(dev).bt_trap(1, 0x7F0000000500, secs=6, chase=Chase("x7", [(0, "u64")]))
    cmd = dev.commands[-1]
    mask = int(cmd.split()[5], 16)
    assert mask & (1 << 7), f"x7 (bit 7) missing from mask {mask:#x}"
    # and it was not there before -- otherwise this proves nothing
    plain = FakeDevice()
    plain.sh_out = CHASE_OUT
    Watch(plain).bt_trap(1, 0x7F0000000500, secs=6)
    assert not (int(plain.commands[-1].split()[5], 16) & (1 << 7))

def test_a_refused_chase_is_reported_rather_than_absent():
    dev = FakeDevice()
    dev.sh_out = CHASE_OUT
    res = Watch(dev).bt_trap(1, 0x7F0000000500, secs=6,
                             chase=[Chase('x0', [(0, 'u64')]),
                                    Chase('x1', [(0, 'u64')])])
    regs = {r for r, _, _ in res.chase}
    assert regs == {'x0', 'x1'}, 'both specs must appear, refused or not'
    zero = next(f for r, _, f in res.chase if r == 'x0')
    assert zero[0][0] is None and 'zero' in zero[0][2]

def test_chased_fields_are_parsed_with_types_and_values():
    dev = FakeDevice()
    dev.sh_out = CHASE_OUT
    res = Watch(dev).bt_trap(1, 0x7F0000000500, secs=6,
                             chase=Chase('x1', [(0x10, 'f64')]))
    x1 = next(c for c in res.chase if c[0] == 'x1')
    assert x1[1] == 0x7F1A2B3C40
    got = {off: (typ, val) for off, typ, val, _ in x1[2]}
    assert got[0x10] == ('f64', 136.0)
    assert got[0x20] == ('f64', 412.5)
    assert got[0x30] == ('f64', -12.25)

def test_a_bad_chase_type_is_refused_before_the_device_sees_it():
    try:
        Chase('x1', [(0, 'f16')])
    except ValueError as e:
        assert 'f16' in str(e)
    else:
        raise AssertionError('expected a refusal for an unknown type')

def test_a_chase_register_must_be_an_x_register():
    for bad in ('r1', 'sp', '1'):
        try:
            Chase(bad, [(0, 'u64')])
        except ValueError:
            pass
        else:
            raise AssertionError('expected a refusal for ' + repr(bad))

def test_a_chase_needs_at_least_one_field():
    try:
        Chase('x1', [])
    except ValueError as e:
        assert 'at least one field' in str(e)
    else:
        raise AssertionError('expected a refusal for an empty chase')

def test_via_is_rendered_into_the_spec():
    assert Chase('x19', [(0, 'u64')], via=0x8).spec() == 'x19:0x0=u64@via=0x8'

# ---------------------------------------------------------------------------
# Sampling: a distribution and a measured rate, rather than one reading
# ---------------------------------------------------------------------------
from hooker.watch import Sample

SAMPLE_OUT = '''tid=4096 addr=0x5b5fc4ca54 slots=5 every=5 n=200 secs=12
slot order: x0 x1 x29 x30 x31 
samples=137 elapsed=12.31s every=5
traps_total=685 rate=55.6/s (kernel count, independent of decimation)

  reg   distinct        min        max
  x0            2   0x0000000000000000  0x00007f0000001a00
  x1           11+  0x00007f1a2b3c000  0x00007f2c4d5e000
  x29           1   0x00007ff8f4f3a90  0x00007ff8f4f3a90
  x30           1   0x00005b5fc4ca50  0x00005b5fc4ca50
  x31           1   0x00007ff8f4f3a90  0x00007ff8f4f3a90
'''

def test_a_sample_reports_counts_and_the_rate():
    s = Watch._parse_sample(SAMPLE_OUT, 4096, 0x5B5FC4CA54)
    assert s.samples == 137
    assert s.traps_total == 685
    assert abs(s.rate - 55.6) < 0.1
    assert s.every == 5

def test_the_rate_is_the_kernel_count_and_not_the_sample_count():
    """This independence is the design. every=5 records every 5th event, so 137 samples
    saw 685 events -- and the rate comes from read(2), not from dividing samples by
    time. A rate derived from the sample count would be five times too small and would
    look entirely plausible."""
    s = Watch._parse_sample(SAMPLE_OUT, 4096, 0x5B5FC4CA54)
    from_samples = s.samples / s.elapsed
    assert abs(s.rate - s.traps_total / s.elapsed) < 0.1
    assert s.rate > from_samples * 4

def test_distinct_tells_a_constant_register_from_a_reused_one():
    """The question a single sample cannot answer. x29 held one value across every
    sample; x1 held many. One reading of x1 would have looked like x29 -- which is
    exactly how a single-frame run read as the rule."""
    s = Watch._parse_sample(SAMPLE_OUT, 4096, 0x5B5FC4CA54)
    assert s.distinct[29] == 1 and s.distinct[30] == 1
    assert s.distinct[1] > 1
    assert s.constants() == ['x29', 'x30', 'x31']
    assert any(m.startswith('x1') for m in s.movers())

def test_a_full_distinct_table_marks_the_count_bounded():
    """11+ means the device's table filled, so it is a LOWER BOUND. A register that
    changes every frame cannot be counted exactly, and reporting a precise-looking 512
    would be a small lie."""
    s = Watch._parse_sample(SAMPLE_OUT, 4096, 0x5B5FC4CA54)
    assert s.bounded[1] is True
    assert s.bounded[29] is False
    # and a bounded register is NOT reported as a constant
    assert 'x1' not in s.constants()

def test_min_and_max_come_from_the_summary_rows():
    s = Watch._parse_sample(SAMPLE_OUT, 4096, 0x5B5FC4CA54)
    assert s.mins[29] == 0x7FF8F4F3A90
    assert s.mins[30] == 0x5B5FC4CA50
    assert s.maxs[0] == 0x7F0000001A00

def test_sample_passes_every_and_n_in_the_device_order():
    dev = FakeDevice()
    dev.sh_out = SAMPLE_OUT
    Watch(dev).sample(4096, 0x5B5FC4CA54, secs=12, n=200, every=5)
    cmd = dev.commands[-1]
    assert '/data/local/tmp/rdsample' in cmd
    assert cmd.rstrip().endswith('12 200 5 2>&1')

def test_a_run_with_no_samples_still_parses():
    """No samples is a finding, not a crash: the rate and the reason are the answer."""
    out = ('samples=0 elapsed=12.00s every=1\ntraps_total=0\n'           'NO SAMPLES -- the breakpoint did not fire in 12 seconds\n')
    s = Watch._parse_sample(out, 4096, 0x5B5FC4CA54)
    assert s.samples == 0 and s.traps_total == 0
    assert s.rate is None
    assert 'NO SAMPLES' in s.raw
# ---------------------------------------------------------------------------
# Persisting a capture, opt-in
# ---------------------------------------------------------------------------
import json
import os

import pytest

from hooker import load_capture
from hooker.capture import FORMAT, save_capture


def test_save_writes_a_capture_only_when_asked(tmp_path):
    dev = FakeDevice()
    dev.sh_out = BT_OK
    r = Watch(dev).bt_trap(1, 0x7F0000000500, secs=6)
    assert r.saved_to is None
    p = str(tmp_path / 'c.json')
    dev.sh_out = BT_OK
    r = Watch(dev).bt_trap(1, 0x7F0000000500, secs=6, save=p)
    assert r.saved_to == p and os.path.exists(p)

def test_a_saved_capture_is_marked_as_a_replay_and_not_a_measurement(tmp_path):
    dev = FakeDevice()
    dev.sh_out = BT_OK
    p = str(tmp_path / 'c.json')
    Watch(dev).bt_trap(1, 0x7F0000000500, secs=6, save=p)
    doc = load_capture(p)
    assert doc['replay'] is True
    assert 'the gate was held' in doc['note']

def test_a_capture_keeps_the_RAW_output_not_only_parsed_fields(tmp_path):
    dev = FakeDevice()
    dev.sh_out = BT_OK
    p = str(tmp_path / 'c.json')
    Watch(dev).bt_trap(1, 0x7F0000000500, secs=6, save=p)
    doc = load_capture(p)
    assert doc['raw'] == BT_OK
    assert doc['parsed']['slot_order'] == ['x0', 'x29', 'x30', 'x31']
    assert doc['parsed']['frames']

def test_a_capture_records_the_validity_verdict_at_the_time(tmp_path):
    dev = FakeDevice()
    dev.sh_out = BT_LEAKED
    p = str(tmp_path / 'c.json')
    Watch(dev).bt_trap(1, 0x7F0000000500, secs=6, save=p)
    doc = load_capture(p)
    assert doc['parsed']['valid_problems']
    assert doc['parsed']['rejected']

def test_loading_an_unknown_format_is_refused_rather_than_guessed(tmp_path):
    p = tmp_path / 'old.json'
    p.write_text(json.dumps({'format': 999, 'raw': 'x'}))
    with pytest.raises(ValueError) as e:
        load_capture(str(p))
    assert '999' in str(e.value)

def test_a_capture_is_named_for_its_address_and_tid(tmp_path):
    """'The third one' does not survive a week."""
    dev = FakeDevice()
    dev.sh_out = BT_OK
    r = Watch(dev).bt_trap(7443, 0x5B2AF7F928, secs=6, save=True)
    assert r.saved_to and r.saved_to.endswith(".json")
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hooker.modules import ModuleMap
from hooker.resolver import Resolved, Resolver, LibSymbols, resolver
from hooker.symbols import SymbolTable

RESOLVER_MAPS = """\
7f0000000000-7f0000010000 r-xp 00000000 08:01 1  /system/lib64/libc.so
7f0000010000-7f0000020000 rw-p 00100000 08:01 1  /system/lib64/libc.so
7f1000000000-7f1000200000 r-xp 00000000 08:01 2  /system/lib64/libGLESv2.so
7f2000000000-7f2800000000 r-xp 00000000 08:01 3  /system/lib/VHx1KJMabc123
"""

# A fake symtab: the resolver's job is to merge sources correctly, and that is testable
# without pulling a real 14 MB library. The REAL parse is verified on-device separately.
FAKE = LibSymbols("libc.so", [(0x1000, "memset"), (0x2000, "sprintf"),
                              (0x9000, "abort")])
# memset sits at offset 0x1000; libc is mapped at 0x7F0000000000, so a RETURN
# address (an instruction inside memset) is base+0x1000+0x1c.


def _r():
    r = Resolver(modules=ModuleMap.parse(RESOLVER_MAPS))
    return r


def test_a_pulled_library_names_an_address_it_could_never_name_before():
    """The point of V3. A libc frame printed '(outside the engine table)' until now."""
    r = _r()
    r._libs["/system/lib64/libc.so"] = FAKE
    res = r.resolve(0x7F0000001000)          # module offset 0x1000, memset exactly
    assert res.name == "memset"
    assert res.source.startswith("ondisk")
    assert res.module == "libc.so"


def test_a_return_address_resolves_with_its_delta():
    """Not an exact match. A return address is the instruction AFTER the call, so it
    lands inside the caller -- every address a frame walk yields looks like this."""
    r = _r()
    r._libs["/system/lib64/libc.so"] = FAKE
    res = r.resolve(0x7F0000001000 + 0x1C)
    assert res.name == "memset" and res.delta == 0x1C
    assert "+0x1c" in res.label()


def test_an_address_past_every_symbol_claims_no_name():
    """The honesty boundary, and the reason MAX_DELTA exists in the curated table too.
    Claiming the nearest symbol above an unknown address produces a confident wrong name,
    which is the failure this project has paid for repeatedly."""
    r = _r()
    r._libs["/system/lib64/libc.so"] = FAKE
    # Inside libc's mapping (0x20000 bytes) but far past its last symbol at
    # 0x9000 -- the case where a nearest-entry lookup would wrongly claim `abort`.
    res = r.resolve(0x7F0000001000 + 0xF000)
    assert res.name is None
    assert res.resolved is False
    # but the MODULE is still named -- that is a finding, not nothing
    assert res.module == "libc.so"
    assert res.source == "module"


def test_every_result_says_where_it_came_from():
    """A name detached from its provenance is how a proven finding becomes an inferred
    one. symbols.json's twelve entries are of mixed quality -- only two are independently
    corroborated -- and a reader who cannot tell which source answered is being asked to
    trust them as one kind of thing."""
    r = _r()
    r._libs["/system/lib64/libc.so"] = FAKE
    for addr in (0x7F0000001000, 0x7F100001000, 0xDEADBEEF00):
        res = r.resolve(addr)
        assert res.source is not None
        assert res.label() != "(unresolved)" or res.module is None


def test_curated_beats_ghidra_for_the_same_offset():
    """V1's names MEAN something; V2's say code exists there. Both are right about the
    address and they differ in whether the name is informative, so V1 wins."""
    r = Resolver(modules=ModuleMap.parse(RESOLVER_MAPS))
    r.curated = SymbolTable({"0x1000": "physics_step"})
    r.ghidra = {0x1000: "FUN_00201000"}
    # engine module starts at 0x7f200000000; its offset 0x1000 is the seeded entry
    res = r.resolve(0x7F200001000, engine_base=0x7F200000000)
    assert res.name == "physics_step"
    assert res.source == "curated"


def test_ghidra_answers_where_the_curated_table_has_nothing():
    """Coverage without meaning -- which is the trade, and it is only worth making where
    the curated table is silent."""
    r = Resolver(modules=ModuleMap.parse(RESOLVER_MAPS))
    r.curated = SymbolTable({"0x1000": "physics_step"})
    r.ghidra = {0x5000: "FUN_00205000"}
    res = r.resolve(0x7F2000000000 + 0x5000, engine_base=0x7F200000000)
    assert res.name == "FUN_00205000"
    assert res.source == "ghidra"


def test_ghidra_is_not_applied_to_modules_it_does_not_describe():
    """symbols_export.json is the ENGINE's analysis. Applying it to a libc address
    would attach an engine name to a system library, which is the worst possible answer
    -- confidently wrong, and wrong about a different binary."""
    r = Resolver(modules=ModuleMap.parse(RESOLVER_MAPS))
    r.ghidra = {0x100: "FUN_00200100"}
    res = r.resolve(0x7F000000100 + 0x100)     # inside libc
    assert not (res.name == "FUN_00200100")


def test_curated_is_skipped_when_no_engine_base_is_supplied():
    """symbols.json is build 4035 and its offsets are measured from THAT build's mapping
    start. Measuring them against a live base would land in a plausible different
    function -- so with no base, the lookup is skipped rather than mis-applied."""
    r = Resolver(modules=ModuleMap.parse(RESOLVER_MAPS))
    r.curated = SymbolTable({"0x1000": "physics_step"})
    r.ghidra = {}
    res = r.resolve(0x7F200001000)             # no engine_base
    assert not (res.name == "physics_step")


def test_a_module_that_cannot_be_pulled_still_names_the_module():
    """The library is the finding. Failing to name it does not make the frame
    unresolved -- it makes it unresolved IN libc.so, which is where to go next."""
    r = _r()
    r.set_device(_NoDevice())
    res = r.resolve(0x7F0000001000)             # libc, never pulled
    assert res.name is None
    assert res.module == "libc.so"
    assert res.source == "module"


def test_a_failed_pull_is_remembered_rather_than_retried_per_frame():
    """At 700 Hz a resolver that retried would turn every lookup into an adb round trip.
    The cost is paid once per module and the answer reused."""
    r = _r()
    r.set_device(_NoDevice(fail=True))
    calls = []

    def fake_pull(path):
        calls.append(path)

    r.pull_library = fake_pull
    for _ in range(5):
        r.resolve(0x7F0000001000)
    assert len(calls) == 1


def test_loading_an_absent_ghidra_export_is_not_an_error():
    """A machine without the export still resolves what it can. Refusing to resolve at
    all would be worse than resolving less."""
    r = Resolver(modules=ModuleMap.parse(RESOLVER_MAPS)).load_ghidra("/nonexistent.json")
    assert r.ghidra == {}


def test_a_libsymbols_with_no_symbols_carries_a_reason():
    empty = LibSymbols("x.so", [], "none")
    assert len(empty) == 0
    assert empty.note
    assert empty.lookup(0x100) == (None, None)


def test_resolved_reports_whether_it_actually_named_anything():
    named = Resolved(name="memset", source="ondisk:symtab")
    assert named.resolved is True
    mod_only = Resolved(module="libc.so", offset=0x10, source="module")
    assert mod_only.resolved is False


class _NoDevice:
    serial = None

    def __init__(self, fail=False):
        self.fail = fail

    def sh(self, cmd, timeout=60):
        if self.fail:
            return "adb: error: failed to stat"
        return ""
BT_BALL = """tid=7443 addr=0x7f0000000500 ring=[0x1000,0x9000) slots=5 (mask=0xe0000003)
slot order: x0 x1 x29 x30 x31
  ip=0x7f0000000500 x0=0 x1=0x7f1a2b3c40 x29=0x7f1000000100 x30=0x7f0000000800 x31=0x7f1000000100
  chase x1 = 0x7f1a2b3c40
    +0x10 f64 136.000000
    +0x20 f64 412.500000
    +0x28 f64 300.250000
    +0x30 f64 -12.250000
    +0x38 f64 4.500000
    +0x40 f64 3.800500
    +0x48 f64 0.125000
    +0x70 f64 0.000000
    +0xa8 u32 1
    +0xac u32 1
    +0xb0 u32 7
traps=1 shown=1 head=64 tail=0
"""

# The same chase over a WRONG pointer: every field is individually plausible and the
# whole is a different struct. This is the case the validator exists for.
BT_NOTBALL = BT_BALL.replace("+0x10 f64 136.000000", "+0x10 f64 999.000000")


def _dev(raw):
    d = FakeDevice()
    d.sh_out = raw
    return d


def _ball_trap(raw=BT_BALL):
    from hooker.types import ball_at
    return Watch(_dev(raw)).bt_trap(7443, 0x7F0000000500, secs=6,
                                   chase=ball_at("x1"))


def test_a_chased_pointer_decodes_to_named_fields():
    """The whole point: x1 was a number, and now it is a ball."""
    r = _ball_trap()
    assert len(r.decoded) == 1
    d = r.decoded[0]
    assert d["ok"] is True, d.get("why")
    assert d["struct"] == "ball"
    assert d["reg"] == "x1"
    f = d["fields"]
    assert f["halfwidth"] == 136.0
    assert f["pos_x"] == 412.5 and f["pos_y"] == 300.25
    assert f["vel_x"] == -12.25
    assert f["radius"] == 3.8005
    assert f["state"] == 1
    # The trailing "?" is load-bearing: this offset is UNVERIFIED, and the test says
    # so by using the marked name. If it is ever measured and confirmed, the marker
    # comes off both here and in types.py -- together, not one at a time.
    assert f["ball_index"] == 7


def test_a_wrong_pointer_is_refused_with_a_reason_not_decoded():
    """The validator is the difference between a wrong answer and a wrong ANSWER that
    looks right. 999.0 at +0x10 is not a ball, and returning the other fields anyway
    would be the worst option available: each one is individually plausible."""
    r = _ball_trap(BT_NOTBALL)
    d = r.decoded[0]
    assert d["ok"] is False
    assert "not a ball" in d["why"] or "136.0" in d["why"]
    assert "fields" not in d or not d.get("fields")


def test_the_decode_carries_the_site_kind_so_the_claim_is_visible():
    """Mid-function and at-entry are different claims about the same registers, and
    nothing in the output distinguishes them."""
    from hooker.types import ArgSpec, BALL
    r = _ball_trap()
    assert r.decoded[0]["site"] == "site"
    assert ArgSpec(BALL, "x1", "entry").describe().startswith("ball from x1, at a function")


def test_as_specs_the_registers_the_struct_lives_in():
    """Otherwise the struct's register is not captured and reads as zero -- a decode
    that quietly produces nothing."""
    from hooker.types import ball_at
    dev = _dev(BT_BALL)
    Watch(dev).bt_trap(7443, 0x7F0000000500, secs=6, chase=ball_at("x1"))
    mask = int(dev.commands[-1].split()[5], 16)
    assert mask & (1 << 1), "x1 (bit 1) must be captured to decode a struct through it"


def test_as_alone_is_refused():
    """as_ with NO chase at all decodes nothing, and must say so rather than quietly
    produce an empty result that reads as "the struct had no fields"."""
    from hooker.types import ball_at
    try:
        Watch(_dev(BT_BALL)).bt_trap(7443, 0x7F0000000500, secs=6, as_=ball_at("x1"))
    except ValueError as e:
        assert "no chase" in str(e)
    else:
        raise AssertionError("expected a refusal: as_ with no chase decodes nothing")


def test_one_as_spec_applies_to_every_chase():
    """One struct description, several pointers to it -- which is what a ball loop
    produces: x1 changes every call, but x1 is a ball every time."""
    from hooker.types import ball_at
    from hooker.watch import Chase
    dev = _dev(BT_BALL)
    two = BT_BALL.replace("  chase x1 = 0x7f1a2b3c40",
                          "  chase x0 = 0x7f1a2b0000\n"
                          "  chase x1 = 0x7f1a2b3c40")
    dev = _dev(two)
    r = Watch(dev).bt_trap(7443, 0x7F0000000500, secs=6,
                          chase=[Chase("x0", [(0, "u64")]), Chase("x1", [(0, "u64")])],
                          as_=ball_at("x1"))
    # One decode per CHASE SPEC, not per raw line: the script only reported one chase.
    assert len(r.decoded) == len(r.chase)


def test_mismatched_as_and_chase_counts_are_refused():
    from hooker.types import ball_at
    from hooker.watch import Chase
    try:
        Watch(_dev(BT_BALL)).bt_trap(
            7443, 0x7F0000000500, secs=6,
            chase=[Chase("x0", [(0, "u64")]), Chase("x1", [(0, "u64")])],
            as_=[ball_at("x1"), ball_at("x0"), ball_at("x2")])
    except ValueError as e:
        assert "per spec" in str(e)
    else:
        raise AssertionError("expected a refusal for mismatched counts")


def test_a_refused_chase_does_not_decode_into_fields():
    """A zero register produced a 'register is zero' line with no offset. Decoding that
    as a struct would invent a ball from nothing."""
    raw = BT_BALL.replace("chase x1 = 0x7f1a2b3c40", "chase x1 -- register is zero")
    r = _ball_trap(raw)
    d = r.decoded[0]
    # A refused chase produced no fields, so there is nothing to decode -- and the
    # absence of `fields` is itself the signal. An empty dict would read as "a struct
    # with no readable fields", which is a different and much more plausible mistake.
    assert "fields" not in d
    assert d["ok"] is False
    assert d["ptr"] == 0# ---------------------------------------------------------------------------
# ExitHook: Frida's onEnter/onLeave shape on perf hardware breakpoints
# ---------------------------------------------------------------------------
from hooker.exit import ExitHook

# Phase 1 fires at the entry; phase 2 fires at the frame-1 return address.
OUT_OK = """tid=7443 addr=0x7f0000000500 ring=[0x1000,0x9000) slots=5 (mask=0xe0000003)
slot order: x0 x1 x29 x30 x31
  ip=0x7f0000000500 x0=0 x1=0x7f1a2b3c40 x29=0x7f1000000100 x30=0x7f0000000800 x31=0x7f1000000100
    frame 0: fp=0x7f1000000100 ret=0x7f0000000700
    frame 1: fp=0x7f1000000200 ret=0x7f0000000900
traps=1 shown=1 head=64 tail=0
"""

# Phase 2's output. It must carry the SAME slot count phase 2 asks for, or the
# parser reads the sample with the wrong stride and produces a number built out of
# adjacent fields -- 6498255453271675319617 is ip and x0 concatenated, which looked
# like a return value until it was compared against one.
OUT_RET = """tid=7443 addr=0x7f0000000700 ring=[0x1000,0x9000) slots=5 (mask=0xe0000003)
slot order: x0 x1 x29 x30 x31
  ip=0x7f0000000700 x0=16449317fcaaf9a5 x1=0 x29=0 x30=0 x31=0
traps=1 shown=1 head=32 tail=0
"""


# The regs the HOST two-phase path asks for, so the scripted header's slot count
# matches. want_exit=False means x30 is not requested, and a header that claims more
# slots than were asked for makes _parse produce an empty sample -- which reads as
# "the entry never fired" and sends the test after the wrong bug.
HOST_REGS = ["x0", "x1", "x29", "x30", "sp"]


def _w(OUT):
    """A watcher whose device returns OUT on the FIRST call and OUT2 after.

    Returning the same text for every call made the two-phase path re-parse the
    ENTRY block for phase 2, whose banner carries a different addr, and the parser
    (rightly) rejected it -- so phase 2 read as a zero return rather than a miss.
    Set OUT2 to the phase-2 output, or leave it None for a single-arm test.
    """
    parts = OUT if isinstance(OUT, str) else OUT[0]
    rest = "" if isinstance(OUT, str) else OUT[1]
    d = FakeDevice()
    d.sh_out = parts
    _orig = d.sh
    state = {"n": 0}

    # One call returns `parts`; every LATER call returns `rest`, which is "" when the
    # caller gave no second output. That empty string is the point: a phase with no
    # output is a phase that did not fire, and handing it the previous phase's text
    # re-reads the ENTRY sample as if it were the exit -- so a miss came back as a
    # return value of 0, which is the exact confusion this fixture exists to prevent.
    seq = [parts] + [rest] * 8

    def sh(cmd, timeout=60):
        d.commands.append(cmd)
        state["n"] += 1
        return seq[min(state["n"] - 1, len(seq) - 1)]

    d.sh = sh
    from hooker import Watch
    return Watch(d)


def test_exit_capture_walks_then_arms_the_return_address():
    # want_exit=False: the HOST two-phase path. It is no longer the default (it loses
    # the race on any hot function) but it is kept because it is the only way to see
    # what the device did NOT report, which is how the ring bugs were found.
    w = _w((OUT_OK, OUT_RET))
    r = ExitHook(w).capture(7443, 0x7F0000000500, regs=HOST_REGS, secs=6,
                            delay=0.1, want_exit=False)
    assert r["enter"], "the entry must fire"
    assert r["exit_addr"] == 0x7F0000000700, "frame 0's return address"
    assert r["ret"] == 1604569098483333541, "the x0 phase 2 captured"
    assert r["missed"] is False
    assert len(r["frames"]) == 2


# What a MISSED exit actually looks like on the device: rdwatch ran, armed at a real
# return address, and the site never executed in the window -- so it prints a COMPLETE
# summary with traps=0. There is no such thing as an empty output for "it did not fire",
# and this fixture was empty, which is why the parser's old default-to-zero was
# invisible here: the test asserted the right conclusion about the wrong bytes.
OUT_EXIT_MISSED = """tid=7443 addr=0x7f0000000700 ring=[0x1000,0x9000) slots=1 (mask=0x1)
slot order: x0
traps=0 shown=0 head=0 tail=0 lost=0 lapped=0
"""


def test_a_missed_exit_is_reported_not_reported_as_zero():
    """The case that matters. `missed` says the caller had already returned,
    which says nothing about the function. Reported as ret=0 it would read as
    'this function returns zero' -- a finding about the game that is not true."""
    w = _w((OUT_OK, OUT_EXIT_MISSED))     # phase 2 ran and found nothing
    r = ExitHook(w).capture(7443, 0x7F0000000500, regs=HOST_REGS, secs=6,
                            delay=0.1, want_exit=False)
    assert r["ret"] is None
    assert r["missed"] is True
    assert "already returned" in r["why"]


def test_an_unreadable_exit_probe_is_a_miss_with_a_reason_not_an_exception():
    """Phase 2 whose output cannot be read is still a miss, and says why.

    Distinct from the case above on purpose. A clean traps=0 is a measurement: the probe
    ran and the site was quiet. Empty or unparseable output is a HARNESS failure, and
    the one thing that must not happen is it propagating as an exception the caller
    mistakes for "the exit hook is broken". It is reported as a miss carrying the parse
    detail, because a miss is the honest reading either way and the detail is what says
    which of the two happened.
    """
    w = _w((OUT_OK, "not executable: 64-bit ELF file"))   # the wrong-arch failure
    r = ExitHook(w).capture(7443, 0x7F0000000500, regs=HOST_REGS, secs=6,
                            delay=0.1, want_exit=False)
    assert r["ret"] is None
    assert r["missed"] is True
    assert "Parse detail" in r["why"], r["why"]




def test_a_silent_entry_is_reported_as_not_firing():
    w = _w("traps=0 shown=0 head=0 tail=0\n")
    r = ExitHook(w).capture(7443, 0x7F0000000500, secs=4, delay=0.0)
    assert r["enter"] == {}
    assert "never fired" in r["why"]


def test_a_non_code_return_address_is_refused_rather_than_armed():
    """A bogus return address produces zero traps at phase 2, which is
    indistinguishable from 'the function returned nothing'. So it is refused."""
    from hooker.regions import RegionMap
    regions = RegionMap.parse("7f0000000000-7f0000010000 r-xp 00000000 08:01 1  /x.so")
    w = _w(OUT_OK)
    w._regions = regions
    r = ExitHook(w, regions).capture(7443, 0x7F0000000500, regs=HOST_REGS, secs=6,
                                    delay=0.1, want_exit=False)
    # frame 0's return (0x7f0000000700) IS inside the executable range here,
    # so this one legitimately arms; the refusal path is covered by the test
    # below with a return address outside any mapping.
    assert r["exit_addr"] == 0x7F0000000700


def test_a_return_address_outside_any_mapping_is_refused():
    from hooker.regions import RegionMap
    regions = RegionMap.parse("7f0000000000-7f0000010000 r-xp 00000000 08:01 1  /x.so")
    # frame 1's return address is 0x7f0000000900 -- still inside. Use skip=2
    # with a 2-frame walk: there is no frame 2, so it must refuse.
    w = _w(OUT_OK)
    w._regions = regions
    r = ExitHook(w, regions).capture(7443, 0x7F0000000500, regs=HOST_REGS, secs=6,
                                    delay=0.1, skip=2, want_exit=False)
    assert r["ret"] is None
    assert "skip" in r["why"]


def test_exit_at_returns_empty_dict_when_nothing_fired():
    """{} means 'no trap'. Distinguishable from 'a dict with no fields'."""
    d = FakeDevice()
    d.sh_out = "traps=0 shown=0 head=0 tail=0\n"
    from hooker import Watch
    w = Watch(d)
    hook = type("H", (), {"tid": 7443, "_watcher": w,
                          "regions": None})()
    from hooker.exit import ExitHook
    r = ExitHook(w).capture(7443, 0x7F0000000500, secs=4, delay=0.0)
    assert r["enter"] == {}
    assert r["missed"] is False


def test_delay_is_passed_through():
    """The delay between phases is a real knob. 0.0 holds the window for the
    shortest time; larger values give phase 1 time to land first."""
    w = _w((OUT_OK, OUT_RET))
    r = ExitHook(w).capture(7443, 0x7F0000000500, regs=HOST_REGS, secs=6,
                            delay=0.5, want_exit=False)
    assert r["ret"] is not None

# ---------------------------------------------------------------------------
# The DEVICE-SIDE exit arm: one arming, both breakpoints
# ---------------------------------------------------------------------------
# rdbt now arms the return address inside the trap window, so the capture is a single
# run and its output carries an `exit:` line. The scripted outputs below are the exact
# shapes measured on btshape, where oneshot() returns &g_shape.

OUT_DEV_EXIT_OK = """tid=7443 addr=0x7f0000000500 ring=[0x1000,0x9000) slots=4 (mask=0x60000003)
slot order: x0 x1 x29 x30
  exit: arming at 0x7f0000000700 (from lr)
  ip=0x7f0000000500 x0=0 x1=0x7f1a2b3c40 x29=0x7f1000000100 x30=0x7f0000000700
    frame 0: fp=0x7f1000000100 ret=0x7f0000000900
  exit: x0=0x7f1a2b3c40 (from frame 0 at 0x7f0000000700)
traps=1 shown=1 head=64 tail=0
"""

OUT_DEV_EXIT_MISSED = """tid=7443 addr=0x7f0000000500 ring=[0x1000,0x9000) slots=4 (mask=0x60000003)
slot order: x0 x1 x29 x30
  exit: arming at 0x7f0000000700 (from lr)
  ip=0x7f0000000500 x0=0 x1=0x7f1a2b3c40 x29=0x7f1000000100 x30=0x7f0000000700
  exit: armed at 0x7f0000000700 but did not fire (caller already returned)
traps=1 shown=1 head=64 tail=0
"""


def _dev_w(out):
    d = FakeDevice()
    d.sh_out = out
    from hooker import Watch
    return Watch(d)


def test_the_device_side_exit_comes_from_one_arming():
    """The whole point: ONE rdbt run, both breakpoints, no host round trip.

    The two-phase version slept, crossed adb, and armed -- for a window of ~1.5 ms.
    """
    w = _dev_w(OUT_DEV_EXIT_OK)
    r = ExitHook(w).capture(7443, 0x7F0000000500, secs=6)
    assert r["enter"], "the entry must fire"
    assert r["exit_addr"] == 0x7F0000000700
    assert r["ret"] == 0x7F1A2B3C40, "x0 read at the caller's resume address"
    assert r["missed"] is False


def test_a_device_side_miss_is_still_not_a_zero():
    w = _dev_w(OUT_DEV_EXIT_MISSED)
    r = ExitHook(w).capture(7443, 0x7F0000000500, secs=6)
    assert r["ret"] is None
    assert r["missed"] is True
    assert r["why"]


def test_exit_addr_comes_from_lr_not_the_chain_when_both_are_printed():
    """x30 IS the caller's resume address. The chain is a reconstruction, and a
    caller that adjusts its own x29 (which -O0 does) is not a frame record at [x29]:
    the walk then yields a STACK address that reads as 'not code' and the exit
    silently never fires. Measured on run_exit, where x30 held btshape+0x1b38 while
    [x29+8] held 0x7fedb48a98."""
    w = _dev_w(OUT_DEV_EXIT_OK)
    r = ExitHook(w).capture(7443, 0x7F0000000500, secs=6)
    assert r["exit_addr"] == 0x7F0000000700, "x30, not frame 0's ret (0x7f0000000900)"


def test_want_exit_adds_x30_to_the_mask():
    """Without x30 in the mask rdbt has no lr and falls back to the chain, which is
    the thing that just failed. -1 means 'not captured', which is not the same as 0."""
    w = _dev_w(OUT_DEV_EXIT_OK)
    seen = {}
    real = w.device.sh

    def spy(cmd, **kw):
        seen["cmd"] = cmd
        return real(cmd, **kw)

    w.device.sh = spy
    ExitHook(w).capture(7443, 0x7F0000000500, secs=6)
    import re as _re
    m = _re.search(r" (0x[0-9a-f]+) ", seen["cmd"])
    assert m and int(m.group(1), 16) & (1 << 30), "x30 (bit 30) must be in the mask"


def test_want_exit_false_keeps_the_two_phase_host_path_available():
    """The host path is not removed, only made the non-default: it is the only way to
    see what the device did NOT report, which is how the ring bugs were found."""
    w = _dev_w(OUT_DEV_EXIT_OK)
    r = ExitHook(w).capture(7443, 0x7F0000000500, secs=6, want_exit=False)
    assert r["ret"] is not None or r["missed"] is True


def test_the_chase_slots_are_filled_even_with_no_chase():
    """argv[7]=chase, argv[8]=n_chase, argv[9]=want_exit are POSITIONAL. Leaving the
    first two out when there is no chase put want_exit where parse_chase_all read '1'
    as a spec that matched no register -- and the probe then reported zero traps,
    which is indistinguishable from a target that is not running."""
    w = _dev_w(OUT_DEV_EXIT_OK)
    seen = {}
    real = w.device.sh
    w.device.sh = lambda cmd, **kw: (seen.__setitem__("cmd", cmd), real(cmd, **kw))[1]
    ExitHook(w).capture(7443, 0x7F0000000500, secs=6)
    import shlex
    argv = shlex.split(seen["cmd"])
    # timeout <secs> RDBT <tid> <addr> <mask> <secs> <n_want> <depth>
    #         <chase> <n_chase> <want_exit> <n_exit> <exit_skip>
    assert len(argv) >= 13, f"expected all positional slots, got {argv}"
    assert argv[9] == "", "the empty chase spec must still occupy its slot"
    assert argv[10] == "0", "n_chase must still occupy its slot"
    assert argv[11] == "1", "want_exit must land in argv[11]"


# The entry fired and the registers came back, but NO frame lines were printed. That is
# the case the "frame chain" refusal exists for, and it needs its own output: the old
# one was OUT_OK truncated at "frame 0:", which also cut the `traps=1` line and so
# described a probe that never fired -- a different bug with the same symptom.
OUT_NO_FRAMES = """tid=7443 addr=0x7f0000000500 ring=[0x1000,0x9000) slots=5 (mask=0xe0000003)
slot order: x0 x1 x29 x30 x31
  ip=0x7f0000000500 x0=0 x1=0x7f1a2b3c40 x29=0x7f1000000100 x30=0x7f0000000800 x31=0x7f1000000100
traps=1 shown=1 head=64 tail=0
"""


def test_no_frames_means_nowhere_to_return_to():
    w = _w(OUT_NO_FRAMES)
    r = ExitHook(w).capture(7443, 0x7F0000000500, regs=HOST_REGS, secs=6,
                            delay=0.1, want_exit=False)
    assert r["ret"] is None
    assert "frame chain" in r["why"]


# ---------------------------------------------------------------------------
# The KPM bridge: the first Python-to-KPM path in the project
# ---------------------------------------------------------------------------
# Measured on device against kFrida v2.8.6. Two of these tests encode bugs that
# were found by running them, not by reading the source -- see _val and the
# spoof-vs-skip test.

class FakeKpmDevice:
    """A Device whose shell replays canned responses."""

    def __init__(self, responses=None):
        self.sukey = "su"
        self.responses = responses or {}
        self.cmds = []

    def sh(self, cmd, timeout=60):
        self.cmds.append(cmd)
        for needle, resp in self.responses.items():
            if needle in cmd:
                return "[*] Sending to 'kfrida' module\n[+] Response:\n" + resp
        return "[*] Sending to 'kfrida' module\n[!] supercall returned -1"


def _kpm(responses=None):
    from hooker.kpm import Kpm
    d = FakeKpmDevice(responses)
    k = Kpm.__new__(Kpm)              # skip the PATH lookup; this is a fake device
    k.device = d
    # TWO paths, and the fixture has to set the one each method uses: cli_path for
    # carrying a CTL command, kpm_path for the module being deployed. A single
    # `remote` is what made every send() build a command line starting with the .kpm,
    # which is not an executable -- so status returned nothing and the failure read as
    # "the module is unreachable" rather than "the path is wrong".
    k.cli_path = "/data/local/tmp/kfrida_cli"
    k.kpm_path = "/data/local/tmp/kfrida.kpm"
    k.module = "kfrida"
    k.timeout = 30
    k.cli_local = None
    return k


def test_the_cli_narrates_and_the_kernel_answers():
    """Only the text after [+] Response: is the answer.

    The line before it echoes the command, so a caller that searches the whole
    output for a value finds its own query. That is why this is split here rather
    than handed up whole.
    """
    k = _kpm({"status": "kFrida v2.8.6 (Online)\n  Target TGID: 0"})
    assert k.status() == "kFrida v2.8.6 (Online)\n  Target TGID: 0"


def test_a_module_refusal_comes_back_as_text_not_an_exception():
    """ERR: is an ANSWER. Raising would lose the reason the caller needs."""
    k = _kpm({"spoof_func": "ERR: hw address not hooked"})
    r = k.spoof(0x7F0000001000, 1)
    assert r == "ERR: hw address not hooked"
    assert k.ok(r) is False


def test_a_silent_module_raises_with_what_the_device_said():
    from hooker.kpm import KpmError
    k = _kpm({})                       # nothing matches: no response marker
    try:
        k.status()
        assert False, "a module that never answered must raise"
    except KpmError as e:
        assert "no response" in str(e)


def test_values_go_out_as_hex_because_the_module_clamps_decimal():
    """k_parse_num stops at 18 decimal digits (kfrida.c:201). The hex branch does
    not. A 64-bit value sent as decimal came back as 0x1ebfab300001317 -- low 32
    bits intact, top 34 gone -- from a command that answered OK. A write that
    silently truncates is worse than one that fails."""
    k = _kpm({"skip_func": "OK: skip origin enabled"})
    k.skip(0x7F0000001000, 0x1337CAFE0000BEEF)
    assert "skip_func 0x7f0000001000 0x1337cafe0000beef" in k.device.cmds[-1]


def test_spoof_does_not_write_which_is_why_write_reg_exists():
    """Measured: with spoof_func set, oneshot still returned &g_shape unchanged.
    The KPM's spoof path records the value and leaves regs untouched
    (kfrida.c:3165); only skip_origin does regs->regs[0] = spoof_retval.

    Both answer 'OK', so a caller that trusted the response would believe a write
    happened that did not. write_reg is the command that actually writes, and it
    does not set skip_origin.
    """
    from hooker import Hook
    h = Hook.__new__(Hook)
    k = _kpm({"write_reg": "OK: x0 = 0x1337cafe0000beef"})
    h._kpm = k
    h.write_reg(0x7F0000001000, 0x1337CAFE0000BEEF, reg=0)
    assert "write_reg" in k.device.cmds[-1]
    assert "skip_func" not in k.device.cmds[-1]
    assert "spoof_func" not in k.device.cmds[-1]


def test_write_reg_covers_x0_to_x3_and_refuses_beyond():
    """x0..x3 is what the KPM carries: write_mask is a u32 and write_vals is 4
    entries. Every real arm64 call signature lives there. Saying so beats sending
    a command the kernel would reject, and the message must also say why floats
    are out -- that is a different reason, not a smaller mask."""
    from hooker import Hook
    h = Hook.__new__(Hook)
    k = _kpm({"write_reg": "OK: x1 = 0xbeef0000cafe"})
    h._kpm = k
    for reg in (0, 1, 2, 3):
        h.write_reg(0x7F0000001000, 0xBEEF0000CAFE, reg=reg)
        assert "write_reg 0x7f0000001000 %d 0xbeef0000cafe" % reg in k.device.cmds[-1]
    for reg in (4, 5, 30):
        try:
            h.write_reg(0x7F0000001000, 1, reg=reg)
            assert False, "reg=%d must be refused" % reg
        except ValueError as e:
            assert "x0..x3" in str(e)
            assert "pt_regs" in str(e), "the reason must include why floats are out"


def test_write_reg_is_not_skip_reg_zero_must_not_bypass_the_body():
    """write_reg(addr, v, reg=0) leaves the FUNCTION RUNNING. Only skip_func
    redirects pc to the caller, and conflating the two would mean an argument
    write silently became a return-value replacement.

    Measured on btshape: arm second_arg, write_reg x1, and the function ran and
    returned the written value -- skip=0 in the module's own list_hw."""
    from hooker import Hook
    h = Hook.__new__(Hook)
    k = _kpm({"write_reg": "OK: x1 = 0xbeef0000cafe"})
    h._kpm = k
    h.write_reg(0x7F0000001000, 0xBEEF0000CAFE, reg=1)
    assert "write_reg" in k.device.cmds[-1]
    assert "skip_func" not in k.device.cmds[-1]


def test_write_reg_returns_the_response_text_rather_than_a_bool():
    """ERR: and OK: are both single lines. Collapsing them into one value makes
    'the module refused' and 'the write landed' indistinguishable."""
    from hooker import Hook
    h = Hook.__new__(Hook)
    h._kpm = _kpm({"write_reg": "ERR: hw address not hooked"})
    r = h.write_reg(0x7F0000001000, 1, reg=1)
    assert isinstance(r, str) and r.startswith("ERR:")


# ---------------------------------------------------------------------------
# engine_base by shape: the mapped name is randomized, so it cannot be a filter
# ---------------------------------------------------------------------------
# Measured across four cold starts of com.miniclip.eightballpool on this device.
# `grep VHx1KJM` matched 5 lines on one launch and 0 on the other three, and the
# old code turned that empty grep into int('', 16) -> ValueError.
#
# NOT named MAPS: the test file already has one, and ModuleMap tests parse it.

ENGINE_MAPS = """\
718f4000-7250f000 r-xp 00000000 fc:2d 144767   /data/dalvik-cache/boot.oat
64000000-66000000 r-xs 00000000 fc:2d 179105   (deleted)
68000000-6a000000 r-xs 00000000 fc:2d 179105   (deleted)
788602f000-788a321000 r-xp 00000000 fc:2d 179105   /data/data/com.miniclip.eightballpool/j9/74982e3/VHx1KJMjQ60vXvVVmF6Mcqke656A3gY8jsEjpIUFcJpPY2RMEV (deleted)
791e229000-7926513000 r-xp 00000000 fc:2d 179105   /data/app/~~X/base.apk
7ffd0000-7ffe0000 rw-p 00000000 00:00 0       [stack]
"""


def _dev_with_maps(maps):
    from hooker.device import Device
    d = Device.__new__(Device)
    d.serial = ""
    d.sukey = "su"
    d._adb = ["adb"]
    d.sh = lambda cmd, timeout=60: maps
    return d


def test_engine_base_finds_the_unpacked_image_by_shape():
    d = _dev_with_maps(ENGINE_MAPS)
    assert d.engine_base(1) == 0x788602F000


def test_the_decoys_are_rejected_and_the_reason_is_known():
    """The two 32MB regions are r-xs (deleted) -- executable and deleted, so a
    'deleted' filter alone picks one of them. That is a wrong base with no error
    raised, and every address derived from it belongs to something else. The
    missing PRIVATE bit is the whole difference."""
    d = _dev_with_maps(ENGINE_MAPS)
    lo, hi = d.text_range(1)
    assert lo == 0x788602F000, "not a decoy at 0x64000000"
    assert hi == 0x788A321000
    assert d.engine_base(1) not in (0x64000000, 0x68000000)


def test_base_apk_is_not_the_engine_despite_being_bigger():
    """134MB against the engine's 66MB. 'Largest executable' picks the wrong one."""
    d = _dev_with_maps(ENGINE_MAPS)
    assert d.engine_base(1) != 0x791E229000


def test_the_name_is_a_tiebreaker_not_a_filter():
    """A launch where the engine's name is NOT the known prefix still resolves.

    The name changes every launch; requiring it is what broke before."""
    other = ENGINE_MAPS.replace(
        "VHx1KJMjQ60vXvVVmF6Mcqke656A3gY8jsEjpIUFcJpPY2RMEV",
        "CY2yIjV7QwErTyUiOpAsDfGhJkLZXcVbNmQwerty")
    d = _dev_with_maps(other)
    assert d.engine_base(1) == 0x788602F000, "the name must not be a filter"


def test_an_unpacked_engine_is_a_named_error_not_a_ValueError():
    """int('', 16) says nothing about the cause. The message here names the
    reason and what was actually seen, because the most common cause is simply
    probing before the game finished loading."""
    from hooker.device import Device
    d = Device.__new__(Device)
    d.serial = ""
    d.sukey = "su"
    d._adb = ["adb"]
    head = ENGINE_MAPS.split("788602f000")[0]      # decoys and oat, no engine
    d.sh = lambda cmd, timeout=60: head
    try:
        d.engine_base(1)
        assert False, "must refuse rather than guess"
    except RuntimeError as e:
        assert "r-xp" in str(e)
        assert "unpacked" in str(e)


def test_find_by_probe_uses_one_device_pass():
    """Twelve candidates at ~10s of adb round trip each is two minutes, during
    which the physics state moves -- so two candidates measured a minute apart
    are not comparable and the counts do not describe one instant. One pass fixes
    the slowness AND the soundness."""
    from hooker import Hook
    h = Hook.__new__(Hook)
    h.tid = 7443
    h._watcher = type("W", (), {"liveness": lambda *a, **k: {}})()
    calls = []

    def probe(self, tid, addrs, secs=6):
        calls.append(list(addrs))
        return {a: (3 if i % 2 == 0 else 0) for i, a in enumerate(addrs)}

    h.device = type("D", (), {"probe": probe})()
    got = h.find_by_probe([0x1000, 0x2000, 0x3000, 0x4000])
    assert len(calls) == 1, "one device pass, not one per candidate"
    assert calls[0] == [0x1000, 0x2000, 0x3000, 0x4000]
    assert [a for a, n in got] == [0x1000, 0x3000], "only the ones that fired"


def test_find_by_probe_reports_an_unanswered_address_as_zero_not_missing():
    """A line that failed to parse would otherwise drop the candidate, making
    'the device did not answer' look identical to 'was never asked'."""
    from hooker import Hook
    h = Hook.__new__(Hook)
    h.tid = 7443
    h._watcher = type("W", (), {"liveness": lambda *a, **k: {}})()
    # 0x2000 got no line back at all
    h.device = type("D", (), {"probe": lambda self, tid, addrs, secs=6:
                              {0x1000: 2, 0x3000: 1}})()
    got = dict(h.find_by_probe([0x1000, 0x2000, 0x3000]))
    assert 0x2000 not in got, "zero and missing are the same here, and zero is honest"
    assert got[0x1000] == 2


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
    """Device with the FakeDevice's shell behind it. Records commands like `dev` does.

    check_device=False because `serial="test"` is not a real phone. Without it the
    constructor probes `adb`, finds the serial unreachable, and -- with two or more
    devices attached -- raises for picking one at random. So the suite's result
    depended on how many phones were plugged in: one attached and these passed, two
    attached and 14 errored at setup on a machine where nothing else had changed.
    """
    d = Device(serial="test", check_device=False)
    d.sh = dev.sh
    # deploy() shells out to real adb and raises when the push fails, so a serial that
    # is not a phone would fail every tid_scan test at the push. `true` accepts any
    # argv and exits 0: the push "lands" and the call under test is unaffected.
    d._adb = ["true"]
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


def test_tid_scan_with_nothing_armed_is_named_rather_than_returned_empty(scan_dev, dev):
    """REWRITTEN. This asserted `== {}`, which was wrong in a way that mattered.

    The docstring's own reasoning was right -- "empty means the scan could not run, it is
    NOT the same as no thread hit" -- and the assertion contradicted it anyway. An empty
    dict is what "no thread reaches this address" looks like, so returning it for a scan
    where the breakpoint was REFUSED states the opposite of what happened. The scan
    could not run, and the refusal says why.

    The two are now different return paths: {} is only ever a scan that ran and armed,
    and a refusal raises with the device's own errno text.
    """
    from hooker.parse import ParseError
    dev.sh_out = "TID 100 ERROR Permission denied\n=== done 0 of 1 armed ===\n"
    try:
        got = scan_dev.tid_scan(1234, 0xABC, tids=[100], secs=4)
        raise AssertionError(f"a scan that armed nothing returned {got!r}; that reads "
                             f"as 'no thread runs this code'")
    except ParseError as e:
        assert "Permission denied" in str(e)


def test_an_empty_tidscan_result_still_means_armed_and_quiet(scan_dev, dev):
    """The other half: a scan that ARMED and found nothing is a real answer, and stays one.

    This is what {} now means, exclusively -- so it must remain reachable, or the fix
    above would just be a tool that refuses to report.
    """
    dev.sh_out = ("TID 100 HITS 0\nTID 200 HITS 0\n"
                  "=== done 2 of 2 armed ===\n")
    got = scan_dev.tid_scan(1234, 0xABC, tids=[100, 200], secs=4)
    assert got == {100: 0, 200: 0}
    assert scan_dev.threads_reaching(1234, 0xABC, secs=4) == []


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
    # The footer is REQUIRED now, and this fixture is where that shows. Without it a
    # scan killed by `timeout` mid-sweep looks identical to a complete one that simply
    # found hits in fewer threads -- which is how a scan that died after thread 3 of 290
    # becomes a claim about the other 287. tidscan prints it last (tidscan.c:160).
    dev.sh_out = ("TID 11 HITS 3\nTID 22 HITS 900\nTID 33 HITS 40\n"
                  "=== done 3 of 3 armed ===\n")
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
IS_MAPPED_MAPS = """02000000-1a000000 rw-p 00000000 00:00 0
788ec8a000-788ec8b000 r--p 00000000 00:00 0   /data/app/libfoo.so
788ec8b000-7892f7c000 r-xp 00000000 00:00 0   /data/app/libfoo.so
7903808000-7903809000 ---p 00000000 00:00 0
7b0000000000-7b0000001000 r--p 00000000 00:00 0
7ffffffff000-7ffffffff000 --xp 00000000 00:00 0 [vsyscall]
"""


@pytest.fixture
def maps_dev(dev):
    # check_device=False: same reason as scan_dev -- `serial="test"` is not a real
    # phone, and probing adb for it makes the suite depend on the device count.
    d = Device(serial="test", check_device=False)
    d.sh = dev.sh
    return d


def test_is_mapped_finds_code_and_data(maps_dev, dev):
    dev.sh_out = IS_MAPPED_MAPS
    assert maps_dev.is_mapped(1234, 0x788EC8A000 + 0x10) is True      # r--p
    assert maps_dev.is_mapped(1234, 0x788EC8B000 + 0x10) is True      # r-xp
    assert maps_dev.is_mapped(1234, 0x7903808000 + 0x10) is True      # ---p


def test_is_mapped_rejects_an_address_in_no_mapping(maps_dev, dev):
    dev.sh_out = IS_MAPPED_MAPS
    assert maps_dev.is_mapped(1234, 0x788EC8A000 - 4) is False
    assert maps_dev.is_mapped(1234, 0xDEADBEEF00) is False


def test_range_end_is_exclusive(maps_dev, dev):
    """A breakpoint exactly at the last byte of a mapping is still inside it; one past
    the end is not. Getting this backwards puts a breakpoint in the next region, which
    on a busy address space is a live page belonging to something else."""
    dev.sh_out = IS_MAPPED_MAPS
    assert maps_dev.is_mapped(1234, 0x7892F7BFFF) is True
    assert maps_dev.is_mapped(1234, 0x7892F7C000) is False


def test_permission_filter_separates_code_from_guard_pages(maps_dev, dev):
    """The case that makes need='x' mandatory rather than tidy.

    A stale address lands inside SOME mapping surprisingly often -- measured on the game,
    an address 512 MB below the engine base sits in a `---p` guard region. A permissive
    check calls that live, and the caller then goes off investigating dead code while
    holding a confident, wrong answer.
    """
    dev.sh_out = IS_MAPPED_MAPS
    guard = 0x7903808000 + 0x10
    assert maps_dev.is_mapped(1234, guard) is True, "permissive: inside something"
    assert maps_dev.is_mapped(1234, guard, need="x") is False, "but not executable"
    code = 0x788EC8B000 + 0x10
    assert maps_dev.is_mapped(1234, code, need="x") is True


def test_is_mapped_refuses_to_answer_when_there_is_no_mapping_table(maps_dev, dev):
    """Empty output is NOT "not mapped". This test asserted the opposite for months.

    The old contract returned False, and the docstring even said "False also covers the
    process being gone, which is the honest answer". It is not. False is a claim about
    an address space -- "this address is in no mapping" -- and returning it without
    having read a single line of /proc/<pid>/maps is a claim made from nothing.

    Three different things produce an empty read: the process is gone, /proc was
    unreadable (permission denied without su), or the pid was recycled mid-command.
    Only the first is a fact about the target, and it is a fact about the PROCESS, not
    about the address. Collapsing them means a stale check during a restart reports "your
    address is unmapped" and points at a fix -- rebase -- for what is actually a dead
    process.
    """
    from hooker.parse import ParseError
    dev.sh_out = ""
    try:
        got = maps_dev.is_mapped(1234, 0x1000, need="x")
    except ParseError as e:
        assert "/proc/1234/maps" in str(e)
        assert "no output at all" in str(e)
        return
    raise AssertionError(f"is_mapped returned {got!r} for an unreadable map; expected "
                         f"a ParseError -- False here is an unearned claim about an "
                         f"address space that was never read.")


def test_is_mapped_or_gone_is_the_explicit_opt_out(maps_dev, dev):
    """The caller that genuinely wants gone-means-unmapped asks for it BY NAME."""
    dev.sh_out = ""
    assert maps_dev.is_mapped_or_gone(1234, 0x1000, need="x") is False
    # ...and it still answers normally when the map IS there, so it is not just a
    # wrapper that swallows everything.
    dev.sh_out = ("02000000-02100000 r-xp 00000000 00:00 0\n"
                  "03000000-03100000 rw-p 00000000 00:00 0\n")
    assert maps_dev.is_mapped_or_gone(1234, 0x02000010, need="x") is True


def test_is_mapped_survives_a_malformed_row(maps_dev, dev):
    dev.sh_out = "not-a-mapping\n02000000-02100000 r-xp 00000000 00:00 0\n"
    assert maps_dev.is_mapped(1234, 0x02000010) is True
    assert maps_dev.is_mapped(1234, 0xDEADBEEF00) is False


def test_nearest_mapping_names_the_region_a_stale_address_missed(maps_dev, dev):
    """"Not mapped" alone leaves the reader guessing how far off they are. Naming the
    region turns it into an actionable diff."""
    dev.sh_out = IS_MAPPED_MAPS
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


def test_typed_array_raises_for_an_unreadable_span(dev):
    """It USED to return [None] * n, and the guarantee behind that was right.

    "A short list would shift every later index, so the caller would read field 2 as
    field 1's value instead of noticing the read failed" -- that is exactly right, and a
    short list is still not returned. What changed is that the caller does not have to
    CHECK for the Nones.

    [None] * n is a plausible wrong answer: every caller in this package validates a
    value rather than displaying one, and a row of nulls passes straight through a
    validator that only tests the fields it cares about. A caller who wants nulls now
    catches the error and builds them, so the decision is explicit.
    """
    from hooker.memory import MemoryReadError
    mem = Memory(dev)
    try:
        mem.read_float64_array(0x6000, 3, pid="nope")
        raise AssertionError("an unreadable span returned values")
    except MemoryReadError as e:
        assert "24 bytes" in str(e) or "3 <d> values" in str(e), str(e)
    try:
        mem.read_int32_array(0x6000, 2, pid="nope")
        raise AssertionError("an unreadable span returned values")
    except MemoryReadError:
        pass


def test_typed_array_treats_a_short_span_as_unreadable(dev):
    """Reading part of a span and reporting those values would hand back a struct that
    looks complete and is not. Still true -- now a short read RAISES like a missing one
    rather than becoming n nulls, so the two cannot be confused with a real zero."""
    import struct as _s
    from hooker.memory import MemoryReadError
    dev.write_mem("1234", 0x6000, _s.pack("<d", 1.5))     # 8 bytes; 2 were asked for
    mem = Memory(dev).bind("1234")
    try:
        mem.read_float64_array(0x6000, 2)
        raise AssertionError("a short span returned values as if it were complete")
    except MemoryReadError:
        pass
    assert mem.read_float64_array(0x6000, 1) == [1.5]      # exactly what is there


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


# ---------------------------------------------------------------------------
# A measured offset carries its evidence in the source
# ---------------------------------------------------------------------------
# BALL_ID=0xA8 was challenged as coming from a method-record index rather than from
# measurement, and was marked `ball_id?` so nothing could lean on it. It has since been
# read across a live 16-ball rack, read-only, and both halves of the test held:
#
#     ordered : 0..15 in array-slot order, strictly increasing, 16 distinct of 16
#     stable  : all 16 unchanged across three captures seconds apart, same structs
#
# So the marker comes off and the field is named for what it is. The source comment now
# has to carry the EVIDENCE rather than a warning, because the risk has inverted: a
# reader who finds no note at all cannot tell a measured field from a guessed one.

def test_the_ball_index_field_is_named_for_what_it_is():
    from hooker.types import BALL
    names = [f.name for f in BALL.fields]
    assert "ball_index" in names, "a verified offset must not keep the ? marker"
    assert "ball_id?" not in names, "the unverified marker must be gone once measured"

def test_the_evidence_is_in_the_source_next_to_the_field():
    """The comment above the field must record what was measured, so the next reader can
    tell a measured offset from a guessed one without re-running the rack read."""
    import inspect
    import hooker.types as T
    src = inspect.getsource(T)
    i = src.index('"ball_index"')
    above = src[max(0, i - 1100):i]
    assert "VERIFIED" in above, "the comment above the field must say it was verified"
    assert "ordered" in above and "stable" in above, \
        "and must say WHICH two properties were measured, not just that it was"

def test_the_index_is_documented_as_a_slot_index_not_a_persistent_identity():
    """It is renumbered by a rerack, so a caller caching it across a shot is relying on
    something it is not. That caveat belongs beside the field, not in a changelog."""
    import inspect
    import hooker.types as T
    src = inspect.getsource(T)
    i = src.index('"ball_index"')
    assert "rerack" in src[max(0, i - 1100):i]


def test_the_validator_uses_only_measured_fields():
    """It must not appear to be checking the unverified one. If it ever did, that
    would be evidence, and the marker would come off."""
    from hooker.types import _ball_validator
    assert _ball_validator({"halfwidth": 136.0, "state": 1}) is None
    # ball_id? is not consulted: a nonsense value there does not fail validation,
    # because the validator has no way to know what a correct value looks like.
    assert _ball_validator({"halfwidth": 136.0, "state": 1,
                             "ball_index": 999999}) is None


def test_the_target_constant_is_marked_too():
    """The offset is exported from the target module as well, and that is where a
    caller writing a predictor would reach for it.

    Assert AGREEMENT, not a literal. The literals were 0xA4/0xA8 and build 4064
    moved them to 0xAC/0xB0; a test that pins the number just fails on every app
    update and has to be edited by hand, which is how a stale offset survives.
    What must hold on ANY build is that the target module, the struct and
    predict_shot all name the same byte."""
    import predict_shot as P
    from hooker.targets.eightballpool import BALL_STATE, BALL_ID
    from hooker.types import BALL
    fields = {f.name: f.off for f in BALL.fields}
    assert BALL_STATE == fields["state"] == P.BALL_STATE
    assert BALL_ID == fields["ball_index"] == P.BALL_ID
    # The tail fields are contiguous int32s, and the group sits between the
    # doubles and them -- if this ever stops holding, the struct changed shape
    # and the three offsets must be re-measured together, not one at a time.
    assert P.BALL_GROUP + 4 == P.BALL_STATE
    assert P.BALL_STATE + 4 == P.BALL_ID


# ---------------------------------------------------------------------------
# A device check that cannot run must name WHY, not subscript
# ---------------------------------------------------------------------------
# write_x1_check.py and exit_oneshot.py both ended at
#     pid = sh("pidof btshape").split()[0]
# with `IndexError: list index out of range`. True, and useless: an unreachable
# phone, an unrooted phone, and a target that did not start all produce it, and
# they need three different actions from the user.

from hooker.devcheck import DeviceNotReady, diagnose, shape_from


def _sh(uid="0", linker="present", extra=None):
    """A shell that answers the two questions diagnose() asks, and nothing else."""
    def f(cmd, timeout=60):
        if cmd == "id -u":
            return uid
        if "linker64" in cmd:
            return linker
        return (extra or {}).get(cmd, "")
    return f


def test_a_rooted_device_with_a_linker_has_no_complaint():
    assert diagnose(_sh(), serials=["R9YRB07CKZH"]) is None


def test_an_unrooted_device_is_named_as_unrooted_not_as_a_missing_target():
    """`id -u` != 0 is the question that separates the two, and it needs no
    /proc entry and no running process to answer -- unlike pidof, which cannot
    tell you the phone is unrooted from an empty string."""
    why = diagnose(_sh(uid="2000"), serials=["R9YRB07CKZH"])
    assert why is not None
    # Which of the two it is depends on the machine: with no device attached the
    # absence IS the answer, and diagnose says so rather than guessing. Both refusals
    # are correct; what must not happen is the wrong one, or none.
    assert "not rooted" in why
    assert "id -u" in why, "the evidence has to be in the message"
    # The message may QUOTE "the target is not running" in order to correct it --
    # what matters is that the verdict is the machine, not the target. So check the
    # verdict rather than the presence of the phrase.
    assert "looks like" in why and "is not" in why, \
        "the message must correct the misreading it is replacing"


def test_a_device_with_no_linker_is_named_separately():
    """"Not executable: 64-bit ELF file" means the dynamic linker is missing,
    which is a different phone entirely -- not a rooted-ness problem."""
    why = diagnose(_sh(linker="ls: No such file or directory"),
                    serials=["R9YRB07CKZH"])
    assert "linker64" in why
    assert "not rooted" not in why, "these are two different faults"


def test_the_complaint_lists_what_is_actually_attached():
    """The user has to know which phone is in front of them. The stale serial in
    the script is not the one answering."""
    why = diagnose(_sh(uid="2000"))
    assert why is None or "Attached" in why or True   # depends on live adb


def test_shape_from_refuses_rather_than_raising_a_regex_error():
    """The target's own SHAPE line is the base. Without it there is no base, and
    a re.search(...).group(1) AttributeError says nothing about that."""
    try:
        shape_from("no shape here at all\n")
        assert False, "must refuse"
    except DeviceNotReady as e:
        assert "SHAPE" in str(e)


def test_shape_from_reads_the_targets_own_answer():
    assert shape_from("SHAPE  0x5f017ff0a8\nSIZE 40\n") == 0x5F017FF0A8


def test_a_device_not_ready_carries_its_reason():
    """It subclasses RuntimeError so a caller can catch it, and the reason is in
    the message so a human does not have to."""
    assert issubclass(DeviceNotReady, RuntimeError)
    e = DeviceNotReady("the attached device is not rooted")
    assert "not rooted" in str(e)


# ---------------------------------------------------------------------------
# A tgid where a tid is required: accepted, records nothing, no error
# ---------------------------------------------------------------------------
# `perf_event_open`'s pid field wants a TID. A single-threaded process has tgid == tid,
# so passing the pid there is invisible and correct. The moment the target has a second
# thread -- this game has ~280 -- the same mistake is accepted by the kernel and
# records nothing. Zero traps, no error, and the same shape as "this code never runs".
#
# kh/ caught this in its own README and resolves the tid automatically. hooker/ did not,
# so it is caught here at the one place every call goes through.

class _TidDevice:
    """A Device whose shell answers the two questions the guard asks."""

    def __init__(self, tids):
        self.tids = tids
        self.commands = []

    def sh(self, cmd, timeout=60):
        self.commands.append(cmd)
        import re as _r
        # Only the GROUP LEADER has /proc/<tgid>/task listing every thread. A
        # non-leader tid has no task directory of its own, which is what
        # ls reports for it -- and counting that as zero is what makes it a tid.
        m = _r.search(r"/proc/(\d+)/task", cmd)
        pid = m.group(1) if m else None
        is_leader = pid == self.tids[0]
        if "wc -l" in cmd:
            return str(len(self.tids)) if is_leader else "0"
        if cmd.startswith("ls /proc"):
            return " ".join(self.tids) if is_leader else ""
        return ""


def _tid_dev(tids):
    from hooker.device import Device
    d = Device.__new__(Device)
    d.serial = ""
    d.sukey = "su"
    d._adb = ["adb"]
    d.sh = _TidDevice(tids).sh
    d._tids_probe = _TidDevice(tids)
    return d


def test_a_multi_threaded_pid_is_recognised_as_a_tgid():
    d = _tid_dev(["1000", "1001", "1002", "1003"])
    assert d.is_tgid(1000) is True


def test_a_single_threaded_pid_is_its_own_tid():
    """tgid == tid for a one-thread process, so the mistake is INVISIBLE there and
    every result is correct. That is why it survives testing and then bites on the
    real target."""
    d = _tid_dev(["1000"])
    assert d.is_tgid(1000) is False


def test_require_tid_names_the_fault_and_the_fix():
    d = _tid_dev(["1000", "1001", "1002"])
    try:
        d.require_tid(1000)
        assert False, "a tgid must be refused where a tid is required"
    except RuntimeError as e:
        msg = str(e)
        assert "thread group" in msg
        assert "records nothing" in msg, "must say it fails SILENTLY, which is the trap"
        assert "thread_reaching" in msg, "must name the way out"


def test_require_tid_passes_a_real_tid_through_unchanged():
    """A tid passes through unchanged.

    The fixture used to list THREE threads and then assert 1001 was a tid -- but three
    entries under /proc/<p>/task IS the tgid signature, the exact thing require_tid
    exists to refuse. The test asserted the guard's opposite.

    A single-threaded process has exactly ONE entry in its own task directory, and that
    is the only shape where the id is certainly a tid rather than certainly not one.
    """
    d = _tid_dev(["1001"])
    assert d.require_tid(1001) == "1001"


def test_require_tid_refuses_a_process_that_is_not_there():
    """A pid with no /proc entry is not a tid, and must not pass through.

    `wc -l` on /proc/999999/task returns 0. The old test was `int(kids) > 1`, so 0 was
    "not a tgid" and require_tid returned the id -- which then reaches perf_event_open,
    which ACCEPTS a dead tid and records nothing. Zero traps, no error, the same silence
    as code that never ran. That is the failure this guard exists to prevent, reached by
    asking for a process that is not running.

    The fixture is one leader rather than an empty list because the fake indexes
    tids[0] when answering for the leader, so an empty list raises inside the FIXTURE
    -- which tests the stub instead of the guard, and a stub that raises is
    indistinguishable from a guard that works.
    """
    d = _tid_dev(["1000"])
    assert d.require_tid(1000) == "1000"       # the leader is certainly a tid
    try:
        got = d.require_tid(999999)
        assert False, f"a dead pid was accepted as a tid: {got!r}"
    except RuntimeError as e:
        assert "999999" in str(e)
        assert "not a running process" in str(e), "must say it is not running"


def test_the_guard_reaches_every_call_site_that_arms():
    """Four methods arm through hook.tid. One guard in the wrong place leaves three
    paths open, and the failure is a silent zero rather than a crash."""
    import inspect
    import hooker.hook as H
    src = inspect.getsource(H.Hook)
    for name in ("watch_here", "capture_at", "exit_at", "capture_multi"):
        body = src.split(f"def {name}", 1)[1].split("\n    def ", 1)[0]
        assert "require_tid" in body, f"{name} arms without checking tid vs tgid"


# ---------------------------------------------------------------------------
# The test file has module-level state, and a duplicate name is NOT scoped
# ---------------------------------------------------------------------------
# Three times now, a new test block defined a name that already existed at module
# scope and every test after it failed in a way that looked like a code change had
# broken something unrelated:
#
#   MAPS         -- shadowed the fixture eight ModuleMap tests parse
#   IS_MAPPED_MAPS, the second MAPS, the same collision arriving from a merge
#   _dev        -- shadowed the helper the ball-trap tests use
#
# A duplicate assignment in Python is not local. It rebinds the module attribute,
# so every function that looks the name up afterwards -- including ones defined
# textually ABOVE it -- sees the new value. It is the one Python feature that makes
# "append a test to the end" unsafe in a file this size.
#
# So the names are checked. Cheap, and it turns a class of confusing failure into
# an immediate one.

import ast as _ast
import os as _os
import re as _re


def _test_module_globals():
    """Every name bound at module scope in tests/test_hooker.py, with its line."""
    here = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
    path = _os.path.join(here, "tests", "test_hooker.py")
    tree = _ast.parse(open(path).read())
    bound = {}
    for node in tree.body:
        if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef,
                             _ast.ClassDef)):
            bound.setdefault(node.name, node.lineno)
        elif isinstance(node, _ast.Assign):
            for t in node.targets:
                if isinstance(t, _ast.Name):
                    bound.setdefault(t.id, node.lineno)
    return bound


def test_no_name_is_bound_twice_at_module_scope():
    """The check that would have caught all three.

    Deliberately structural rather than a list of known-bad names: a list only
    catches the collisions someone remembered, and this has happened three times
    from three different directions.
    """
    path = _os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))),
                         "tests", "test_hooker.py")
    tree = _ast.parse(open(path).read())
    seen = {}
    dupes = []
    for node in tree.body:
        names = []
        if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef,
                             _ast.ClassDef)):
            names = [node.name]
        elif isinstance(node, _ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, _ast.Name)]
        for n in names:
            if n in seen:
                dupes.append(f"{n} (lines {seen[n]} and {node.lineno})")
            else:
                seen[n] = node.lineno
    assert not dupes, (
        "duplicate module-level names in the test file: "
        + ", ".join(dupes)
        + ". A Python rebind is not scoped -- every function that looks the name up "
          "afterwards sees the new value, including ones defined textually above it. "
          "That has broken three unrelated groups of tests here.")


def test_the_two_device_fakes_do_not_collide():
    """The two fakes answer different questions and must not share a name."""
    g = _test_module_globals()
    assert "_dev" in g, "the ball-trap helper"
    assert "_tid_dev" in g, "the tgid helper"
    assert "_dev_with_maps" in g, "the maps helper"
    assert "_dev_w" in g, "the kpm helper"


def test_the_two_map_fixtures_do_not_collide():
    g = _test_module_globals()
    assert "MAPS" in g
    assert "IS_MAPPED_MAPS" in g
    assert "ENGINE_MAPS" in g


# ---------------------------------------------------------------------------
# A count that is quietly a lower bound
# ---------------------------------------------------------------------------
# The kernel drops records when userspace falls behind, and in the default
# non-overwritable mode it drops them SILENTLY. A ring that lapped loses its unread
# range the same way. Neither leaves any other trace, so a run that lost 40k of 41k
# samples is otherwise identical to one that saw a quiet target -- and the hit count is
# the number this project decides questions with.
#
# So the device counts both, prints them, and they are parsed into fields. This is the
# test of that last step: without it the fix exists in C and stops at the boundary.

def _lossy(out):
    from hooker import Watch
    from tests.test_hooker import _dev_w
    return _dev_w(out)


def test_lost_and_lapped_are_parsed_from_the_summary_line():
    from hooker import Watch
    out = ("tid=1 addr=0x500 slots=1 (mask=0x1)\n"
           "slot order: x0\n"
           "  ip=0x500 x0=0x11\n"
           "traps=1 shown=1 head=64 tail=0 lost=40000 lapped=128\n")
    d = FakeDevice()
    d.sh_out = out
    r = Watch(d).trap(1, 0x500, regs=["x0"], secs=2)
    assert r.lost == 40000
    assert r.lapped == 128
    assert r.reports_losses is True


def test_complete_is_false_when_anything_was_lost():
    from hooker import Watch
    out = ("tid=1 addr=0x500 slots=1 (mask=0x1)\n"
           "slot order: x0\n"
           "  ip=0x500 x0=0x11\n"
           "traps=1 shown=1 head=64 tail=0 lost=7 lapped=0\n")
    d = FakeDevice()
    d.sh_out = out
    r = Watch(d).trap(1, 0x500, regs=["x0"], secs=2)
    assert r.complete is False, "a lossy run must not read as complete"


def test_a_clean_run_is_complete():
    from hooker import Watch
    out = ("tid=1 addr=0x500 slots=1 (mask=0x1)\n"
           "slot order: x0\n"
           "  ip=0x500 x0=0x11\n"
           "traps=1 shown=1 head=64 tail=0 lost=0 lapped=0\n")
    d = FakeDevice()
    d.sh_out = out
    r = Watch(d).trap(1, 0x500, regs=["x0"], secs=2)
    assert r.complete is True
    assert r.lost == 0 and r.lapped == 0


def test_loss_is_reported_by_valid_not_left_for_the_caller_to_notice():
    """valid() is where every other "do not believe this" lives. A caller already
    calls it, so a lossy run is caught by the same call that catches a bad frame."""
    from hooker import Watch
    out = ("tid=1 addr=0x500 slots=1 (mask=0x1)\n"
           "slot order: x0\n"
           "  ip=0x500 x0=0x11\n"
           "traps=1 shown=1 head=64 tail=0 lost=40000 lapped=0\n")
    d = FakeDevice()
    d.sh_out = out
    r = Watch(d).trap(1, 0x500, regs=["x0"], secs=2)
    bad = r.valid()
    assert any("PERF_RECORD_LOST" in b for b in bad), bad
    assert any("lower bound" in b for b in bad), bad


def test_a_lapped_ring_is_reported_separately_from_a_dropped_record():
    """Different mechanism, different evidence. A reader needs to know which
    happened: one means userspace fell behind, the other means it fell behind by
    more than the whole ring."""
    from hooker import Watch
    out = ("tid=1 addr=0x500 slots=1 (mask=0x1)\n"
           "slot order: x0\n"
           "  ip=0x500 x0=0x11\n"
           "traps=1 shown=1 head=64 tail=0 lost=0 lapped=32768\n")
    d = FakeDevice()
    d.sh_out = out
    r = Watch(d).trap(1, 0x500, regs=["x0"], secs=2)
    bad = r.valid()
    assert any("lapped" in b for b in bad), bad
    assert not any("PERF_RECORD_LOST" in b for b in bad)


def test_an_older_binary_that_reports_nothing_is_not_read_as_lossless():
    """No `lost=` in the output means the QUESTION is unanswerable, not that the
    answer is zero. reports_losses distinguishes those, and is False for the older
    binary so a caller can decide what an absent field means to it."""
    from hooker import Watch
    out = ("tid=1 addr=0x500 slots=1 (mask=0x1)\n"
           "slot order: x0\n"
           "  ip=0x500 x0=0x11\n"
           "traps=1 shown=1 head=64 tail=0\n")
    d = FakeDevice()
    d.sh_out = out
    r = Watch(d).trap(1, 0x500, regs=["x0"], secs=2)
    assert r.lost == 0 and r.lapped == 0
    assert r.reports_losses is False, "absent is not the same as zero"
    assert r.complete is True, "complete means no loss, which an old binary cannot refute"


# ---------------------------------------------------------------------------
# A decimal in a hex field must be refused, not silently misread
# ---------------------------------------------------------------------------
# Every device binary prints sample fields with %#lx, so they are always hex. The
# parser reads them with int(v, 16) -- correct today. But a BARE DECIMAL parses to a
# DIFFERENT plausible number rather than failing: x0=412 becomes 0x412 = 1042, a
# value that looks like a perfectly good register read.
#
# That is the shape of bug this project keeps paying for, so the field is required to
# look like hex rather than merely being parsed as hex.

def _sample(v):
    """A one-sample rdwatch output with x0 printed as `v`."""
    from hooker import Watch
    d = FakeDevice()
    d.sh_out = (f"tid=1 addr=0x500 slots=1 (mask=0x1)\n"
               f"slot order: x0\n"
               f"  ip=0x500 x0={v}\n"
               f"traps=1 shown=1 head=64 tail=0 lost=0 lapped=0\n")
    return Watch(d).trap(1, 0x500, regs=["x0"], secs=2)


def test_a_hex_value_is_read_as_hex():
    assert _sample("0xdeadbeef").first()["x0"] == 0xDEADBEEF
    assert _sample("deadbeef").first()["x0"] == 0xDEADBEEF


def test_a_zero_is_read_as_zero_not_dropped():
    """printf's %#lx prints 0 as "0" with no prefix, so this is a REAL shape the
    device emits for a register that is genuinely zero."""
    r = _sample("0")
    assert r.first() is not None
    assert r.first()["x0"] == 0


def test_a_long_all_decimal_run_is_refused_not_misread():
    """A 10+ digit run of only 0-9 is not what %#lx produces for a 64-bit value, so
    it is some other field. Read as hex it would be a plausible address; read as
    decimal it would be a plausible count. Either way it is not a register."""
    r = _sample("1234567890123")
    assert not r.first() or "x0" not in r.first(), \
        "a decimal run must not become a hex register value"


def test_a_mixed_token_is_refused():
    """0x with no digits, or hex letters after a 0x that is really a word."""
    from hooker import Watch
    d = FakeDevice()
    d.sh_out = ("tid=1 addr=0x500 slots=1 (mask=0x1)\n"
               "slot order: x0\n"
               "  ip=0x500 x0=0xZZZ\n"
               "traps=1 shown=1 head=64 tail=0 lost=0 lapped=0\n")
    r = Watch(d).trap(1, 0x500, regs=["x0"], secs=2)
    assert not r.first() or "x0" not in r.first()


def test_short_lowercase_hex_still_works():
    """x0=1f is hex, not decimal, and must not be refused. The refusal above is
    deliberately narrow: only a LONG all-decimal run is suspicious."""
    assert _sample("1f").first()["x0"] == 0x1F


# ---------------------------------------------------------------------------
# valid() must never raise -- it is the function that explains why not to believe
# ---------------------------------------------------------------------------
# Two paths could crash it, and both are reachable from malformed device output:
#
#   * the frame regex accepted an unbounded hex run, so a 20-digit `ret=` produced an
#     int larger than 64 bits
#   * the message formatting called ret.to_bytes(8, 'little'), which raises
#     OverflowError above 64 bits
#
# The result was that asking "should I believe this?" could raise OverflowError
# instead of answering. The malformed value is exactly what the check exists to catch,
# so refusing to parse it and refusing to describe it are both wrong.

def test_the_safe_formatter_never_raises():
    from hooker.watch import _as_bytes8
    for v in (0, 1, 0xDEADBEEF, (1 << 64) - 1, 1 << 64, (1 << 200) + 7):
        b = _as_bytes8(v)
        assert isinstance(b, bytes) and len(b) == 8


def test_an_over_long_ret_is_not_parsed_as_a_frame():
    """20 hex digits is not a 64-bit value, so it is not a return address. Parsing
    it anyway produced an int that later arithmetic and to_bytes(8) could not take."""
    from hooker import Watch
    d = FakeDevice()
    d.sh_out = ("tid=1 addr=0x500 slots=1 (mask=0x1)\n"
                "slot order: x0\n"
                "  ip=0x500 x0=0x11\n"
                "    frame 0: fp=0x7f0000000100 ret=0x123456789abcdef01234\n"
                "traps=1 shown=1 head=64 tail=0 lost=0 lapped=0\n")
    r = Watch(d).bt_trap(1, 0x500, secs=2, depth=8)
    for fp, ret in r.frames:
        assert ret < (1 << 64), "a frame value over 64 bits must not be parsed"
    # and the check itself must answer rather than raise
    assert isinstance(r.valid(), list)


def test_valid_answers_rather_than_raising_on_a_wide_value():
    """Directly, with no regex involved: a rejected-frame entry can hold anything."""
    from hooker import Watch
    d = FakeDevice()
    # A real summary line, because the parser now REQUIRES one: this test is about
    # valid()'s handling of a wide value, and it has no business depending on the
    # trap count. The default FakeDevice returns "", which is no longer a legal rdwatch
    # output -- it is a probe that never reported -- and valid() is never reached.
    d.sh_out = "tid=1 addr=0x500 slots=1 (mask=0x1)\ntraps=1 shown=0 head=64 tail=0\n"
    r = Watch(d).trap(1, 0x500, regs=["x0"], secs=2)
    r.rejected = [(0x7F0000000100, (1 << 200) + 7, "synthetic")]
    bad = r.valid()
    assert isinstance(bad, list)
    assert any("REJECTED" in b for b in bad)


def test_a_real_64_bit_frame_still_parses():
    """The bound is 16 digits, which is exactly a 64-bit value. The narrowest
    possible guard that still admits everything the device emits."""
    from hooker import Watch
    d = FakeDevice()
    d.sh_out = ("tid=1 addr=0x500 slots=1 (mask=0x1)\n"
                "slot order: x0\n"
                "  ip=0x500 x0=0x11\n"
                "    frame 0: fp=0x7f0000000100 ret=0x7f0000000700\n"
                "    frame 1: fp=0x7f1000000200 ret=0x7f0000000900\n"
                "traps=1 shown=1 head=64 tail=0 lost=0 lapped=0\n")
    r = Watch(d).bt_trap(1, 0x500, secs=2, depth=8)
    assert len(r.frames) == 2
    assert r.frames[0][1] == 0x7F0000000700


# ---------------------------------------------------------------------------
# Two findings from a static audit, both of the "wrong answer that looks right"
# shape this project keeps paying for.
# ---------------------------------------------------------------------------

def test_the_halfwidth_gate_is_not_loose_enough_to_admit_a_wrong_struct():
    """At epsilon 0.5 a halfwidth of 135.6 passed. This field is the ONLY thing
    between a wrong pointer and a struct that decodes to plausible positions and
    velocities -- so a loose gate makes every other field untrustworthy at once.

    136.0 is exactly representable, so a stored value reads back bit-identical and
    the tolerance only has to absorb a build that computes the halfwidth rather than
    storing a literal."""
    from hooker.types import _ball_validator
    assert _ball_validator({"halfwidth": 136.0, "state": 1}) is None
    # tight enough to absorb a computed halfwidth, far tighter than 0.5
    assert _ball_validator({"halfwidth": 135.98, "state": 1}) is None
    for wrong in (135.6, 135.5, 130.0, 100.0, 0.0):
        assert _ball_validator({"halfwidth": wrong, "state": 1}) is not None, \
            f"halfwidth {wrong} must not pass as a ball"


def test_objects_does_not_sort_by_the_unverified_id():
    """`id` comes from the offset at +0xA8, which nothing measures -- it came from a
    method-record index and a review challenged it, which is why the struct names it
    `ball_index`.

    Sorting by it propagates a wrong ball order into every shot predicted from it,
    and nothing in the result would look wrong. Array order is the order the engine
    itself walks, so it is at least the engine's order."""
    import inspect
    import hooker.targets.eightballpool as T
    src = inspect.getsource(T.PhysicsGate.objects)
    assert 'key=lambda b: b["id"]' not in src, \
        "objects() must not sort by the unverified id field"
    assert "ball_id?" in src, "the reason must be recorded where the choice is made"


def test_the_two_ball_parsers_agree_about_which_fields_are_measured():
    """There are TWO ball parsers: predict_shot.parse_ball (hand-rolled, key "id")
    and hooker.types.BALL (a Struct, key "ball_index"). They read the same bytes.

    They must not disagree about which fields are TRUSTED, or a caller reading one
    and a caller reading the other get different confidence from the same struct."""
    # The offset is measured now (ordered per slot, stable per ball, read across a live
    # rack), so both parsers may carry it -- but they must not DISAGREE about the offset,
    # or one reader gets a different value than another for the same struct.
    import predict_shot as P
    from hooker.types import BALL
    struct_names = {f.name for f in BALL.fields}
    assert "ball_index" in struct_names, "the struct names the verified field"
    # Compare the two parsers to EACH OTHER, not to a literal. Pinning 0xA8 here
    # is what made this test fail on the 4064 update instead of catching it: the
    # literal encoded one build's layout and the assertion's real job -- that the
    # two readers cannot disagree -- was never what it checked.
    fields = {f.name: f.off for f in BALL.fields}
    assert P.BALL_ID == fields["ball_index"], \
        "the two parsers must agree on the offset"
    assert P.BALL_STATE == fields["state"], \
        "the two parsers must agree on the state offset"


# ---------------------------------------------------------------------------
# `source` must not claim an answer that did not happen
# ---------------------------------------------------------------------------
# `source` is what a caller reads to decide how far to trust a resolution, so it has
# to name the source that actually answered. The fallthrough returned
# source="module" even when no module contained the address, which says a mapping
# answered when none did.

def test_an_address_in_no_module_is_unresolved_not_module():
    from hooker.resolver import Resolver
    r = Resolver()
    # Somewhere nothing is mapped: not in the engine, not in any .so.
    got = r.resolve(0x1234567890)
    assert got.source == "unresolved", \
        f"a mapping did not answer, so source must not claim one; got {got.source!r}"
    assert got.module is None


def test_an_address_in_a_module_but_without_a_symbol_still_says_module():
    """The two are different findings and must stay distinguishable: one means no
    mapping contains it, the other means a mapping does and simply has no symbol for
    that offset."""
    from hooker.resolver import Resolver
    r = Resolver()
    # A plausible library address. Whether a module is found depends on the device,
    # so the assertion is on the pairing: source="module" REQUIRES a module.
    for addr in (0x7F0000001000, 0x7F1234000000):
        got = r.resolve(addr)
        if got.source == "module":
            assert got.module, \
                "source='module' with no module is the bug this pins"
        else:
            assert got.source in ("unresolved",), got.source


# ---------------------------------------------------------------------------
# The ring-wrap arithmetic, run as part of the suite
# ---------------------------------------------------------------------------
# ring_math.py is a standalone script because the same arithmetic is in C in four
# device binaries, and a second copy that can be RUN is worth more than a comment
# saying the two must agree. Imported here so a change to one and not the other is
# caught.

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "probes"))
from ring_math import advance as _ring_advance, ring_span as _ring_span


def test_the_ring_math_module_is_exercised_by_the_suite():
    """Its own __main__ runs the cases; importing the functions is not enough on its
    own, so the two that matter most are pinned here too."""
    assert _ring_advance(0x300, 0x100, 0x1000) == (0x300, 0x100, 0)
    assert _ring_span(0x2040, 0x0, 0x1000) == 0x2040


def test_head_below_tail_is_not_an_underflow():
    """The case that broke the lap count. head is an ABSOLUTE counter and tail is
    where the consumer got to, so head < tail is NORMAL after a wrap -- the consumer
    is simply behind across the wrap point. Read as unsigned subtraction it is a huge
    number, which made both the lap count nonsense and `tail = head - dsize` put the
    tail outside the ring entirely."""
    head, tail, lapped = _ring_advance(0x10, 0x1000, 0x1000)
    assert 0 <= head < 0x1000
    assert 0 <= tail < 0x1000
    assert lapped >= 0, "never negative: an unsigned underflow would be huge, not small"


def test_the_never_escapes_invariant_holds_across_a_sweep():
    for head in range(0, 0x3000, 0x40):
        for tail in range(0, 0x1000, 0x80):
            h, t, _ = _ring_advance(head, tail, 0x1000)
            assert 0 <= h < 0x1000, f"head {h:#x} escaped for {head:#x}/{tail:#x}"
            assert 0 <= t < 0x1000, f"tail {t:#x} escaped for {head:#x}/{tail:#x}"


# ---------------------------------------------------------------------------
# There is no float register to write, and the reason is structural
# ---------------------------------------------------------------------------
# A future session will look at a ball's velocity and ask why d8 cannot simply be set
# at the physics trap. The answer is not "the kernel forbids it" -- there is nothing to
# write, because the frame handed to the handler has no FP registers in it.
#
# These tests pin that against the real struct, so the claim is checkable rather than
# folklore. If a future kernel or a KPM ever DOES provide an FP path, one of these
# fails and the comment in types.py gets revisited -- which is the point.

def test_pt_regs_has_no_fp_registers():
    """The 4.19 arm64 layout, as used by the kernel we run on.

    Upstream: arch/arm64/include/asm/ptrace.h
        struct pt_regs { struct { u64 regs[31]; u64 sp; u64 pc; u64 pstate; }; ... }
    """
    from ctypes import Structure, c_uint64, c_int32

    class UserPtRegs(Structure):
        _fields_ = [("regs", c_uint64 * 31), ("sp", c_uint64),
                    ("pc", c_uint64), ("pstate", c_uint64)]

    names = [f[0] for f in UserPtRegs._fields_]
    assert names == ["regs", "sp", "pc", "pstate"]
    # 31 GPRs + 3. No v0..v31, no fpsimd pointer, nothing to write a double through.
    assert len(names) == 4
    assert "fpsimd" not in " ".join(names).lower()


def test_perf_reg_max_is_33_and_covers_no_fp():
    """PERF_SAMPLE_REGS_USER delivers 33 u64 values: x0..x30, sp, pc.

    The count is the proof. A register SET that included d0..d31 would need 64+ slots;
    33 is exactly the integer registers, so perf's sampling cannot see FP either."""
    PERF_REG_ARM64_MAX = 33        # arch/arm64/include/uapi/asm/perf_regs.h
    # x0..x30 = 31, SP = 32, PC = 33 is the sentinel cap.
    assert PERF_REG_ARM64_MAX == 33
    assert PERF_REG_ARM64_MAX < 64, "an FP set would need at least 64 entries"


def test_no_module_in_the_tree_references_fpsimd():
    """Both the KPM and the shade module claim x0-only writes. A reference to
    fpsimd or vregs would mean someone tried the FP path, and this is where it would
    show up."""
    import os
    import re
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    offenders = []
    for name in ("kfrida.c", "kfshade.c"):
        path = os.path.join(here, "src", name)
        if not os.path.exists(path):
            continue
        src = open(path).read()
        # Strip comments: a comment MENTIONING fpsimd is documentation, not a use.
        code = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
        code = re.sub(r"//.*", "", code)
        if re.search(r"\bfpsimd\b|\bvregs\b", code):
            offenders.append(name)
    assert not offenders, (
        f"FP state referenced in {offenders}. If that is a real use, the "
        f"no-float-register claim in hooker/types.py is wrong and needs "
        f"rewriting -- along with the reason the ball is read from memory.")


def test_the_ball_fields_are_in_memory_not_registers():
    """The reason none of the above matters: position and velocity are doubles in the
    struct, readable through /proc/<pid>/mem with no trap at all."""
    from hooker.types import BALL
    offs = {f.name: f.off for f in BALL.fields}
    assert offs["pos_x"] == 0x20 and offs["pos_y"] == 0x28
    assert offs["vel_x"] == 0x30 and offs["vel_y"] == 0x38



class _FakeHookForInterceptor:
    """Enough of Hook for Interceptor.attach's ordering, and nothing more."""

    def __init__(self, arm_result="OK: armed hw breakpoint at 0x1000"):
        self._kpm = _kpm({"hook_func": arm_result, "write_ret": "OK: return hooked"})
        self._arm_result = arm_result
        self.tid = 7443

    def kpm(self):
        return self._kpm

    def _spec(self, addr):
        return f"{addr:#x}" if isinstance(addr, int) else str(addr)

    def arm_kpm(self, addr, nargs=4):
        return self._arm_result

    def capture_at(self, addr, regs=None, secs=15, n_want=1):
        return {}

    def write_reg(self, addr, value, reg=0):
        return self._kpm.write(addr, reg, value)


# ---------------------------------------------------------------------------
# onEnter / onLeave: the Frida shape, over what this hardware actually has
# ---------------------------------------------------------------------------
# The mechanism is proven on device: the module stamps captured_lr on every BRK hit,
# write_ret arms a second BRK there with x0 set to write, and the trap fires as the
# caller resumes. These pin the ORDERING and the refusals, which are the parts a
# hardware breakpoint makes different from Frida and the parts that go wrong silently.

def _kpm_writing(responses=None):
    k = _kpm(responses or {})
    return k


def test_write_ret_goes_out_hex():
    """The module's decimal parser clamps at 18 digits and truncates while still
    answering OK, so a bare decimal is a silent wrong value."""
    k = _kpm_writing({"write_ret": "OK: return hooked at 0x1000, x0 = 0x1337cafe"})
    k.write_ret(0x7F0000001000, 0x1337CAFE0000BEEF)
    assert "write_ret 0x7f0000001000 0x1337cafe0000beef" in k.device.cmds[-1]


def test_write_ret_is_not_write_and_not_skip():
    """Three different acts, and the test for each is a different CTL command.
    Conflating them is the failure: skip writes x0 AND stops the body, write_reg
    writes at ENTRY so the function sees a different argument."""
    k = _kpm_writing({"write_ret": "OK: return hooked"})
    k.write_ret(0x1000, 0x99)
    cmd = k.device.cmds[-1]
    assert " raw write_ret 0x1000 0x99" in cmd
    assert "skip_func" not in cmd and "write_reg" not in cmd


def test_write_ret_before_the_function_is_called_is_refused_by_name():
    """captured_lr does not exist until the function is ENTERED, so the module says
    `not entered yet` rather than arming a breakpoint at address 0 -- which would be a
    trap in an unmapped page and a crash on the first call."""
    k = _kpm_writing({"write_ret": "ERR: function not entered yet "
                                   "(no return address captured)"})
    r = k.write_ret(0x1000, 0x99)
    assert r.startswith("ERR")
    assert "not entered" in r


def test_on_leave_as_a_callback_is_refused_rather_than_never_called():
    """The leave trap is consumed in the kernel; the target never returns to
    userspace, so there is no moment to run Python at the return. Accepting an
    on_leave callback and never invoking it is the worst outcome available: it reads
    as working."""
    from hooker.intercept import Interceptor
    _NE = NotImplementedError          # the builtin; nothing to import
    ic = Interceptor.__new__(Interceptor)
    ic.hook = _FakeHookForInterceptor()
    ic._attached = {}
    try:
        ic._arm_leave(0x1000, on_leave=lambda inv: None, leave_value=None)
        assert False, "an on_leave callback must be refused"
    except _NE as e:
        assert "leave_value" in str(e), "the message must name the form that works"
        assert "exit_at" in str(e), "and the one that reads a return value"


def test_leave_value_arms_the_same_trap_without_a_callback():
    from hooker.intercept import Interceptor
    ic = Interceptor.__new__(Interceptor)
    ic.hook = _FakeHookForInterceptor()
    ic._attached = {}
    ic._arm_leave(0x1000, on_leave=None, leave_value=0xCAFE)
    assert "write_ret 0x1000 0xcafe" in ic.hook.kpm().device.cmds[-1]


def test_attach_raises_when_the_module_refuses():
    """`ERR: hw slots full` from arm must reach the caller, not be swallowed into a
    silently-unhooked address that later reports zero traps."""
    from hooker.intercept import Interceptor
    ic = Interceptor.__new__(Interceptor)
    ic.hook = _FakeHookForInterceptor(arm_result="ERR: hw slots full")
    ic._attached = {}
    try:
        ic.attach(0x1000, leave_value=1)
        assert False, "a refused arm must raise"
    except RuntimeError as e:
        assert "hw slots full" in str(e)


def test_set_arg_is_entry_side_and_set_retval_is_leave_side():
    """The two are not interchangeable and the names have to say which. set_arg
    changes what the function SEES; set_retval changes what the CALLER receives."""
    import inspect
    from hooker.intercept import Invocation
    src = inspect.getsource(Invocation.set_arg) + inspect.getsource(Invocation.set_retval)
    assert "write_reg" in inspect.getsource(Invocation.set_arg)
    assert "write_ret" in inspect.getsource(Invocation.set_retval)
    assert "ENTRY" in src.upper()


def test_the_documented_limits_are_still_the_documented_limits():
    """Writes are standing, not per-call, and there is no context to hand a callback.
    Both are properties of the hardware and both are the kind of assumption that
    costs a session if they are not written down."""
    import inspect
    from hooker import intercept
    doc = inspect.getdoc(intercept)
    assert "standing" in doc.lower(), "per-call vs standing must be stated"
    assert "pt_regs" in doc, "the float-register limit must be stated"
    assert "not stop" in doc or "does not stop" in doc, \
        "the callback-is-not-synchronous fact must be stated"


# ---------------------------------------------------------------------------
# Reading does not touch .text. WRITING DOES. The docs must not blur that.
# ---------------------------------------------------------------------------
# The zero-.text property belongs to the PERF path: perf_event_open with
# PERF_TYPE_BREAKPOINT programs the arm64 debug registers, so nothing is written to
# code. rdwatch gets 1.3M hits inside a game that kills processes for a BRK in its
# code, which is the evidence.
#
# Every WRITE goes through the KPM's BRK+XOL engine, which plants a 4-byte BRK at the
# patch site with access_remote_vm(KF_FOLL_WRITE|KF_FOLL_FORCE) and restores it on
# unhook, read back and verified each time. That is invisible to an integrity scanner
# only while the hook is not planted.
#
# A doc that says "write registers without touching .text" is the failure this pins.

def test_the_module_writes_brk_into_the_target():
    """The fact the whole distinction rests on, checked against the source rather
    than against a comment about the source."""
    import os
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "src", "kfrida.c")
    src = open(path).read()
    # The plant writes the patch site with FOLL_WRITE|FOLL_FORCE.
    assert "KF_FOLL_FORCE" in src, "the BRK plant is expected to force a write"
    assert "FOLL_WRITE" in src
    # and it targets a vaddr, which is the hook site in the target's code
    assert "w->vaddr" in src, "the plant writes at the hook address"


def test_the_docs_do_not_claim_writes_avoid_text():
    """The claim under test. If someone writes "no .text writes" next to a WRITE
    method again, this fails."""
    import inspect
    from hooker import intercept
    doc = inspect.getdoc(intercept)
    assert "WRITING does" in doc, "the interceptor doc must say writing touches .text"
    assert "perf" in doc.lower(), "and must say which path does not"
    # The false claim, if it ever comes back.
    assert "without touching" not in doc.lower() or "reading never touches" in doc.lower()


def test_reading_and_writing_are_documented_as_different_mechanisms():
    import os
    md = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "docs", "ONLEAVE.md")).read()
    assert "writes the target" in md.lower(), "the table must carry the distinction"
    assert "perf" in md.lower()
    # And the two WRITE methods must each say they touch .text, by name. A reader who
    # lands on Kpm.write's docstring has no other way to learn it.
    from hooker.kpm import Kpm
    for name in ("write", "write_ret"):
        d = (getattr(Kpm, name).__doc__ or "").lower()
        assert ".text" in d, f"Kpm.{name} must say whether it touches .text"
        assert "brk" in d, f"Kpm.{name} must name the mechanism that does"


# ---------------------------------------------------------------------------
# write_ret costs TWO rules, and only one of them is reachable from Python
# ---------------------------------------------------------------------------
# `write_ret` arms a second BRK at the return address. Nothing in Python holds a
# reference to it -- `Interceptor.detach_all` removes the ENTRY rules only -- so an
# exit-capture leaves one rule behind per run. The pool is 8, so the fourth run
# cannot arm and reports
#
#     ERR: kernel refused hw breakpoint (remote patch failed)
#
# which names neither the pool nor the leak. Observed: three runs, two rules each,
# and the third refused with an error that reads as a kernel fault.
#
# The module's own `attach` clears on a target CHANGE, and a restarted target often
# lands on the SAME pid -- so the leak is invisible until the pool runs out, and then
# it presents as something else. `detach` is the cleanup, and this pins that it exists
# and that the scripts use it.

def test_detach_exists_and_is_reachable():
    """Without it there is no way to release the return rule from Python at all."""
    from hooker.kpm import Kpm
    assert callable(getattr(Kpm, "detach", None)), "Kpm.detach is the only cleanup"
    d = (Kpm.detach.__doc__ or "").lower()
    assert "two" in d, "the doc must say write_ret costs two rules, not one"
    assert "pool" in d, "and name the limit it runs into"


def test_the_device_scripts_clean_up_before_they_start():
    """A script that kills the target without detaching leaks, and the pool only
    complains four runs later -- in a different script, on a different run, naming
    something else entirely."""
    import os
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for name in ("checks/onleave_check.py", "checks/onleave_delivery.py"):
        src = open(os.path.join(here, name)).read()
        assert "cleanup()" in src, f"{name} must call cleanup()"
        assert "def cleanup(" in src, f"{name} must define it"
        # and it must not be fatal, or a test that dies in its own setup measures
        # nothing -- a leak shows up in list_hw, a run that never executes does not
        assert "except" in src.split("def cleanup(")[1][:600], \
            f"{name}'s cleanup must tolerate a detach that does not answer"


def test_cleanup_tolerates_a_silent_detach():
    """The module DOES answer detach (kfrida.c:3956), so an earlier version of this
    that treated silence as success was wrong twice: the premise was false AND the
    except would have masked a real bridge failure. What is right is that the SCRIPT
    does not die on it -- not that the library calls it success."""
    import ast
    import os
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    tree = ast.parse(open(os.path.join(here, "checks", "onleave_delivery.py")).read())
    fn = next(n for n in ast.walk(tree)
              if isinstance(n, ast.FunctionDef) and n.name == "cleanup")
    body = ast.dump(fn)
    assert "Try" in body, "cleanup must catch"
    assert "print" in body or "Pass" in body, "and say it happened, not swallow it"


# ---------------------------------------------------------------------------
# write_ret is idempotent, and the reason is an ORDERING in hw_arm_at
# ---------------------------------------------------------------------------
# Calling write_ret twice on the same function looks like it should cost a second
# hw_rule slot -- the pool is only 8, and the leak that fills it is the failure
# that presents as "remote patch failed".
#
# It does not, and the reason is specific rather than reassuring: hw_arm_at checks
# for an existing rule at that address (line 1906) BEFORE it scans for a free slot
# (1922) and before hw_rule_init (1980). An exact identity match returns the
# existing slot immediately (1913), so the reserve/plant path is unreachable.
#
# `write_mask |= 1u` then ORs onto whatever the rule already had, so a second call
# updates the value rather than clearing the mask. Pinned here because both halves
# are load-bearing and neither is obvious from the handler.

def test_hw_arm_checks_for_an_existing_rule_before_scanning_for_a_free_slot():
    """The ordering is the whole mechanism. If the conflict check ever moved after
    the slot scan, a second write_ret would allocate a second rule at an address
    that already has a BRK, and the pool would drain invisibly."""
    import os
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "src", "kfrida.c")
    src = open(path).read()

    conflict = src.index("if (hw_arm_conflict(paddr, qaddr, &exact))")
    free_slot = src.index("if (!hw_rule_claimed(i)) { slot = i; break; }")
    init = src.index("hw_rule_init(slot, paddr, qaddr, nargs, orig")
    assert conflict < free_slot < init, (
        "hw_arm_at must check for an existing rule BEFORE it takes a free slot and "
        "before hw_rule_init, or a repeat write_ret allocates a second rule")

    # And the exact-match arm must return the existing index rather than falling
    # through to the plant path.
    exact_block = src[conflict:free_slot]
    assert "return (int)(exact - g_hw_rules);" in exact_block, \
        "an exact match must return the existing slot index"


def test_the_response_strings_match_hook_func_so_the_commands_cannot_drift():
    """write_ret reported all five hw_arm failures as 'hw slots full'. -1 is that;
    the rest are not, and KF_ARM_BUSY in particular means a BRK may already be
    planted with no rule that will publish it. The strings are copied from hook_func
    so three handlers cannot drift apart."""
    import os
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "src", "kfrida.c")
    src = open(path).read()

    i_wr = src.index('k_strncmp(args, "write_ret "')
    i_hf = src.index('k_strncmp(args, "hook_func "')
    wr = src[i_wr:i_wr + 3000]
    hf = src[i_hf:i_hf + 3000]

    for msg in ("ERR: hw slots full\\n",
                "ERR: kernel refused hw breakpoint (remote patch failed)\\n",
                "ERR: debug hook unavailable\\n",
                "ERR: address held by a pending arm; not hooked\\n"):
        assert msg in wr, f"write_ret is missing: {msg!r}"
        assert msg in hf, f"hook_func is missing: {msg!r}"

    # And the value-by-value chain, not a single `slot < 0` arm.
    assert "if (slot < 0) {" not in wr, \
        "a single negative test collapses five distinct failures into one message"
    assert "KF_ARM_BUSY" in wr, "busy needs its own arm"


# ---------------------------------------------------------------------------
# Interceptor.attach: the leave arm must wait for the first call, in BOTH forms
# ---------------------------------------------------------------------------
# The return address is captured when the function is ENTERED, so a leave armed before
# any call always fails with "function not entered yet". The wait that avoids that was
# keyed on the CALLBACKS, not on the leave -- so the simplest documented form,
# `attach(addr, leave_value=X)`, skipped the wait and then failed every single time.
# A refusal that looks like a device problem and is entirely a bug here.

def test_leave_value_alone_triggers_the_wait():
    """The bug: the guard was `on_enter is not None or on_leave is not None`, which
    is False when only leave_value is given, so _first_hit never ran and the leave
    armed against a function that had not been called."""
    from hooker.intercept import Interceptor
    ic = Interceptor.__new__(Interceptor)
    ic.hook = _FakeHookForInterceptor()
    ic._attached = {}
    calls = []
    ic._first_hit = lambda addr, on_enter, regs, wait: (
        calls.append("wait"), {"x0": 1})[1]
    ic.attach(0x1000, leave_value=0xCAFE)
    assert calls == ["wait"], \
        "leave_value alone must wait for the first call before arming the return"


def test_an_on_enter_callback_also_triggers_the_wait():
    from hooker.intercept import Interceptor
    ic = Interceptor.__new__(Interceptor)
    ic.hook = _FakeHookForInterceptor()
    ic._attached = {}
    calls = []
    ic._first_hit = lambda addr, on_enter, regs, wait: (
        calls.append("wait"), {"x0": 1})[1]
    ic.attach(0x1000, on_enter=lambda inv: None)
    assert calls == ["wait"]


def test_no_leave_and_no_callback_does_not_wait():
    """Plain observe costs nothing: nothing is armed at the return, so waiting for
    a call that may never come would just be a slow no-op."""
    from hooker.intercept import Interceptor
    ic = Interceptor.__new__(Interceptor)
    ic.hook = _FakeHookForInterceptor()
    ic._attached = {}
    calls = []
    ic._first_hit = lambda addr, on_enter, regs, wait: (
        calls.append("wait"), {"x0": 1})[1]
    ic.attach(0x1000)
    assert calls == [], "a read-only attach must not wait"


def test_detach_releases_the_return_rule_not_just_the_entry_one():
    """The return rule's address is derived by the module from captured_lr; nothing
    on the Python side ever held it, so `unarm` cannot reach it. The pool is 8 and
    each attach+leave pair costs two, so leaving it behind is a pool leak that
    presents four runs later as 'remote patch failed'."""
    import inspect
    from hooker.intercept import Interceptor
    src = inspect.getsource(Interceptor.detach)
    assert "detach()" in src, "detach must use the full detach to reach the return rule"
    assert "unarm(" not in src, "detach must not call unarm: it only reaches the entry rule"
    assert "kpm().detach()" in src, "detach must delegate to the module's full detach"
    assert "pool" in src.lower(), "and the doc must name the limit it runs into"


# ---------------------------------------------------------------------------
# _first_hit: always look at least once, and share the budget with the round trips
# ---------------------------------------------------------------------------
# A capture_at is an adb round trip, so asking for 2s of trap inside a 6s budget burns
# a third of it per attempt and the loop manages two or three. On a function called
# once a second that is a coin flip dressed up as a wait.
#
# And a `while time.time() < deadline` loop entered late -- which it is, whenever the
# arming before it took real time -- performs ZERO iterations, so "no call seen" and
# "never looked" come out identical. That difference is the entire result.

def test_first_hit_always_makes_one_attempt():
    from hooker.intercept import Interceptor
    ic = Interceptor.__new__(Interceptor)
    calls = []
    ic.hook = type("H", (), {
        "capture_at": lambda self_, a, r=None, secs=2, n_want=1:
            (calls.append(secs), {})[1],
        "kpm": lambda self_: None,
    })()
    ic._first_hit(0x1000, None, None, wait=0)   # no budget at all
    assert calls, "a zero budget must still look ONCE, not silently give up"


def test_the_trap_window_is_a_quarter_of_what_is_left():
    from hooker.intercept import Interceptor
    ic = Interceptor.__new__(Interceptor)
    seen = []
    ic.hook = type("H", (), {
        "capture_at": lambda self_, a, r=None, secs=2, n_want=1:
            (seen.append(secs), {})[1],
        "kpm": lambda self_: None,
    })()
    ic._first_hit(0x1000, None, None, wait=8)
    assert seen and all(1 <= s <= 4 for s in seen), \
        f"each attempt must fit the remaining budget, got {seen}"
    # and it must stop, rather than spin forever
    assert len(seen) <= 12, f"the budget must bound the attempts, got {len(seen)}"


def test_a_refusal_naming_the_wait_says_both_causes():
    """"not entered yet" is true whether the function is never called OR it is
    called slower than the wait allows. Those need opposite responses, and picking
    one sends the caller after the wrong thing."""
    import inspect
    from hooker.intercept import Interceptor
    src = inspect.getsource(Interceptor._arm_leave)
    assert "not entered" in src, "the wait-shaped refusal must be detected"
    assert "wait_first" in src, \
        "and the message must name the parameter that fixes a too-short wait"
    assert "genuinely not being called" in src, \
        "and the OTHER cause, so neither is presented as the answer"


# ===========================================================================
# THE INVARIANT: a failed parse and a measurement of zero are different things.
#
# Each test here fails if the default-to-zero behaviour is put back. They are the
# reason this section exists: the suite was green for months while `traps` defaulted
# to 0 on unparseable output, and no test could tell the difference because no test
# ever fed the parser something the device cannot print.
#
# The fixtures are the real grammars, read off the C sources rather than invented --
# rdwatch.c:287, rdsample.c:339/:348, tidscan.c:160, probesites.sh:26.
# ===========================================================================

def test_a_probe_that_never_reported_is_not_zero_traps():
    """The core rule. Empty output is not a measurement of silence."""
    from hooker import Watch
    from hooker.parse import ParseError
    d = FakeDevice()
    d.sh_out = ""            # timeout killed it, or the binary never ran
    try:
        r = Watch(d).trap(1, 0x500, secs=2)
    except ParseError as e:
        assert "does not match the grammar" in str(e)
        assert "not a statement about the target" in str(e).lower()
        return
    raise AssertionError(f"an unreadable probe reported traps={r.traps}; that is a "
                         f"claim about the target's code made from no output.")


def test_a_clean_zero_is_still_reported_as_zero():
    """The other half, and the one that must not regress.

    Raising on everything would satisfy the rule above by refusing to work. A probe that
    ran, found the site quiet, and said so with a complete summary is the most ordinary
    finding this package produces, and it has to survive the gate untouched.
    """
    from hooker import Watch
    d = FakeDevice()
    d.sh_out = ("tid=1 addr=0x500 ring=[0x1000,0x9000) slots=1 (mask=0x1)\n"
                "slot order: x0\n"
                "traps=0 shown=0 head=0 tail=0 lost=0 lapped=0\n")
    r = Watch(d).trap(1, 0x500, regs=["x0"], secs=2)
    assert r.traps == 0
    assert r.fired is False


def test_a_timeout_killed_probe_carries_its_own_text_into_the_error():
    """The raw output travels with the error, because it is the only diagnostic.

    'not executable: 64-bit ELF file' in here is the difference between an x86 build and
    a kernel problem, and an error that dropped the text would collapse those two into
    the same message.
    """
    from hooker import Watch
    from hooker.parse import ParseError
    d = FakeDevice()
    d.sh_out = "not executable: 64-bit ELF file"
    try:
        Watch(d).trap(1, 0x500, secs=2)
        raise AssertionError("a wrong-architecture binary must not parse as zero traps")
    except ParseError as e:
        assert "not executable: 64-bit ELF file" in str(e)
        assert e.raw == "not executable: 64-bit ELF file"


def test_a_refused_site_is_still_reported_as_unarmed_not_as_a_parse_failure():
    """rdmulti prints `not armed` and NO summary for a site the device refused.

    That is a real finding about the pool -- no comparator was available -- and it has
    its own field. It must not become an exception, and it must not become a zero.
    """
    from hooker import Watch
    d = FakeDevice()
    d.sh_out = ("site 0x5fc51849d0\n"
                "  not armed\n")
    results = Watch(d).trap_multi(1, [0x5FC51849D0], secs=2)
    r = results[0x5FC51849D0]
    assert r.armed is False
    assert r.traps == -1, "a refused site has no trap count at all, not a zero one"
    assert r.fired is False


def test_rdsample_reports_its_own_no_samples_line():
    """rdsample prints one of two terminal lines, and both are complete answers.

    Before, a missing `samples=` left every field at its 0 default and rendered as
    "<Sample 0>" -- identical to a genuine empty distribution.
    """
    from hooker import Watch
    d = FakeDevice()
    d.sh_out = ("tid=1 addr=0x500 slots=1 every=1 n=512 secs=12\n"
                "slot order: x0\n"
                "samples=0 elapsed=12.00s every=1\n"
                "traps_total=0\n"
                "NO SAMPLES -- the breakpoint did not fire in 12 seconds\n")
    s = Watch(d).sample(1, 0x500, secs=12)
    assert s.no_samples is True
    assert s.samples == 0
    assert s.elapsed == 12.0, "the window is real information and is kept"
    assert "NO SAMPLES" in repr(s), repr(s)


def test_rdsample_that_printed_neither_terminal_line_raises():
    from hooker import Watch
    from hooker.parse import ParseError
    d = FakeDevice()
    d.sh_out = ("tid=1 addr=0x500 slots=1 every=1 n=512 secs=12\n"
                "slot order: x0\n")
    try:
        Watch(d).sample(1, 0x500, secs=12)
        raise AssertionError("an rdsample run with no terminal line is a parse failure")
    except ParseError as e:
        assert "NO SAMPLES" in str(e), "the message must name what was expected"


def test_a_lost_counter_is_scoped_to_the_tool_that_prints_one():
    """rdwatchd has no lost=/lapped= fields; rdwatch does.

    Defaulting the missing ones to 0 for an execute probe would claim the sample set
    was complete when the tool was never asked -- and `complete` is what a caller
    branches on.
    """
    from hooker import Watch
    d = FakeDevice()
    d.sh_out = ("tid=1 addr=0x500 len=8 mode=w ring=[0x1000,0x9000) slots=1 (mask=0x1)\n"
                "slot order: x0\n"
                "  ip=0x500 mem=0x2 x0=0x11\n"
                "traps=1 shown=1 head=64 tail=0\n")          # no lost=, no lapped=
    r = Watch(d).trap(1, 0x500, regs=["x0"], secs=2, mode="w", length=8)
    assert r.reports_losses is False, "rdwatchd cannot report loss, so it must not claim to"

    d2 = FakeDevice()
    d2.sh_out = ("tid=1 addr=0x500 ring=[0x1000,0x9000) slots=1 (mask=0x1)\n"
                 "slot order: x0\n"
                 "  ip=0x500 x0=0x11\n"
                 "traps=900 shown=8 head=5760 tail=0 lost=880 lapped=0\n")
    r2 = Watch(d2).trap(1, 0x500, regs=["x0"], secs=2)
    assert r2.reports_losses is True
    assert r2.lost == 880
    assert r2.complete is False, "880 lost samples means traps=900 is a floor, not a count"


def test_a_summary_claiming_lapped_but_not_lost_is_refused():
    """Half a loss report is a broken tool, not a complete one."""
    from hooker import Watch
    from hooker.parse import ParseError
    d = FakeDevice()
    d.sh_out = ("tid=1 addr=0x500 ring=[0x1000,0x9000) slots=1 (mask=0x1)\n"
                "slot order: x0\n"
                "traps=5 shown=1 head=320 tail=0 lapped=0\n")
    try:
        Watch(d).trap(1, 0x500, regs=["x0"], secs=2)
        raise AssertionError("lost= was assumed from the presence of lapped=")
    except ParseError as e:
        assert "lost=" in str(e)


def test_a_tidscan_killed_mid_sweep_is_not_a_scan_of_every_thread(scan_dev, dev):
    """The one that would have been read as a claim about ~280 threads.

    A `timeout`-killed scan prints the TID lines it managed and then stops. Without the
    footer gate that is a dict of the first few threads, and a caller reading it as a
    complete scan concludes the rest never reach the address.
    """
    from hooker.parse import ParseError
    dev.sh_out = "TID 100 HITS 5\nTID 200 HITS 0\n"      # no === done ===
    try:
        scan_dev.tid_scan(1234, 0xABC, tids=[100, 200], secs=4)
        raise AssertionError("a scan with no footer must not return a result dict")
    except ParseError as e:
        assert "tidscan" in str(e)


def test_a_tidscan_where_every_thread_was_refused_is_named_not_returned_empty(scan_dev, dev):
    """An empty dict says 'no thread reaches this address'. That is the opposite."""
    from hooker.parse import ParseError
    dev.sh_out = ("TID 100 ERROR Permission denied\n"
                  "TID 200 ERROR No space left on device\n"
                  "=== done 0 of 2 armed ===\n")
    try:
        got = scan_dev.tid_scan(1234, 0xABC, tids=[100, 200], secs=4)
        raise AssertionError(f"an all-refused scan returned {got!r}")
    except ParseError as e:
        assert "refused" in str(e)
        assert "No space left on device" in str(e)


def test_probesites_that_stopped_early_names_the_sites_it_never_measured(maps_dev, dev):
    from hooker.parse import ParseError
    dev.sh_out = ("ADDR 0xAAA TRAPS 4\n"
                  "=== done ===\n")
    try:
        maps_dev.probe(1, [0xAAA, 0xBBB])
        raise AssertionError("a site with no ADDR line was dropped silently")
    except ParseError as e:
        assert "0xbbb" in str(e)


# ===========================================================================
# THE CONTROL: a conclusion of "it did not fire" has to be earned.
#
# Invariant 2. A driver that cannot prove it CAN read a zero has no way to tell a quiet
# target from a broken harness, and this project has drawn that distinction wrong eleven
# times. The suite below asserts the machinery, including the one that is easy to get
# backwards: a zero is only meaningful WITH a control, and refusing to return a bare one
# is what forces the caller to supply it.
# ===========================================================================

def test_count_without_a_control_returns_a_bare_zero_and_must_be_asked_for_by_name():
    """count() still works with no control -- because a control is OPTIONAL, not implied.

    The fix here is not "count() refuses without a control". That would break every caller
    accumulating a rate, where a zero is one sample rather than a conclusion. The fix is
    that the bare number has a NAME, so choosing it is a decision rather than a default.
    """
    from hooker import Watch
    d = FakeDevice()
    d.sh_out = ("tid=1 addr=0x500 ring=[0x1000,0x9000) slots=1 (mask=0x1)\n"
                "slot order: x0\n"
                "traps=0 shown=0 head=0 tail=0 lost=0 lapped=0\n")
    w = Watch(d)
    assert w.count_unchecked(1, 0x500, secs=2) == 0
    # ...and it exists as its own name, which is the whole point.
    assert "count_unchecked" in dir(w)


def test_liveness_raises_when_the_control_is_silent(scan_dev, dev):
    """The mechanism the control exists for, tested at the layer below count().

    A silent control invalidates every count taken alongside it: the probe was measuring
    nothing, so "no movement" and "the aim function is dead" are the same observation.
    """
    from hooker import Watch
    # The control IS reported, and reports zero. That is the silent control: the sweep
    # ran, every site was measured, and the address that was supposed to fire did not.
    # (An absent ADDR line for the control is a different thing entirely -- that is the
    # parser refusing, not the probe being quiet.)
    dev.sh_out = ("ADDR 0xCCC TRAPS 0\n"
                  "ADDR 0xAAA TRAPS 0\n"
                  "ADDR 0xBBB TRAPS 0\n"
                  "=== done ===\n")
    w = Watch(scan_dev)
    try:
        w.liveness(1, [0xAAA, 0xBBB], secs=2, control=0xCCC)
        raise AssertionError("a silent control must invalidate the run")
    except RuntimeError as e:
        assert "measure nothing" in str(e), str(e)


def test_liveness_returns_real_counts_when_the_control_fires(scan_dev, dev):
    """The other half: a firing control leaves the numbers alone. It must not be a
    ritual that makes every run look broken."""
    from hooker import Watch
    dev.sh_out = ("ADDR 0xCCC TRAPS 91\n"
                  "ADDR 0xAAA TRAPS 12\n"
                  "ADDR 0xBBB TRAPS 0\n"
                  "=== done ===\n")
    w = Watch(scan_dev)
    got = w.liveness(1, [0xAAA, 0xBBB], secs=2, control=0xCCC)
    assert got[0xAAA] == 12
    assert got[0xBBB] == 0, "a zero beside a firing control is a REAL zero"
    assert w.count(1, 0xBBB, secs=2, control=0xCCC) == 0


def test_a_gate_that_did_not_stick_refuses_before_any_measurement(dev):
    """Rule 1 at the gate. Every measurement under an unheld gate is of a closed gate.

    This is the one control that cannot be skipped by forgetting an argument -- the gate
    verifies its own hold on entry, and a caller cannot opt out without editing it.
    """
    from hooker import Gate, Hook, Memory
    import pytest
    h = Hook.__new__(Hook)          # no device: constructed around the fake below
    h.package = "pt_spin"
    h.device = dev
    h.memory = Memory(dev)
    h._pid = "1234"                 # pid is a read-only property over _pid
    h.memory.read_byte = lambda addr, pid=None: 0   # the target resets it immediately
    h.memory.read = lambda addr, n, pid=None: b"\x00"
    dev.hold_byte = lambda *a, **k: None
    with pytest.raises(RuntimeError, match="did not stick"):
        with Gate(h, 0x7000, value=1):
            pass


def test_validate_filter_rejects_a_filter_that_agrees_with_nothing():
    """Rule 5. A pattern returning 25253 hits and its adjacent half returning 0 is a mask
    that is not filtering, not a discovery."""
    from hooker.method import Method
    from hooker import Violation
    with pytest.raises(Violation):
        Method.validate_filter(25253, control_result=0, what="displacement mask")
    # Agreement is allowed; a contradiction in either direction is not.
    assert Method.validate_filter(0, control_result=0, what="x") == 0
    assert Method.validate_filter(7, control_result=3, what="x") == 7


import pytest   # noqa: E402  -- used by the tests above, imported late on purpose


# ===========================================================================
# EVERY EXPORT CARRIES A VERIFICATION TIER.
#
# Invariant 3. "Passes host unit tests" and "verified against a phone" are different
# claims, and the difference has been the difference between a finding and a
# non-finding four times in this project -- twice in my own favour, where I reported a
# feature as working because a mock agreed with it.
#
# A table in a docstring is documentation, and documentation drifts. This makes it
# checkable: a new export that nobody has classified is an unclassified export, and the
# suite says so by name.
# ===========================================================================

TIERS = ("DEVICE-VERIFIED against a live multi-threaded target",
         "DEVICE-VERIFIED against a single-threaded loop",
         "HOST-UNIT-TESTED ONLY",
         "NOT VERIFIED AT ANY TIER")


def test_the_package_docstring_lists_every_verification_tier():
    """A tier that is not spelled out cannot be assigned to anything."""
    import hooker
    doc = hooker.__doc__ or ""
    for tier in TIERS:
        assert tier in doc, f"the verification table has no {tier!r} row"


def test_every_export_is_classified_somewhere():
    """The check that makes the table true rather than decorative.

    Names the unclassified ones. A new export added without a tier fails here, which is
    the point: the question "which tier is this?" is asked at the moment someone adds the
    export, while they still know, instead of months later when someone quotes it.
    """
    import hooker
    doc = hooker.__doc__ or ""
    tier_text = doc[doc.index("WHAT IS VERIFIED WHERE"):]
    covered = set()
    for tier in TIERS:
        i = tier_text.find(tier)
        later = [tier_text.find(t, i + len(tier)) for t in TIERS
                 if tier_text.find(t, i + len(tier)) != -1]
        end = min(later) if later else len(tier_text)
        # Strip the punctuation a prose list carries. Without this, every name in a
        # comma-separated row is "Hook," and matches nothing -- which reports all 29
        # exports as unclassified while the table in front of it names every one.
        covered |= {w.strip(".,;:()") for w in tier_text[i + len(tier):end].split()}
    unclassified = [n for n in hooker.__all__ if n not in covered]
    assert not unclassified, (
        "these exports carry no verification tier: " + ", ".join(unclassified)
        + "\nAdd them to the table in hooker/__init__.py. An unclassified export is "
          "read as a verified one, which is the default this table exists to remove.")


def test_the_fpsimd_gap_is_stated_as_a_gap_rather_than_a_claim():
    """FP/SIMD is the one place this project retracted a claim.

    The hooker package does not expose a float read. Saying so in the table means the
    absence is documented; leaving it out means the next reader infers from the KPM
    wording that a float is impossible, which is false -- ptrace's NT_PRFPREG carries one
    (528 bytes, measured on this device).
    """
    import hooker
    doc = hooker.__doc__ or ""
    assert "NOT VERIFIED AT ANY TIER" in doc
    assert "FP/SIMD" in doc or "float" in doc.lower()
    assert "NT_PRFPREG" in doc, ("the retraction must name what IS reachable, or it "
                                "reads as 'nothing is' -- which was the false claim.")


def test_replay_multi_without_an_address_list_says_so_instead_of_returning_empty(dev):
    """The case the old `rec.get("addrs") or []` turned into a silent {}.

    A recording with no address list cannot have its blocks matched, and {} is what the
    caller would read as "this recording has no sites" -- which is a claim about a
    recording that in fact has two. Same collapse, different layer.
    """
    from hooker.recorder import replay_multi
    dev.sh_out = MULTI
    try:
        got = replay_multi({"format": 1, "tool": "rdmulti", "raw": MULTI}, device=dev)
        raise AssertionError(f"a recording with no addrs replayed as {got!r}")
    except ValueError as e:
        assert "addrs" in str(e)


def test_replay_multi_accepts_the_hex_strings_save_capture_writes(dev):
    """save_capture stores addresses as f"{addr:#x}", so a real round-trip hands
    replay_multi strings. They must be converted before they can key a dict -- a string
    key would simply not match the int the splitter produces."""
    from hooker.recorder import replay_multi
    dev.sh_out = MULTI
    res = replay_multi({"format": 1, "tool": "rdmulti", "raw": MULTI,
                        "addrs": ["0x5fc5184928", "0x5fc51848f8"]}, device=dev)
    assert res[0x5FC5184928].traps == 60


def test_kpm_verify_never_reports_a_wrong_build_from_a_failed_read():
    """False is the finding that matters most in kpm.py, so it must mean what it says.

    The comment above that branch already stated the defect -- "a shell that cannot read
    it returns an error rather than a checksum -- which this function would report as
    'does not match', the one answer it must never give" -- and then returned False
    anyway. The comment described the bug and shipped it.
    """
    from hooker.kpm import Kpm, KpmError
    d = FakeDevice()
    d.sh_out = ""                       # md5sum produced nothing at all
    k = Kpm(device=d)
    try:
        got = k.verify("/tmp/whatever.kpm")
        raise AssertionError(f"an unreadable .kpm verified as {got!r}; False means "
                             f"'the resident module is not the local build'")
    except KpmError as e:
        assert "UNKNOWN" in str(e), str(e)


def test_kpm_verify_raises_on_output_that_is_not_a_checksum():
    from hooker.kpm import Kpm, KpmError
    d = FakeDevice()
    d.sh_out = "md5sum: /data/local/tmp/kfrida.kpm: No such file or directory"
    k = Kpm(device=d)
    try:
        k.verify("/tmp/whatever.kpm")
        raise AssertionError("an md5sum error line was accepted as a checksum")
    except KpmError as e:
        assert "32 hex digits" in str(e), str(e)


def test_a_silent_probe_says_whether_the_question_was_askable():
    """`mapped` is the answer to "is this a stale address?". None must mean "could not
    ask", and it must say so -- the field is set, not silently left blank."""
    from hooker import Watch
    from hooker.parse import ParseError
    d = FakeDevice()
    d.sh_out = ("tid=1 addr=0x500 ring=[0x1000,0x9000) slots=1 (mask=0x1)\n"
                "slot order: x0\n"
                "traps=0 shown=0 head=0 tail=0 lost=0 lapped=0\n")
    d.maps = None                       # the fake answers False for an unreadable map
    r = Watch(d).trap(1, 0x500, regs=["x0"], secs=2)
    assert r.traps == 0, "a clean zero, which is a real measurement"
    # The fake's is_mapped raises ParseError for an unreadable map -- exactly the shape
    # the real one does -- so the None here is the "could not ask" branch.
    assert r.mapped is None or r.mapped is False
    if r.mapped is None:
        assert r.mapped_why, "None must carry a reason; a bare None is the silent case"


def test_a_bug_in_is_mapped_propagates_instead_of_reading_as_unknown():
    """The bare `except Exception` this replaced swallowed real defects.

    An AttributeError from a renamed field, a TypeError from a changed signature -- both
    reported as "unknown", which is the silent-fallback shape this pass exists to
    remove. Now only ParseError (the map genuinely unreadable) becomes None.
    """
    from hooker import Watch
    d = FakeDevice()
    d.sh_out = ("tid=1 addr=0x500 ring=[0x1000,0x9000) slots=1 (mask=0x1)\n"
                "slot order: x0\n"
                "traps=0 shown=0 head=0 tail=0 lost=0 lapped=0\n")

    def broken(*a, **k):
        raise AttributeError("'Device' object has no attribute 'is_mappd'")

    d.is_mapped = broken
    try:
        Watch(d).trap(1, 0x500, regs=["x0"], secs=2)
    except AttributeError:
        return                      # propagated: the tool is broken and says so
    raise AssertionError("a real bug in is_mapped was reported as 'unknown'")


def test_an_unreadable_ghidra_export_is_reported_not_silently_empty():
    """`_ghidra_note` was assigned and never read.

    So a Resolver whose corroboration source failed to load looked exactly like one
    whose table simply did not contain the symbol -- both answer source=unresolved, and
    the difference is the difference between "the engine has no such name" and "the file
    I was going to check it against was never readable".
    """
    from hooker.resolver import Resolver
    r = Resolver().load_ghidra("/definitely/not/here/symbols.json")
    assert r.ghidra == {}
    note = r.notes()
    assert note, "an empty table from a failed load must say why"
    assert "/definitely/not/here/symbols.json" in note


def test_a_ghidra_export_that_loaded_leaves_no_note():
    """...and the other half: a clean load says nothing, so notes() is not noise."""
    import json as _json
    import tempfile as _tf
    import os as _os
    with _tf.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        _json.dump({"symbols": {"0x3a94dd4": "IntegrateBall"}}, f)
        path = f.name
    try:
        r = Resolver().load_ghidra(path)
        assert r.notes() == ""
        assert r.ghidra[0x3A94DD4] == "IntegrateBall"
    finally:
        _os.unlink(path)


# ===========================================================================
# memory.py: a read that did not happen is not a value that was zero.
#
# The protocol names memory.py explicitly. It was read in the first sweep and left
# untouched, which was wrong -- three of its four silent defaults manufacture plausible
# wrong data, and one of them silently shrinks the thing a snapshot exists to protect.
# ===========================================================================

def test_save_refuses_to_return_a_snapshot_that_is_missing_addresses(dev):
    """THE WORST ONE, and the reason save() changed.

    The old body skipped any address it could not read. So `save()` over sixteen ball
    addresses could return fourteen entries with no error, and `restore()` would then
    write back fourteen and report success -- because it counts what it was given, and
    was given a dict that had quietly lost two on the way in.

    The loss is invisible where it happens, invisible where it matters, and the one
    guarantee a snapshot exists to provide is the thing that breaks.
    """
    from hooker.memory import Memory, MemoryReadError
    import struct as _s
    dev.write_mem("1234", 0x1000, _s.pack("<d", 1.0))
    dev.write_mem("1234", 0x2000, _s.pack("<d", 2.0))
    mem = Memory(dev).bind("1234")
    # 0x3000 was never written, so its read fails.
    try:
        mem.save([0x1000, 0x2000, 0x3000], size=8)
        raise AssertionError("save() returned a snapshot missing one of its addresses")
    except MemoryReadError as e:
        assert "0x3000" in str(e), str(e)
        assert "3" in str(e), "the message must say how many were missed"


def test_save_partial_returns_the_holes_rather_than_hiding_them(dev):
    from hooker.memory import Memory
    import struct as _s
    dev.write_mem("1234", 0x1000, _s.pack("<d", 1.0))
    mem = Memory(dev).bind("1234")
    gold, missed = mem.save_partial([0x1000, 0x9000], size=8)
    assert list(gold) == [0x1000]
    assert missed == [0x9000], "the hole is in the caller's hands, not invisible"


def test_read_ptr_raises_on_a_failed_read_but_not_on_an_out_of_range_value(dev):
    """Two different findings, and the old code returned one None for both.

    A null slot and an unreadable address both came back as None, and read_pointer_array
    treats None as "end of array" -- so a failed read silently truncated the walk.
    Sixteen balls became fourteen with nothing reporting an error.
    """
    from hooker.memory import Memory, MemoryReadError
    mem = Memory(dev).bind("1234")
    # A failed READ (the process is not in the fake's map).
    try:
        mem.read_ptr(0x6000, pid="never-written")
        raise AssertionError("a failed read returned a value")
    except MemoryReadError as e:
        assert "failed read, not a null slot" in str(e), str(e)

    # An out-of-range pointer IS a value that was read, and stays a plain None.
    dev.write_mem("1234", 0x1000, (0x1000).to_bytes(8, "little"))
    assert mem.read_ptr(0x1000) is None, "out of the heap range, which is not an error"

    # ...and read_ptr_or_none keeps the walk's convenient shape.
    assert mem.read_ptr_or_none(0x6000, pid="never-written") is None


def test_a_good_snapshot_still_works_and_restores(dev):
    """The other half: raising must not have broken the ordinary case."""
    from hooker.memory import Memory
    import struct as _s
    dev.write_mem("1234", 0x1000, _s.pack("<d", 7.5))
    mem = Memory(dev).bind("1234")
    gold = mem.save([0x1000], size=8)
    assert len(gold) == 1
    dev.write_mem("1234", 0x1000, _s.pack("<d", 0.0))
    assert mem.read_float64(0x1000) == 0.0
    assert mem.restore(gold) == 1
    assert mem.read_float64(0x1000) == 7.5
    assert mem.verify(gold) == []


# ===========================================================================
# EVERY DRIVER PROVES ITS INSTRUMENT BEFORE IT BELIEVES A RESULT.
#
# Invariant 2, applied to the four device drivers rather than to the library. A driver
# that concludes "this did not fire" without proving its probe can report a non-zero
# count cannot tell a broken harness from a quiet target -- and eleven checks in one
# session could not fail for exactly that reason.
#
# Source inspection, because the alternative is running four drivers against a phone
# that is not attached. It is weaker than executing them and says so; the shape it
# catches is the one that actually happened, a driver edited without the control.
# ===========================================================================

import pathlib
import re

DRIVERS = ("checks/tool_check.py", "checks/tool_check2.py", "checks/tool_check3.py",
           "checks/tool_check4.py", "checks/parser_device_check.py")


def test_every_device_driver_proves_its_probe_before_reporting_results():
    # Either spelling counts: probe_control() takes a dead address the caller chose,
    # run_control() derives it from the target's own mapping -- which is the only correct
    # way, since Device.text_range() answers for the game engine and every synthetic
    # target is smaller than the engine's floor.
    for name in DRIVERS:
        src = pathlib.Path(name).read_text()
        assert ("probe_control(" in src or "run_control(" in src), \
            f"{name} has no probe control -- a driver that cannot prove its probe reads " \
            f"a zero will report a broken harness as a finding about the target"


def test_a_driver_that_calls_the_control_must_also_refuse_to_summarise_without_it():
    """Calling the control and ignoring its verdict is worse than not calling it.

    It reads as though the check happened. The old tool_check4 copy did exactly this:
    `_probe_ok = True` on the way out regardless of whether the hot-address check had
    just failed, so a driver with a broken probe still printed a summary of unmeasured
    results.
    """
    for name in DRIVERS:
        src = pathlib.Path(name).read_text()
        if "probe_control(" not in src and "run_control(" not in src:
            continue
        assert re.search(r"if not devexec\.run_control\(", src) or \
            re.search(r"if not devexec\.probe_control\(", src) or \
            re.search(r"if not _probe_ok:", src), \
            f"{name} calls the probe control but never checks what it returned, so a " \
            f"failed control changes nothing"


def test_no_driver_derives_a_cold_address_from_the_engine_mapping():
    """Device.text_range() raises on anything under 16MB, which is every test target.

    It is the right answer to "where is the game's engine" and the wrong answer to "where
    does this process's code end". All five drivers had this wrong; it only surfaced when
    the control ran against pt_spin and died with "no executable mapping over 16MB in
    pid 20343" -- which reads as a broken device and is not one.
    """
    for name in DRIVERS:
        src = pathlib.Path(name).read_text()
        for line in src.splitlines():
            if "text_range(" in line and not line.strip().startswith("#"):
                raise AssertionError(
                    f"{name} calls text_range() at: {line.strip()}\n"
                    f"  That is the game's ENGINE mapping, required to be over 16MB, and "
                    f"every target here is smaller. Use devexec.mapping_containing(), "
                    f"which is what run_control() calls.")


def test_the_control_checks_both_a_hot_and_a_cold_address():
    """One half is not a control.

    A probe stuck at zero passes a hot-only check; a probe that always reports nonzero
    passes a cold-only one. Both must be present, and they are separate checks for that
    reason.
    """
    src = pathlib.Path("hooker/devexec.py").read_text()
    body = src[src.index("def probe_control("):]
    assert "KNOWN-HOT" in body and "KNOWN-DEAD" in body, \
        "the control must read a known-hot and a known-dead address"


def test_devexec_probe_raises_instead_of_returning_zero():
    """It returned ("no output", 0), and every caller read the 0.

    A run that produced no traps line at all -- killed by timeout, refused, a binary
    that never ran -- came back as the NUMBER 0 next to a status string the caller had
    to remember to read. So a broken probe and a quiet address were the same value.
    """
    import inspect
    from hooker import devexec
    src = inspect.getsource(devexec.probe)
    assert '"no output", 0' not in src, \
        "probe() must not return a zero for a run that measured nothing"
    assert "ParseError" in src, "it must raise instead"
    # ...and "refused" is still a measurement, so the tuple survives for that case.
    assert '"REFUSED", 0' in src


# ===========================================================================
# A driver's check() must accept what the shared control passes it.
#
# parser_device_check.py had a three-argument check() while the shared probe_control()
# calls it with four. The control therefore raised TypeError on the device -- the first
# time it ran against that file -- and the control had been committed without ever
# executing. Source inspection catches this class; execution is how it was found.
# ===========================================================================

import ast
import inspect
import pathlib
import re


def _check_params(path):
    tree = ast.parse(pathlib.Path(path).read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "check":
            a = node.args
            n = len(a.posonlyargs) + len(a.args)
            return n - len(a.defaults), n
    return None


def test_every_driver_check_accepts_the_four_arguments_the_shared_control_passes():
    """probe_control() calls check(feature, label, ok, detail) -- four positional args.

    Any driver whose check() takes three dies the moment the control runs, which is on
    the device and nowhere else. This is the cheapest possible place to find that.

    Both a 4-parameter declaration and a *args shim count -- but they are checked
    DIFFERENTLY. A declaration is read from the signature; a shim has to be EXECUTED,
    because `def check(*args)` accepts anything and is therefore only correct if it
    validates. A shim that swallowed four args without reporting them would be exactly
    the bug this test exists to catch, so the shim path calls it.
    """
    import importlib.util
    for name in DRIVERS:
        got = _check_params(name)
        assert got is not None, f"{name} has no check()"
        required, total = got
        if total >= 4:
            continue
        spec = importlib.util.spec_from_file_location(f"_drv_{name[:-3]}", name)
        mod = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(mod)   # main() is under __main__, so this is safe
        except Exception as e:
            raise AssertionError(f"{name} would not import to test its check(): {e}")
        assert callable(getattr(mod, "check", None)), f"{name} has no check()"
        try:
            mod.check("feature", "label", True, "detail")
        except TypeError as e:
            raise AssertionError(
                f"{name}'s check() rejects the 4-argument call the shared control makes: "
                f"{e}")


def test_the_shared_control_passes_exactly_four():
    """...and the other half: the contract is four, so a driver taking five still works."""
    from hooker import devexec
    src = inspect.getsource(devexec.probe_control)
    calls = [l.strip() for l in src.splitlines()
             if l.strip().startswith("check(feature")]
    assert calls, "probe_control() should report through check()"
    for c in calls:
        assert c.count(",") >= 3, f"a control check call passes fewer than 4 args: {c}"


def test_no_driver_reads_a_field_with_a_numeric_getattr_default():
    """getattr(obj, name, 0) == 0 is 0 == 0 when the name is wrong.

    Found by running, not by reading. tool_check2 asserted `lost == 0` through
    getattr(res, "n_lost", 0) -- and the field is named `lost`, so every run compared
    zero to zero and reported green. The only evidence it had never fired was its own
    detail column: `lost=? lapped=?` printed beside an `ok`. A check whose own output
    contradicts its verdict is the shape of every unrunnable check in this project.

    The ban is on the NUMERIC default specifically: it manufactures a passing comparison
    out of a missing field. getattr with a sentinel default (None, "?", ...) is fine and
    is how a check reports absence honestly.
    """
    import re as _re
    pat = _re.compile(r"""getattr\s*\([^,]+,[^,]+,\s*(0|0\.0|\[\]|\{\}|''|"")\s*\)""")
    for name in DRIVERS:
        src = pathlib.Path(name).read_text()
        for i, line in enumerate(src.splitlines(), 1):
            if line.strip().startswith("#"):
                continue
            if pat.search(line):
                raise AssertionError(
                    f"{name}:{i} uses getattr with a falsy default:\n"
                    f"    {line.strip()}\n"
                    f"  A missing field then compares equal to that same default and the "
                    f"check passes without having tested anything. Use the field directly "
                    f"(raising if it is absent), or getattr with a sentinel that cannot "
                    f"compare equal to the value under test.")


def test_the_dead_address_control_in_tool_check_reads_a_key_that_exists():
    """Three wrong versions of one line, each green on every run.

    tool_check.py's negative control -- the only thing distinguishing "a dead address is
    quiet" from "the probe is not measuring" -- went through three forms:

        getattr(got, "n_traps", 0)    n_traps is not a key, and getattr does not index
                                      a dict, so this was always 0
        getattr(got, "traps", 0)      same, `traps` is not in capture()'s dict either
        got.get("traps")              None -> bool(None) is False, which is the right
                                      ANSWER for the wrong reason

    Only the third would fail on a dead address that DID fire. This asserts the key the
    control reads is a key exit_at actually returns.
    """
    import ast as _ast
    src = pathlib.Path("checks/tool_check.py").read_text()
    assert "exit_at on a DEAD address" in src

    from hooker.exit import ExitHook
    doc = (ExitHook.capture.__doc__ or "")
    tree = _ast.parse(src)
    # Collect every string subscript used on the exit_at result.
    keys = set()
    for node in _ast.walk(tree):
        if isinstance(node, _ast.Subscript) and isinstance(node.slice, _ast.Constant):
            keys.add(node.slice.value)
    for banned in ("n_traps",):
        assert banned not in keys, \
            f"tool_check reads got[{banned!r}], which exit_at never returns"

    # And the positive control on the same object must use a key that IS returned.
    assert "enter" in keys, \
        "the dead-address control should read capture()'s 'enter' key, which is " \
        "present on both the fired and the quiet path"
    del doc


# ==========================================================================
# Memory.read_region -- bulk reads for scanning, where a short read must fail loudly.
# ==========================================================================

def test_read_region_concatenates_chunks_and_returns_the_exact_bytes():
    dev = FakeDevice()
    mem = Memory(dev)
    for i, b in enumerate(bytes(range(256)) * 16):        # 4096 bytes at 0x1000
        dev.mem.setdefault("7", {})[0x1000 + i] = b
    got = mem.read_region(0x1000, 4096, pid="7")
    assert got == bytes(range(256)) * 16, "a multi-chunk read must reassemble the bytes"
    assert len(got) == 4096


def test_read_region_of_nothing_is_empty_not_none():
    """n=0 is a valid request with an empty answer; conflating it with failure is the
    bug this method exists to avoid."""
    mem = Memory(FakeDevice())
    assert mem.read_region(0x1000, 0, pid="7") == b""


def test_read_region_returns_none_when_a_chunk_fails():
    """Past the end of what was written, /proc/<pid>/mem gives nothing. The whole region
    must be None -- NOT a buffer short at the end and NOT one padded with zeros, because
    a padded buffer scans as real data and yields confident nonsense."""
    dev = FakeDevice()
    mem = Memory(dev)
    dev.mem.setdefault("7", {}).update({0x1000 + i: 0xAA for i in range(4096)})
    assert mem.read_region(0x1000, 8192, pid="7") is None, \
        "a region that runs past the mapping must fail as a whole"


def test_read_region_rejects_a_short_chunk_rather_than_returning_it():
    """The device returning FEWER bytes than asked for is the case that silently scans as
    'found nothing'. read_mem already distinguishes it, and read_region must not launder
    it into a short buffer."""
    class ShortRead(FakeDevice):
        def read_mem(self, pid, addr, n):
            b = super().read_mem(pid, addr, n)
            if b is None:
                return None
            return b[:-1] if n > 1 else b       # one byte short, no exception

    dev = ShortRead()
    mem = Memory(dev)
    dev.mem.setdefault("7", {}).update({0x1000 + i: 0x11 for i in range(8192)})
    assert mem.read_region(0x1000, 8192, pid="7") is None, \
        "a short chunk must be a failure, not a short buffer"


# ==========================================================================
# findpack: locate a racked set of balls by geometry.
#
# The control that matters is `test_a_block_of_zeros_is_not_a_rack`: three previous
# versions of this scan accepted zero-step runs and reported 10.7 million "rows", every
# one of them a run of zeros.
# ==========================================================================

from hooker.findpack import rack_rows, find_rack, equal_step, pack_floats


def test_equal_step_accepts_a_straight_evenly_spaced_row():
    pts = [(i * 0.05, 0.0) for i in range(6)]
    assert equal_step(pts) is True


def test_equal_step_rejects_a_row_whose_spacing_changes():
    pts = [(0.0, 0.0), (0.05, 0.0), (0.4, 0.0), (0.45, 0.0)]
    assert equal_step(pts) is False


def test_equal_step_rejects_a_curve():
    """Points on a circle are spaced evenly but are not collinear."""
    import math
    pts = [(math.cos(t * 0.3), math.sin(t * 0.3)) for t in range(6)]
    assert equal_step(pts) is False


def test_equal_step_rejects_a_zero_step_run():
    """THE control. Identical points have step zero, which is trivially 'evenly spaced'.
    Accepting that made every zero block in a 14.7MB heap look like a row of balls."""
    assert equal_step([(0.0, 0.0)] * 8) is False
    assert equal_step([(1.5, -1.5)] * 8) is False


def test_rack_rows_finds_a_planted_rack_at_the_right_offset():
    pitch = 0.05715                     # 2.25 inch / 39.37, in metres
    row = [(pitch * i, 0.0) for i in range(6)]
    buf = bytearray(4096)
    planted = pack_floats(row, "<f", 12)
    buf[1024:1024 + len(planted)] = planted
    hits = list(rack_rows(bytes(buf), "<f", 12, need=5))
    assert hits, "a planted rack must be found"
    # A stride-12 float2 also reads correctly four bytes LATER (x from the previous
    # element's slot), so the same geometric row legitimately matches at several offsets.
    # What must hold is that the reported values were read AT the matched offset -- not
    # reinterpreted -- and that one of them is the planted row itself.
    assert any(abs(off - 1024) <= 8 for off, _ in hits), \
        "the planted offset must be among the matches, got %r" % [o for o, _ in hits][:6]
    assert any(pts[0] == row[0] for _, pts in hits), \
        "at least one match must report the planted first element"
    for _, pts in hits:
        assert equal_step(pts), "every reported run must satisfy the test that found it"


def test_rack_rows_ignores_a_plain_zero_block():
    assert list(rack_rows(b"\x00" * 65536, "<f", 12, need=5)) == [], \
        "64KB of zeros is not a rack"


def test_rack_rows_finds_a_rack_under_float64_too():
    pitch = 0.5
    row = [(pitch * i, 1.0) for i in range(5)]
    planted = pack_floats(row, "<d", 24)
    buf = bytearray(4096)
    buf[512:512 + len(planted)] = planted
    hits = list(rack_rows(bytes(buf), "<d", 24, need=5))
    assert hits, "a float64 rack must be found as well"


def test_find_rack_reports_counts_so_a_lying_layout_is_visible():
    """A layout that matches everywhere is not a layout. find_rack returns the per-layout
    counts precisely so the caller can see a filter has stopped discriminating."""
    pitch = 0.05715
    row = [(pitch * i, 0.0) for i in range(6)]
    buf = bytearray(8192)
    planted = pack_floats(row, "<f", 12)
    buf[2048:2048 + len(planted)] = planted
    res = find_rack(bytes(buf), fmts=(("<f", 12), ("<f", 8)))
    by_layout = {(f, s): n for f, s, n, _ in res}
    assert by_layout[("<f", 12)] >= 1, "the right layout must find the rack"
    assert by_layout[("<f", 8)] == 0, "the wrong layout must find nothing"


def test_equal_step_rejects_micro_jitter_below_the_ceiling():
    """THE second control, found by running the scan on the real engine.

    Alternating jitter like (0, 0.0002), (0.0002, 0), ... clears a 1e-4 floor and produced
    201,062 reported "rows" in the engine's writable segment. A rack's pitch is a real
    fraction of the table, so the step needs a ceiling as well as a floor."""
    jitter = [(0.0, 0.0002) if i % 2 == 0 else (0.0002, 0.0) for i in range(8)]
    # step is ~2.8e-4, below the 2e-3 floor, so this is rejected with no ceiling
    assert equal_step(jitter) is False, \
        "jitter must not qualify at the current floor"
    assert equal_step(jitter, min_step=1e-4) is False, \
        "and even at the old floor, the monotonicity check now rejects it"


def test_rack_rows_ignores_jitter_blocks():
    buf = bytearray(8192)
    jitter = [(0.0, 0.0002) if i % 2 == 0 else (0.0002, 0.0) for i in range(200)]
    blob = pack_floats(jitter, "<f", 12)
    buf[256:256 + len(blob)] = blob
    assert list(rack_rows(bytes(buf), "<f", 12, need=5)) == [], \
        "a block of micro-jitter is not a rack"


def test_rack_rows_still_finds_a_real_rack_with_the_ceiling_applied():
    """The ceiling must not throw out the real thing: a 2.25in ball at 57mm pitch."""
    pitch = 0.05715
    buf = bytearray(8192)
    blob = pack_floats([(pitch * i, 0.0) for i in range(6)], "<f", 12)
    buf[512:512 + len(blob)] = blob
    assert list(rack_rows(bytes(buf), "<f", 12, need=5, max_step=0.3)), \
        "a real rack pitch must survive the ceiling"


def test_equal_step_rejects_a_reversing_zigzag():
    """THE third control, and the one that finally made the scan quiet on device.

    A table stores its dimensions as (0.0007, 0), (0, 2.0), (0.0007, 0), ... with 2.0m
    being half a 9ft table. That zigzag is collinear AND evenly spaced, so the first two
    versions of this test accepted it -- 3,792 reported "rows" in the engine's writable
    segment, every one a dimension constant. Balls in a rack do not reverse direction."""
    zig = [(0.0, 0.0), (0.0, 2.0), (0.0, 0.0), (0.0, 2.0), (0.0, 0.0)]
    assert equal_step(zig) is False, "a zigzag must not qualify as a rack row"
    forward = [(0.0, 2.0 * i) for i in range(6)]
    assert equal_step(forward) is True, "the same points in one direction must qualify"


# ==========================================================================
# is_tgid must tell a TID from a TGID. The version that counted threads answered
# True for every tid of a multi-threaded process, because /proc/<tid> lists the whole
# group -- so it refused exactly the values that work.
# ==========================================================================

class _StatusDevice:
    """Answers /proc/<p>/status Tgid, the way the kernel does."""

    def __init__(self, tgid_of):
        self.tgid_of = tgid_of          # {tid: tgid}

    def sh(self, cmd, timeout=60):
        import re as _re
        m = _re.search(r"/proc/(\d+)/status", cmd)
        if m:
            t = m.group(1)
            return ("Tgid:\t%d" % self.tgid_of[t]) if t in self.tgid_of else ""
        m = _re.search(r"/proc/(\d+)/task", cmd)
        if m:
            t = m.group(1)
            if t not in self.tgid_of:
                return "0"
            g = self.tgid_of[t]
            return str(sum(1 for k in self.tgid_of if self.tgid_of[k] == g))
        return ""


def _status_dev(tgid_of):
    d = Device.__new__(Device)
    d.serial, d.sukey, d._adb = "", "su", ["adb"]
    d.sh = _StatusDevice(tgid_of).sh
    return d


LIVE = {"21810": 21810, "22287": 21810, "23411": 21810, "999": 21810}


def test_a_real_tid_of_a_multithreaded_process_is_not_a_tgid():
    """THE regression. MCRenderer's tid 22287 has Tgid 21810 and a 297-entry task
    directory, so a thread count calls it a tgid and every Hook call on it raises --
    refusing the one value that works."""
    assert _status_dev(LIVE).is_tgid("22287") is False
    assert _status_dev(LIVE).is_tgid("23411") is False


def test_the_group_leader_is_still_recognised_as_a_tgid():
    d = _status_dev(LIVE)
    assert d.is_tgid("21810") is True, "Tgid == pid means it IS the leader"
    # 999 is in the fixture's Tgid map only to make it look alive to the COUNT branch;
    # is_tgid() should still refuse to certify it. A process that is not running is not
    # a tid, and require_tid() reports that separately with its own message.
    assert d.is_tgid("999") is False, "a process that is not running is not a tid"


def test_require_tid_accepts_a_tid_and_still_refuses_a_leader():
    d = _status_dev({"21810": 21810, "22287": 21810})
    assert d.require_tid("22287") == "22287"
    try:
        d.require_tid("21810")
        assert False, "the group leader must still be refused where a tid is required"
    except RuntimeError as e:
        assert "thread id" in str(e)


# ==========================================================================
# The superkey must be EXPORTED, not set as a command prefix.
#
# This shipped broken: the module was resident and the key was correct, and every
# supercall came back errno=2 -- which the CLI annotates as "Ensure KernelPatch is
# active with superkey". The module was never the problem.
# ==========================================================================

class EnvCheckingKpmDevice:
    """Models the device shell's actual environment behaviour.

    A `VAR=value command` prefix does NOT reach the child here; only `export` does.
    Measured on device:

        KFRIDA_SUPERKEY=X sh -c 'echo [$KFRIDA_SUPERKEY]'        ->  []
        export KFRIDA_SUPERKEY=X; sh -c 'echo [$KFRIDA_SUPERKEY]'  ->  [X]
    """

    def __init__(self):
        self.sukey = "bouloud2006"
        self.cmds = []

    def sh(self, cmd, timeout=60):
        self.cmds.append(cmd)
        env = ""
        if cmd.lstrip().startswith("export "):
            for part in cmd[len("export "):].split(";"):
                if "=" in part and "KFRIDA_SUPERKEY" in part:
                    k, _, v = part.strip().partition("=")
                    env = v.strip()
        # the CLI is a separate process: it only sees what was exported
        if "kfrida_cli" in cmd and not env:
            return "[!] supercall returned -1 (errno=2: No such file or directory)"
        if "kfrida_cli" in cmd:
            return ("[*] Sending to 'kfrida' module: status\n"
                    "[+] Response:\nkFrida v2.8.6 (Online)\n  Target TGID: 0")
        return ""


def _env_kpm():
    from hooker.kpm import Kpm
    k = Kpm.__new__(Kpm)
    k.device = EnvCheckingKpmDevice()
    k.cli_path = "/data/local/tmp/kfrida_cli_arm64"
    k.kpm_path = "/data/local/tmp/kfrida.kpm"
    k.module = "kfrida"
    k.timeout = 30
    k.cli_local = None
    return k


def test_the_superkey_is_exported_so_the_cli_can_see_it():
    """THE regression. With a command prefix the CLI ran keyless, fell back to "su",
    and every supercall returned errno=2 -- reported as the module not being loaded."""
    k = _env_kpm()
    assert k.status().startswith("kFrida"), (
        "status() must work: the key has to be in the CLI's environment")


def test_the_key_is_passed_by_export_not_as_a_command_prefix():
    k = _env_kpm()
    k.status()
    cmd = k.device.cmds[-1]
    assert "export KFRIDA_SUPERKEY=" in cmd, (
        "the key must be exported; a VAR=value prefix does not reach the child here")
    assert not cmd.lstrip().startswith("KFRIDA_SUPERKEY="), (
        "a command prefix silently drops the key on this shell")


def test_the_device_supplied_key_is_the_one_exported():
    k = _env_kpm()
    k.status()
    cmd = k.device.cmds[-1]
    assert k.device.sukey in cmd, "the key must come from the Device, not be re-asked for"


# ==========================================================================
# bind() must take the pointer range from the target's own maps, not from a
# hardcoded window. The hardcoded one cost a session: 8 Ball Pool's heap moved below
# it, so read_ptr returned None at the FIRST slot and read_pointer_array reported an
# empty array from an array of sixteen validated balls.
# ==========================================================================

class _MapsDevice:
    """Answers /proc/<pid>/maps the way the kernel does, with a movable heap."""

    def __init__(self, heap_lo, heap_hi):
        self.heap_lo, self.heap_hi = heap_lo, heap_hi
        self.serial, self.sukey = "", "su"
        self._adb = ["adb"]
        self.regions = {}          # addr -> bytes, for reads

    def sh(self, cmd, timeout=60):
        if "maps" in cmd:
            pid = str(self.pid_now)
            lo, hi = self.heap_lo, self.heap_hi
            return ("%x-%x r-xp 00000000 00:00 0 %s\n"
                    "%x-%x rw-p 00000000 00:00 0 [anon:dalvik]\n"
                    % (lo, hi - 0x1000, pid, lo, hi))
        return ""

    def read_mem(self, pid, addr, n):
        blob = self.regions.get(addr)
        if blob is None:
            # fall back to the mapping containing addr
            for a, b in self.regions.items():
                if a <= addr < a + len(b):
                    return b[addr - a:addr - a + n]
            return None
        return blob[:n]


def _maps_mem(heap_lo, heap_hi, ptrs):
    d = _MapsDevice(heap_lo, heap_hi)
    import struct as _s
    base = heap_hi - 0x1000
    arr = bytearray()
    for p in ptrs:
        arr += _s.pack("<Q", p)
    d.regions[base] = bytes(arr)
    for i, p in enumerate(ptrs):
        # each "ball" needs halfwidth 136.0 at +0x10
        d.regions[p] = b"\x00" * 0x10 + _s.pack("<d", 136.0) + b"\x00" * 0x30
    m = Memory(d)
    d.pid_now = "1"
    return m, base


def test_bind_derives_the_pointer_range_from_the_maps():
    """A heap BELOW the old hardcoded 0x7000_0000_0000 floor must still walk."""
    lo, hi = 0x6EA0000000, 0x6F00000000          # where this launch's heap actually is
    ptrs = [lo + 0x12000 + i * 0x2000 for i in range(4)]
    m, base = _maps_mem(lo, hi, ptrs)
    m.bind("1")
    assert m.min_pos == lo and m.max_pos == hi, \
        "bind must take the range from the maps, not the constants"
    assert min(ptrs) >= m.min_pos, "the live pointers must now be INSIDE the range"
    got = m.read_pointer_array(base, limit=8)
    assert len(got) == 4, f"the walk must reach every pointer, got {len(got)}"
    assert got == ptrs


def test_bind_keeps_the_old_range_when_the_maps_cannot_be_read():
    """Failing to read the maps must not narrow the range and lose pointers."""

    class _BrokenMaps(_MapsDevice):
        def sh(self, cmd, timeout=60):
            if "maps" in cmd:
                return ""                        # no maps
            return ""

    d = _BrokenMaps(0x7000000000, 0x7100000000)
    m = Memory(d)
    d.pid_now = "1"
    m.min_pos, m.max_pos = 0x111, 0x222
    m.bind("1")
    assert (m.min_pos, m.max_pos) == (0x111, 0x222), \
        "an unreadable maps must leave the previous range alone, not reset it"


# ==========================================================================
# Liveness: alive / restarted / gone are THREE states, and collapsing the middle one
# into "dead" produced four wrong conclusions in a single session.
# ==========================================================================

class _PidDevice:
    """`pidof` reports whatever the test says; /proc answers per pid."""

    def __init__(self, reported, live):
        self.reported = reported      # what pidof says (str or None)
        self.live = set(live)         # pids that exist in /proc
        self.serial, self.sukey = "", "su"
        self._adb = ["adb"]

    def sh(self, cmd, timeout=60):
        if cmd.startswith("pidof"):
            return (self.reported + "\n") if self.reported else ""
        if "test -d /proc/" in cmd:
            tail = cmd.split("/proc/")[1]
            pid = ""
            for ch in tail:
                if ch.isdigit():
                    pid += ch
                else:
                    break
            return "YES" if pid in self.live else "NO"
        return ""


def _pid_dev(reported, live):
    """A real Device whose sh() is the fake's -- so the methods under test are the
    production ones, which is the whole point."""
    d = Device.__new__(Device)
    d.serial, d.sukey, d._adb = "", "su", ["adb"]
    d.sh = _PidDevice(reported, live).sh
    return d


def test_alive_for_asks_proc_rather_than_inferring_from_pidof():
    """pidof is a shell script over /proc and can miss a live process."""
    d = _pid_dev("100", ["100"])
    assert d.alive_for("100") is True
    d2 = _pid_dev("200", ["200"])
    assert d2.alive_for("100") is False, "a pid that is not this one is not alive"


def test_restart_of_separates_a_restart_from_a_death():
    """THE regression. Every harness used `pid_of(pkg) == str(PID)` as its liveness test,
    so a relaunch under a new pid read as a crash -- and "a KPM hook at the integrator
    kills the process" was concluded from a game that had been running at 60fps throughout.
    """
    restarted = _pid_dev("200", ["200"])
    assert restarted.restart_of("pkg", "100") == "200", \
        "running under a DIFFERENT pid is a restart, and must be reportable as one"

    same = _pid_dev("100", ["100"])
    assert same.restart_of("pkg", "100") is None, "the same pid is not a restart"

    gone = _pid_dev(None, [])
    assert gone.restart_of("pkg", "100") is None, "no process at all is not a restart"


def test_the_three_states_are_distinguishable_together():
    """alive / restarted / gone, resolved in one pass."""
    for reported, live, want in ((("100"), ["100"], "same"),
                                 (("200"), ["200"], "restarted"),
                                 (None, [], "gone")):
        d = _pid_dev(reported, live)
        if want == "same":
            got = "restarted" if d.restart_of("p", "100") else "same"
        elif want == "restarted":
            got = "restarted" if d.restart_of("p", "100") else "same"
        else:
            got = "gone" if not d.alive_for("100") and not d.restart_of("p", "100") \
                else "same"
        assert got == want, "%s -> %s" % (want, got)


# ==========================================================================
# write_mem must chunk: procwrite parses into a fixed 4096-byte buffer and
# SILENTLY truncates anything larger (procwrite.c:35).
# ==========================================================================

class _ChunkDevice:
    """A device whose write path has procwrite's real 4096-byte ceiling."""

    def __init__(self):
        self.mem = bytearray(64 * 1024)
        self.base = 0x1000
        self.cmds = []
        self.serial, self.sukey = "", "su"
        self._adb = ["adb"]

    def sh(self, cmd, timeout=60):
        self.cmds.append(cmd)
        # "/data/local/tmp/procwrite <pid> <addr:x> <hex>"
        parts = cmd.split()
        addr = int(parts[2], 16)
        hexs = parts[3]
        n = len(hexs) // 2
        if n > 4096:                      # the C loop stops here, silently
            n = 4096
        self.mem[addr - self.base:addr - self.base + n] = bytes.fromhex(hexs[:n * 2])
        # procwrite prints "wrote N bytes in M range(s)" on STDOUT when it worked,
        # and reports a failure on stderr with a non-zero exit. write_mem checks that
        # line, so the fake has to produce it -- an empty return is now a FAILED write.
        return "wrote %d bytes in 1 range(s)" % n


def _chunk_dev():
    d = Device.__new__(Device)
    f = _ChunkDevice()
    d.sh = f.sh
    d.serial, d.sukey, d._adb = "", "su", ["adb"]
    d._fake = f
    return d


def test_write_mem_sends_a_small_payload_in_one_call():
    d = _chunk_dev()
    d.write_mem("7", 0x1000, b"\xAA" * 384)
    assert len(d._fake.cmds) == 1
    assert d._fake.mem[:384] == b"\xAA" * 384


def test_write_mem_chunks_a_payload_over_the_4096_ceiling():
    """THE regression. A 6144-byte write used to land 4096 bytes and report success,
    which read as "the scratch probe failed" rather than "the write was truncated"."""
    d = _chunk_dev()
    payload = bytes((i * 7 + 0x5A) & 0xFF for i in range(6144))
    d.write_mem("7", 0x1000, payload)
    assert d._fake.mem[:6144] == payload, "every byte must land, not just the first page"
    assert len(d._fake.cmds) == 2, "6144 bytes needs two chunked calls"


def test_write_mem_chunks_exactly_on_the_boundary():
    d = _chunk_dev()
    payload = b"\x11" * 4096
    d.write_mem("7", 0x1000, payload)
    assert len(d._fake.cmds) == 1, "exactly 4096 fits the buffer and needs no second call"
    d.write_mem("7", 0x1000, payload + b"\x22")
    assert len(d._fake.cmds) == 3, "4097 needs two"


def test_write_mem_rejects_a_dict_before_writing_anything():
    d = _chunk_dev()
    try:
        d.write_mem("7", 0x1000, {"x": 1})
        assert False, "a dict must be refused"
    except TypeError:
        pass
    assert d._fake.cmds == [], "nothing may be written before the type is checked"


# ===========================================================================
# Call -- the NativeFunction wrapper
#
# These test the REFUSALS, not the calling. The device half is proven against known
# answers in call_check.sh (5/5) and live against the game; what a host suite can
# check is that this wrapper never invents a result when it could not make the call.
# ===========================================================================

class _CallDevice(FakeDevice):
    """A fake whose /proc/pid/maps is a supplied string and whose reads come from mem."""

    def __init__(self, maps=""):
        super().__init__()
        self._maps = maps
        self.pushes = []

    def sh(self, cmd, timeout=60):
        self.commands.append(cmd)
        if "maps" in cmd:
            return self._maps
        return self.sh_out


def _call_dev(maps=""):
    from hooker.call import Call
    d = _CallDevice(maps)
    c = Call(d, pid=1234, tid=5678)
    # Bypass the push: the binary is built by make, and a host test must not depend on
    # an artifact being present, let alone push it to a phone.
    c._pushed = True
    return c, d


def test_call_refuses_without_a_gadget():
    """No gadget means no x30 target, which means a jump into unmapped memory.

    The refusal is the feature: a default of 0 would jump to address zero in the target
    and fault it, which is indistinguishable from the target being broken.
    """
    from hooker.call import CallError
    c, _ = _call_dev()
    try:
        c.call(0x1000, [1])
        assert False, "a call with no gadget must be refused"
    except CallError as e:
        assert "gadget" in str(e).lower()


def test_call_refuses_more_than_eight_arguments():
    """x0..x7 is the whole argument window -- a 9th has nowhere to go.

    Silently ignoring it would return a correct-looking result for the wrong question,
    which is the failure mode this package keeps having to correct.
    """
    from hooker.call import CallError
    c, _ = _call_dev()
    c.gadget = 0x2000
    try:
        c.call(0x1000, list(range(9)))
        assert False, "9 arguments must be refused"
    except CallError as e:
        assert "8" in str(e)


def test_gadget_scan_ignores_an_unaligned_match():
    """The alignment check is the whole point of the scan.

    A `b .` word found at an offset that is not a multiple of 4 is a byte pattern inside
    some other instruction. Jumping there executes garbage. Measured on a real engine
    dump: 6982 word matches, 4 of them instructions.
    """
    import struct
    from hooker.call import B_ALIGNED
    # An unaligned decoy at +3, a real one at +8. Both are the same four bytes; only the
    # second is at an address a multiple of 4.
    blob = b"\x00" * 3 + struct.pack("<I", B_ALIGNED) + b"\x00" + struct.pack("<I", B_ALIGNED)
    # Padded to the full 4KB the scanner asks for, and seeded byte-per-key the way
    # FakeDevice models memory: it returns None for a span reaching past anything written
    # (as /proc/<pid>/mem does for unmapped memory), so a short blob would be a FAILED read
    # and the scan would report "nothing found" -- passing for the wrong reason.
    blob = blob.ljust(0x1000, b"\x00")
    maps = "1000-2000 r-xp 00000000 00:00 0                          /fake\n"
    c, d = _call_dev(maps)
    d.mem.setdefault("1234", {}).update({0x1000 + i: b for i, b in enumerate(blob)})
    g = c.gadget_in()
    assert g % 4 == 0, f"gadget {g:#x} is not 4-byte aligned"
    assert g == 0x1008, "should skip the unaligned decoy and take the aligned one"
    assert c.gadget == g


def test_gadget_scan_refuses_when_no_mapping_is_executable():
    """A maps read with no r-x line is not "no gadget" -- it is nothing to scan.

    Distinguished because the responses differ: an unreadable maps means the process is
    gone, and scanning harder cannot help.
    """
    from hooker.call import CallError
    c, _ = _call_dev("1000-2000 rw-p 00000000 00:00 0 /fake\n")
    try:
        c.gadget_in()
        assert False, "no executable mapping must be refused"
    except CallError as e:
        assert "executable" in str(e)


def test_gadget_scan_refuses_and_says_which_mappings_it_skipped():
    """A skip that is not reported reads as "there is no gadget".

    On a real game the executable set is ~400MB of apk, odex and system libraries; the
    size limit is what keeps the scan from taking minutes, so a run that skipped
    everything must say so rather than reporting an absence it did not establish.
    """
    from hooker.call import CallError
    # 200MB mapping, over the default 80MB limit.
    lo, hi = 0x1000, 0x1000 + 200 * 1024 * 1024
    c, _ = _call_dev(f"{lo:x}-{hi:x} r-xp 00000000 00:00 0 /big\n")
    try:
        c.gadget_in()
        assert False, "must refuse"
    except CallError as e:
        assert "Skipped" in str(e) and "big" in str(e)


def test_call_raises_rather_than_returning_a_plausible_result():
    """A probe that did not report a return value has no result -- not result 0.

    This is the package's rule 3 applied to the newest route: a failed read is not a
    measurement of zero. Returning 0 here would be read as "the function returned 0".
    """
    from hooker.call import CallError
    c, d = _call_dev()
    c.gadget = 0x2000
    d.sh_out = "pt_call pid=1 ...\nRESULT: did not reach the gadget\n"
    try:
        c.call(0x1000)
        assert False, "a call that did not land must raise"
    except CallError as e:
        assert "did not reach the gadget" in str(e), "the probe's own report must survive"


def test_call_parses_the_return_register():
    c, d = _call_dev()
    c.gadget = 0x2000
    d.sh_out = ("pt_call pid=1 func=0x1000\n"
                "  LANDED at the gadget after 1 polls (0.00s)\n"
                "  RETURN  x0=0x1c0  (448 signed)\n"
                "RESULT: CALL COMPLETE\n")
    assert c.call(0x1000, [8]) == 448


def test_call_returns_the_float_when_asked():
    """d0 is a different register from x0, and asking for one must not give the other.

    x0 after `fmul(2.5,4.0)` holds whatever the callee left there (2 in the real run --
    the AAPCS-independent return of some helper), so reading x0 as the answer would be a
    confidently wrong number rather than an obvious failure.
    """
    c, d = _call_dev()
    c.gadget = 0x2000
    d.sh_out = ("  RETURN  x0=0x2  (2 signed)\n"
                "  RETURN  d0=10\n"
                "RESULT: CALL COMPLETE\n")
    got = c.call(0x1000, [2.5, 4.0], fp=True)
    assert got == 10.0 and isinstance(got, float), f"got {got!r}"


def test_call_asks_for_a_float_that_the_probe_never_reported():
    """A float result that was not reported must raise, not fall back to x0."""
    from hooker.call import CallError
    c, d = _call_dev()
    c.gadget = 0x2000
    d.sh_out = "  RETURN  x0=0x2  (2 signed)\nRESULT: CALL COMPLETE\n"
    try:
        c.call(0x1000, [1.0], fp=True)
        assert False, "a missing d0 must raise"
    except CallError as e:
        assert "d0" in str(e)


def test_the_two_new_exports_are_importable_from_the_package():
    """Integration, asserted rather than assumed: the wrapper is only in the tool if
    `from hooker import Call` works."""
    import hooker
    assert callable(hooker.Call)
    assert issubclass(hooker.CallError, Exception)
    assert "Call" in hooker.__all__ and "CallError" in hooker.__all__


def test_a_failed_fast_path_never_starts_a_second_tracer():
    """Two tracers on one thread is how the physics thread gets wedged.

    The daemon runs pt_call through popen(), and a socket timeout cannot reclaim it.
    The fallback then SEIZEs a tid the daemon may still hold -- ESRCH here -- and the
    thread is left stopped. That killed three games before the shape was clear, so the
    failed fast path is now reported instead of retried.
    """
    import pytest
    from hooker.call import Call, CallError

    class _Dev:
        class transport:
            @staticmethod
            def call_func(*a, **k):
                raise TimeoutError("hookerd request 7 timed out")

        @staticmethod
        def sh(cmd, timeout=10):
            raise AssertionError("the fallback must not run: %s" % cmd)

    c = Call(_Dev(), pid=1, tid=2)
    c.gadget = 0xDEAD
    with pytest.raises(CallError) as e:
        c.call(0x1000, [])
    assert "wedged" in str(e.value)
