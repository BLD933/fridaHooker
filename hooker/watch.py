"""Watch: hardware breakpoints via rdwatch.

Synchronous by construction. No async, no threads, no background tasks -- because two
perf events on one thread contend for the arm64 debug registers and both report
nonsense. That is not a performance caution, it is a correctness one: it produced two
confidently wrong answers in this project, each of which read as a property of the game.

The register mask is built arithmetically from names. Writing `0x4400100` by hand is how
one run ended up with `slot order: x2 x18 x26` and an empty x8 -- the bits were simply
wrong, and rdwatch did exactly what it was told.
"""
import re
from dataclasses import dataclass, field

from .device import Device
from .parse import ParseError, require
from .regions import looks_like_text
from .transport import FpsimdResult
from .types import ArgSpec

RDWATCH = "/data/local/tmp/rdwatch"
RDWATCHD = "/data/local/tmp/rdwatchd"
RDBT = "/data/local/tmp/rdbt"
RDMULTI = "/data/local/tmp/rdmulti"

# Measured on this device (SM-A037G, kernel 4.19.191) by asking for eight execute
# breakpoints on one thread: six armed, two were refused with ENOSPC. So the pool is 6,
# shared between execute and data watchpoints -- arm a watchpoint alongside breakpoints
# and it takes a slot from the same six.
#
# This is a ceiling, not a target. Every armed site traps the thread, and on the physics
# thread that is also the render thread, so four sites on a hot loop costs four times the
# trap rate of one. Two or three is the useful number; six is what the hardware allows.
POOL_SIZE = 6

# rdwatch's default mask: x0, x1, x19, sp.
DEFAULT_REGS = ["x0", "x1", "x19", "sp"]

RDSAMPLE = "/data/local/tmp/rdsample"

VALID_MODES = ("x", "r", "w", "rw")
VALID_LENGTHS = (1, 2, 4, 8)
CHASE_TYPES = ("u8", "u32", "u64", "f32", "f64")


def check_watchpoint(addr: int, mode: str, length: int) -> None:
    """Validate a breakpoint request before spending a round trip on it.

    Each device.sh() costs a root prompt plus adb -- about 10 s -- so a rejected request
    should never reach the device. The C side checks the same things and names the same
    failures; this one exists so a mistake costs nothing.

    The alignment rule is the important one. arm64 requires a data watchpoint's address to
    be naturally aligned to its length, and a misaligned one does NOT fail: perf accepts
    it, allocates a ring, prints a banner, and then simply never fires. That silence reads
    as "nobody writes this field", which is a conclusion this project has already drawn
    four times from a broken harness.
    """
    if mode not in VALID_MODES:
        raise ValueError(f"mode must be one of {VALID_MODES}; got {mode!r}")
    if length not in VALID_LENGTHS:
        raise ValueError(f"length must be one of {VALID_LENGTHS}; got {length!r}")
    if mode != "x" and addr % length:
        down = addr - (addr % length)
        raise ValueError(
            f"watchpoint address {addr:#x} is not {length}-byte aligned. arm64 requires "
            f"it, and a misaligned data watchpoint does not fail -- it just never fires, "
            f"which reads as \"nobody writes {addr:#x}\". Round down to {down:#x} or up "
            f"to {down + length:#x}.")


def _as_bytes8(value: int) -> bytes:
    """The low 8 bytes of a value, for a message. Never raises.

    `int.to_bytes(8, ...)` raises OverflowError above 64 bits, and it appears inside
    valid() -- the function whose entire job is to explain why a result should not be
    believed. A message that can crash the check is worse than no message, and the
    value that would crash it is exactly the kind of malformed input this looks for.
    """
    try:
        return (value & ((1 << 64) - 1)).to_bytes(8, "little")
    except (OverflowError, ValueError):
        return b"?" * 8


def mask_for(regs) -> int:
    """arm64 perf user-register bitmask from register names.

    x0..x30 are bits 0..30 and sp is bit 31.
    """
    m = 0
    for r in regs:
        if r == "sp":
            m |= 1 << 31
        else:
            m |= 1 << int(r[1:])
    return m


@dataclass
class WatchResult:
    """One run of a breakpoint.

    `traps` is the honest signal and the other fields are not: an address that never
    executes yields an empty `regs` with a zero count, and mistaking that for "no data
    available" is how a broken probe looks like a quiet game.

    `mem` is the address reported by a data watchpoint. On this kernel it reads 0x2, which
    is the WCR BAS field (bas+2, the byte offset in the watched range) rather than the
    faulting address -- so treat it as corroboration that the hit landed in the range
    asked for, and read the writer from `ip`, which is measured and correct.
    """
    addr: int = 0
    tid: str = ""
    regs: list = field(default_factory=list)
    traps: int = 0
    slot_order: list = field(default_factory=list)
    raw: str = ""
    mem: int = 0
    ip: int = 0
    frames: list = field(default_factory=list)
    # One chain per trap. `frames` is the first of these, kept as a separate field so the
    # existing single-site API means what it always meant; this is what a multi-site run
    # needs, where a site that fires N times produced N chains and the last one alone
    # would be an arbitrary choice.
    frame_chains: list = field(default_factory=list)
    # Whether the site was actually programmed into a debug register. A multi-site run
    # can come back with some sites refused for want of a comparator, and those must be
    # distinguishable from sites that armed and then never fired -- one is a resource
    # limit, the other is a finding about the code. Default True keeps every existing
    # single-site result meaning what it meant before this field existed.
    armed: bool = True
    # Frames the device REFUSED to present as data, as (fp, ret, reason). Kept separate
    # from `frames` so a rejected frame can never be counted as a real one, and kept at
    # all so the rejection can be inspected: on this device a walk once produced
    # ret=0x3736353433323130 -- the ASCII string "01234567" -- and the absence of this
    # field is why it read as a frame through eight runs.
    rejected: list = field(default_factory=list)
    # Where this capture was written, when `save=` was passed. None otherwise -- a
    # capture that is not persisted has to say so rather than appear merely forgotten.
    saved_to: str | None = None
    # Set by the exit-hook path so a caller can tell "captured the return value" from
    # "the caller had already returned". Collapsing those is how a function returning
    # 412.5 ends up reported as one returning 0.
    exit_of: str = ""
    exit_missed: bool = False
    # The device-side exit capture, as {ret, addr, frame, missed, why}. Populated only
    # when `want_exit=` asked for it; otherwise every key is at its empty default and
    # `ret` is None, which is NOT the same as a function that returned zero.
    exit: dict = field(default_factory=dict)
    # One entry per trap that chased: (reg, pointer_value, [(off, type, value, via)]).
    # Several entries means several samples, which is how a caller tells a stable value
    # from a single reading of something that moves every frame.
    chase: list = field(default_factory=list)
    # Typed decodes of the chased pointers, parallel to the chase specs: [{reg, ptr,
    # struct, ok, fields, why?}]. Present only when the caller passed as_=; `ok=False`
    # carries the validator's reason rather than the fields, because a struct that failed
    # validation is not a struct with some fields missing -- it is a wrong pointer.
    decoded: list = field(default_factory=list)
    # Was the address inside an executable mapping of the target at the time of the
    # probe? Tri-state by intent, and the middle state is the whole point:
    #
    #   None -> not asked, or the probe fired (a trap proves the address was executable)
    #   True -> in an executable mapping, and it never fired: the code exists and did
    #           not run. A finding about the code.
    #   False-> not in an executable mapping: the address was never live here. Almost
    #           always a stale base after a restart.
    #
    # Without this, traps=0 means both of the bad cases at once, and this project has
    # read it as "this code never runs" when it meant "you are pointing at last
    # launch's addresses" -- four separate times.
    mapped: bool | None = None
    # Why `mapped` is None when it is. Populated only by the unreadable-map path, so
    # None is never silent: either nobody asked, or the question could not be asked, and
    # this says which.
    mapped_why: str = ""
    # True when this was parsed from a recording rather than from a live device.
    #
    # A recording is the analysis code's input, not a measurement. It cannot say whether
    # the code still runs: the gate may not have been held, the tid may have been wrong,
    # the physics may not have been executing. Every conclusion in this project came from
    # a LIVE control run in the same window as the target, and that is the discipline
    # Method.observe() enforces by refusing to report when its control is silent. A
    # recording has no control to be silent, so anything wrapping one must check this
    # flag rather than reporting it as a result.
    #
    # Live results never set it. Only the recorder does.
    replay: bool = False
    # Records the kernel reported as PERF_RECORD_LOST, and the byte range a lapped ring
    # overwrote before we read it. Both are zero on a complete run and BOTH mean the
    # same thing to a reader: `traps` is a lower bound rather than a count. In the
    # default non-overwritable mode a dropped record leaves no other trace, so a run
    # that lost 40k of 41k samples is otherwise identical to one that saw a quiet
    # target. That is why they are fields and not something buried in `raw`.
    lost: int = 0
    lapped: int = 0
    # Does this device binary report losses at all? False means an older binary, which
    # is NOT the same as "nothing was lost" -- it means the question is unanswerable.
    reports_losses: bool = False

    @property
    def fired(self) -> bool:
        return self.traps > 0

    @property
    def complete(self) -> bool:
        """Is the sample set known to be whole?

        The property to branch on before treating `traps` as a count. A False here
        means the number is a floor, and a rate computed from it is a floor too --
        which is the direction that produces a confident wrong answer, because a
        truncated sample set looks like a slower function.
        """
        return self.lost == 0 and self.lapped == 0

    def __bool__(self):
        return self.fired

    def first(self) -> dict | None:
        return self.regs[0] if self.regs else None

    def valid(self, regions=None, n_want=None) -> list:
        """Every reason this result should not be believed. Empty means valid.

        Returns a list of failure descriptions rather than a bool, because a bool gives
        the reader nothing to act on and this project has been failed by exactly that: a
        trap produced ret=0x3736353433323130, which decodes to the ASCII string
        "01234567" -- a thread-name buffer read as a return address. It was
        well-formed, monotonically plausible and plainly wrong, and seven of eight runs
        came back with one frame and nothing objected. Nothing COULD object.

        The checks, cheapest first:

          * every return address must be CODE (regions.is_code). This alone rejects the
            leaked buffer: it is in none of the ~4000 mappings. Deliberately "is it code"
            and not "is it mapped" -- a return address in the heap is mapped and still
            wrong.
          * every return address must not look like ASCII text. Independent of maps, so
            it still fires when a bogus address happens to land inside a mapping.
          * frame pointers must strictly increase. The chain walks TOWARD older frames,
            so a decrease means a cycle or that the walk stepped off the stack. The C
            code already stops on this; checking it again here is what lets a caller who
            only has the PARSED output know the walk ended cleanly.
          * trap count must be what was asked for, when n_want is given.

        `regions` is a hooker.regions.RegionMap. Without it the address checks are
        skipped and only the structural ones run -- an unchecked result is reported as
        such rather than as valid.
        """
        bad = []

        for fp, ret, reason in self.rejected:
            bad.append(f"frame at fp={fp:#x} was REJECTED by the device "
                       f"(ret={ret:#x}): {reason}")
            if looks_like_text(ret):
                bad.append(
                    f"  and that return address is printable ASCII "
                    f"{_as_bytes8(ret)!r} -- data, not code")

        for i, (fp, ret) in enumerate(self.frames):
            if regions is not None and not regions.is_code(ret):
                bad.append(
                    f"frame {i}: return address {ret:#x} is not code "
                    f"(it is {regions.classify(ret)}) -- not a return address")
            if looks_like_text(ret):
                bad.append(
                    f"frame {i}: return address {ret:#x} is printable ASCII "
                    f"{_as_bytes8(ret)!r} -- that is data, not code")

        fps = [f[0] for f in self.frames]
        for a, b in zip(fps, fps[1:]):
            if b <= a:
                bad.append(
                    f"frame pointer went from {a:#x} to {b:#x}: the chain should "
                    f"increase toward older frames, so this is a cycle or the walk "
                    f"left the stack")
                break

        if not self.armed:
            bad.append("the site was never armed (no comparator was free), so nothing "
                       "was measured about this address")

        if n_want is not None and self.fired and self.traps < n_want:
            bad.append(f"{self.traps} traps, {n_want} asked for -- the run ended early, "
                       f"so this is a partial sample rather than the steady state")

        if not self.frames and self.fired:
            bad.append("traps were counted but no frames came back")

        # Incompleteness is a reason not to believe the COUNT, and it is listed with the
        # rest rather than left for the caller to notice. A dropped record leaves no
        # other trace, so this is the only place the loss can surface -- and a caller
        # that never looks at `lost` would otherwise compute a rate from a lower bound,
        # which reads as a slower function and is the direction that produces a
        # confident wrong answer.
        if self.lost:
            bad.append(f"the kernel dropped {self.lost} record(s) (PERF_RECORD_LOST), so "
                       f"traps={self.traps} is a lower bound rather than a count")
        if self.lapped:
            bad.append(f"the ring lapped: the producer overwrote {self.lapped} byte(s) "
                       f"before this read, so records between the old tail and the new "
                       f"head are gone and traps={self.traps} is a lower bound")

        return bad

    def named_frames(self, base: int, symbols=None, max_delta: int = 0x1000,
                     modules=None) -> list:
        """The frame walk with function names attached.

        Returns [(fp, return_address, name), ...] innermost first. `name` is None where
        the address is not confidently attributable -- usually libc or another library,
        which are outside the engine table. Those frames are the boundary: naming them
        would be a guess, and a chain that leaves the engine is a normal result rather
        than a failed one.

        `symbols` defaults to the shared table in hooker.symbols, which describes build
        4035 of the engine. Pass a different one if you are reading a different binary --
        there is nothing in the table that can detect a mismatch, because the engine has
        no symbol table to check against.

        With a `modules` map, frames the engine table cannot name come back carrying the
        MODULE they landed in, which is the part worth knowing: the engine's shot driver
        has no caller inside the engine, so the caller is somewhere else, and "somewhere
        else" becomes a library name.
        """
        if modules is not None:
            return modules.annotate(self.frames, base, symbols)
        if symbols is None:
            from .symbols import table as _table
            symbols = _table()
        return symbols.symbolize_frames(self.frames, base, max_delta)

    def chain(self, base: int, symbols=None, max_delta: int = 0x1000,
              modules=None) -> str:
        """The frame walk as readable lines: "physics_step", "IntegrateBall+0x1c".

        Pass a ModuleMap to name the frames that leave the engine by library. Without
        one this is exactly what it always was, so existing callers are unaffected.
        """
        if modules is not None:
            return modules.format_chain(self.frames, base, symbols)
        if symbols is None:
            from .symbols import table as _table
            symbols = _table()
        return symbols.format_chain(self.frames, base, max_delta)

    def writer(self) -> int:
        """The instruction that trapped -- for a data watchpoint, the writer.

        `ip` is stripped from every sample during parsing, so it is carried here
        separately rather than inside the register dicts. That strip is correct for an
        execute breakpoint, where you already know the address, and it is wrong for a
        watchpoint, where `ip` is the entire answer: "who writes this field".
        """
        return self.ip or 0


class ChaseField:
    """One field of a chased struct: an offset, a type, and how to print it.

    Deliberately explicit rather than inferred. "Read 16 bytes and hope" is how a probe
    ends up reporting a plausible float that was really a pointer, and the ball struct's
    validator (halfwidth 136.0) is exactly the thing that tells a real struct from a
    wrong one -- so the caller names the fields they care about.
    """
    __slots__ = ("off", "type")

    def __init__(self, off: int, type: str):
        if type not in CHASE_TYPES:
            raise ValueError(f"chase type must be one of {sorted(CHASE_TYPES)}; "
                             f"got {type!r}")
        self.off = off
        self.type = type

    def spec(self) -> str:
        return f"{self.off:#x}={self.type}"

    def __repr__(self):
        return f"ChaseField({self.off:#x}, {self.type!r})"


class Chase:
    """A pointer chase: read these fields, out of this register, at the trap.

    This collapses a question like "what was x1 pointing at when physics_step was
    entered" from three adb round trips into one arming. It works because the read
    happens INSIDE the trap window: a hardware breakpoint does not stop the thread, so a
    host-side dereference would read the NEXT frame's data, or none at all.

    Bounded on the device -- max 8 specs, 16 fields each, 512 bytes read per trap -- and
    a register is only followed if its value is mapped. An unbounded chase on the render
    thread is a stall, which is what killed the process in an earlier GL-mutex teardown.
    """
    __slots__ = ("reg", "fields", "via")

    def __init__(self, reg: str, fields, via: int = None):
        if not reg.startswith("x") or not reg[1:].isdigit():
            raise ValueError(f"chase reg must look like 'x1', got {reg!r}")
        self.reg = reg
        self.fields = [f if isinstance(f, ChaseField) else ChaseField(*f)
                       for f in fields]
        if not self.fields:
            raise ValueError("a chase needs at least one field")
        self.via = via

    def spec(self) -> str:
        s = f"{self.reg}:" + ",".join(f.spec() for f in self.fields)
        if self.via is not None:
            s += f"@via={self.via:#x}"
        return s


def chase_spec(chases) -> str:
    """Render Chase objects for the command line, SPACE-separated.

    Space, and not ';' -- which looks obvious and silently halves the work. This string
    goes through `adb shell`, where ';' ends the command: a two-spec chase joined with ';'
    was split before rdbt ever saw it, rdbt parsed the first spec, and the second register
    was never chased. Nothing failed -- the run reported a successful chase of the wrong
    register. A space cannot appear inside a spec, so it is unambiguous.
    """
    if isinstance(chases, Chase):
        chases = [chases]
    elif isinstance(chases, ArgSpec):
        chases = [chases.to_chase()]
    elif not isinstance(chases, (list, tuple)):
        chases = [chases]
    return " ".join(c.spec() for c in chases)


class Sample:
    """A distribution over many samples, rather than one reading.

    WHY THIS EXISTS. n_want=8 out of a ~700 Hz loop answers "what does this register
    hold", which is the right question once and a useless one repeatedly. Answering "is
    the backtrace reliable?" by running the same probe eight times and comparing is how a
    misleading answer was produced: one frame out of a wide distribution read as the rule.

    `rate` comes from the kernel's event count, so it is exact and INDEPENDENT of `every`
    -- which is the whole design. The kernel records every Nth event, so the ring holds
    n records for n samples and cannot lap at 700 Hz, while read(2) still counts all of
    them. n=200 with every=50 samples 10000 events and says so.

    `distinct` per register is the number worth reading first. One value across every
    sample is a constant. Hundreds means the register is being reused, and a min/max on
    it means much less than it looks. A `+` means the device's table filled, so the count
    is a LOWER BOUND -- a register that changes every frame cannot be counted exactly.
    """

    __slots__ = ("addr", "tid", "regs", "samples", "elapsed", "every",
                 "traps_total", "rate", "distinct", "mins", "maxs",
                 "bounded", "raw", "slot_order", "no_samples")

    def __init__(self, **kw):
        for k in self.__slots__:
            setattr(self, k, kw.get(k))

    def __repr__(self):
        # A run that collected nothing is NAMED, because "<Sample 0>" is exactly what a
        # broken probe used to render as -- same text, opposite meaning.
        if self.no_samples:
            return f"<Sample NO SAMPLES in {self.elapsed:g}s>"
        return (f"<Sample {self.samples} samples, {self.traps_total} traps, "
                f"{self.rate:.1f}/s>" if self.rate else f"<Sample {self.samples}>")

    def constants(self) -> list:
        """Registers that held exactly ONE value across every sample."""
        if not self.distinct:
            return []
        return [f"x{k}" for k, d in self.distinct.items() if d == 1 and not self.bounded.get(k)]

    def movers(self) -> list:
        """Registers that changed between samples, most-changed first.

        The interesting case. A register that always holds the same object is a constant;
        one that holds a different one every call is a working register, and a single
        sample of it would have been reported as if it were the former.
        """
        if not self.distinct:
            return []
        out = [(k, d) for k, d in self.distinct.items()
               if d != 1 or self.bounded.get(k)]
        out.sort(key=lambda kv: -kv[1])
        return [f"x{k} ({d}{'+' if self.bounded.get(k) else ''})" for k, d in out]


def _field_name(struct, off, typ):
    """The struct's own name for a field, falling back to its offset.

    Matching by offset rather than by type, because two fields can share a type and only
    one of them can be the one the struct meant.
    """
    for f in struct.fields:
        if f.off == off:
            return f.name
    return f"{typ}@{off:#x}"


class Watch:
    def __init__(self, device: Device):
        self.device = device

    def read_fpsimd(self, tid: int, pid: int | None = None) -> FpsimdResult | None:
        """Read floating-point and vector registers for a thread via ptrace NT_PRFPREG."""
        target_pid = pid if pid is not None else tid
        return self.device.transport.read_fpsimd(int(target_pid), int(tid))

    def sample(self, tid, addr: int, regs=None, secs: int = 12,
               n: int = 200, every: int = 1) -> Sample:
        """Collect a distribution over many samples, with a measured rate.

        `every` is the decimation the kernel applies: it records every Nth event, so a
        run of `n` samples at every=50 sees 50*n events and says so. That is what stops
        the ring lapping at 700 Hz, and it is why the reported rate is independent of it.

        `n` is capped at 512 device-side -- what the ring holds -- so a larger n costs
        nothing and silently collects 512. The distinct-count table is the same size,
        which is why a register that changes every frame reports a bounded count rather
        than a wrong precise one.
        """
        regs = list(regs) if regs else list(DEFAULT_REGS)
        out = self.device.sh(
            f"timeout {secs + 5} {RDSAMPLE} {tid} {addr:x} {mask_for(regs):#x} "
            f"{secs} {n} {every} 2>&1", timeout=secs + 25)
        return self._parse_sample(out, tid, addr)

    @staticmethod
    def _parse_sample(out: str, tid, addr: int) -> Sample:
        """Parse rdsample's summary into a Sample.

        The per-register lines are aligned to the SLOT ORDER line, not to the register
        numbers -- so x29's summary row is the fourth, because it is the fourth requested
        register. Keying the result by the register number printed in the row gets this
        right; keying it by array position does not.
        """
        s = Sample(addr=addr, tid=str(tid), raw=out)
        s.slot_order = []
        s.distinct, s.mins, s.maxs, s.bounded = {}, {}, {}, {}

        # rdsample prints EXACTLY ONE of two terminal lines (rdsample.c:339, :348), and
        # which one it is tells you what happened:
        #
        #   "samples=%d elapsed=%.2fs every=%d"    the ring produced samples
        #   "NO SAMPLES -- the breakpoint did not fire in %d seconds"   it did not
        #
        # Both are complete answers. Neither is "the probe broke", so neither is allowed
        # to fall through to a default -- which is precisely what the `if m:` form did.
        # Every field below is a __slots__ default of 0, so a probe that never printed
        # either line came back as samples=0, elapsed=0.0, rate=0.0: a real measurement
        # of silence, from a probe that had said nothing at all. `__repr__` renders that
        # as "<Sample 0>" because rate is falsy, which is indistinguishable from the
        # genuine empty distribution.
        #
        # So the marker is required, and both branches are parsed rather than assumed.
        if "NO SAMPLES" in out:
            m = re.search(r"NO SAMPLES -- the breakpoint did not fire in (\d+) seconds",
                          out)
            if not m:
                raise ParseError("rdsample", out,
                                 expected="'NO SAMPLES -- the breakpoint did not fire "
                                          "in <n> seconds'",
                                 got=f"'NO SAMPLES' present but not in that grammar "
                                     f"(near: {out[:120]!r})")
            # The window is real information and is kept: "did not fire in 12 seconds" and
            # "did not fire in 2 seconds" are different findings about a hot loop.
            s.samples, s.elapsed, s.every = 0, float(m.group(1)), 0
            s.no_samples = True
        else:
            m = re.search(r"samples=(\d+)\s+elapsed=([\d.]+)s\s+every=(\d+)", out)
            if not m:
                raise ParseError("rdsample", out,
                                 expected="'samples=<n> elapsed=<n>s every=<n>' or "
                                          "'NO SAMPLES -- the breakpoint did not fire in "
                                          "<n> seconds'",
                                 got="neither terminal line is present, so the run did "
                                     "not finish")
            s.samples, s.elapsed, s.every = (int(m.group(1)), float(m.group(2)),
                                             int(m.group(3)))
            s.no_samples = False

        m = re.search(r"traps_total=(\d+)", out)
        if m:
            s.traps_total = int(m.group(1))
        m = re.search(r"rate=([\d.]+)/s", out)
        if m:
            s.rate = float(m.group(1))

        for line in out.splitlines():
            if line.startswith("slot order:"):
                s.slot_order = line.split(":", 1)[1].split()
                break

        # "  x29       1   0x7ff8f4f3a90  0x7ff8f4f3a90"
        for line in out.splitlines():
            m = re.match(r"\s+x(\d+)\s+(\d+)(\+?)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)",
                         line)
            if not m:
                continue
            reg = int(m.group(1))
            s.distinct[reg] = int(m.group(2))
            s.bounded[reg] = m.group(3) == "+"
            s.mins[reg] = int(m.group(4), 16)
            s.maxs[reg] = int(m.group(5), 16)
        return s

    def trap(self, tid, addr: int, regs=None, secs: int = 20,
             n_want: int = 8, mode: str = "x",
             length: int = 8) -> WatchResult:
        """Arm a breakpoint and collect up to n_want samples.

        mode="x" (the default) is an execute breakpoint on a code address and behaves
        exactly as it always has. mode="r"/"w"/"rw" is a data watchpoint on a memory
        address, which needs `length` to be one of 1/2/4/8 and the address aligned to
        it. Both go through one binary and one parse path, because two would mean the
        ring walk -- the part of this that has already been wrong twice -- exists twice.

        n_want should be small. The physics loop runs about 700 times a second, so a
        breakpoint left enabled sits on a thread that is also the game's render thread
        and costs traps for nothing. One sample is usually all that is needed; take one
        and get out of the thread's way. For a watchpoint that matters MORE, not less: a
        write watchpoint on a field the engine updates every frame traps just as often.
        """
        check_watchpoint(addr, mode, length)
        regs = list(regs) if regs else list(DEFAULT_REGS)
        if mode == "x":
            out = self.device.sh(
                f"timeout {secs + 5} {RDWATCH} {tid} {addr:x} {mask_for(regs):#x} "
                f"{secs} {n_want} 2>&1", timeout=secs + 25)
        else:
            # NOT the execute layout with mode/length appended. rdwatchd takes
            # <tid> <addr> <len> <mode> [regs] [secs] [n_want] -- len and mode come
            # BEFORE the register mask. Appending them to rdwatch's order looks right
            # and is not: rdwatchd then read secs as the mode and refused with
            # "mode must be r, w or rw (got '6')", which surfaced as traps=0 and looked
            # like a dead watchpoint rather than a malformed command.
            out = self.device.sh(
                f"timeout {secs + 5} {RDWATCHD} {tid} {addr:x} {length} {mode} "
                f"{mask_for(regs):#x} {secs} {n_want} 2>&1", timeout=secs + 25)

        # A silent probe is ambiguous on its own, so pay one round trip to say WHICH of
        # the two reasons it was silent. Only on that path: a trap proves the address was
        # executable, so a probe that fired needs no check.
        return self._check_mapped(self._parse(out, tid, addr), addr)

    def _check_mapped(self, res: WatchResult, addr: int, pid=None) -> WatchResult:
        """Fill in res.mapped when a probe came back silent.

        The pid comes from the tid when not given, because what matters is the PROCESS's
        address space -- /proc/<pid>/maps. A stale address is unmapped in both, but the tid
        form is not even guaranteed to exist for a thread that has already exited, and
        /proc/<tid>/maps does exist, which makes it the more plausible-looking mistake.
        """
        if res.traps > 0 or res.mapped is not None:
            return res
        if pid is None:
            pid = res.tid
        try:
            res.mapped = self.device.is_mapped(pid, addr, need="x")
        except ParseError as e:
            # The map could not be read, so "is this address stale?" is UNKNOWN rather
            # than answered. `mapped` stays None and the caller can see that -- which is
            # the legitimate third answer the old code's comment described.
            #
            # NARROWED TO ParseError, deliberately. The bare `except Exception` it
            # replaced also swallowed a genuine bug -- an AttributeError from a renamed
            # field, a TypeError from a changed signature -- and reported it as "unknown",
            # which is exactly the silent-fallback shape this pass exists to remove. If
            # is_mapped() is broken, that is a fact about the tool and it propagates.
            res.mapped = None
            res.mapped_why = str(e).splitlines()[0]
        return res

    def _parse(self, out: str, tid, addr: int, require_summary: bool = True) -> WatchResult:
        """Turn raw tool output into a WatchResult.

        One parser for rdwatch, rdwatchd and rdbt rather than three. The register
        parsing here has been wrong twice -- once when the banner's `addr=` was mistaken
        for a sample field, once when `ip` was discarded outright -- and a second copy
        of it is a third chance at the same bug.

        `require_summary` is False only for a re-parse of output that was ALREADY gated
        by an outer call, or for a block extracted from a multi-site run whose summary
        belongs to a different site. Everywhere else it stays on.
        """
        res = WatchResult(addr=addr, tid=str(tid), raw=out)

        for line in out.splitlines():
            if line.startswith("slot order"):
                res.slot_order = line.split(":", 1)[1].split()
                break

        # THE COMPLETION MARKER, REQUIRED. rdwatch, rdwatchd, rdbt and rdmulti all print
        # `traps=<n> shown=<n>` as their last stdout line, and only after the collection
        # window has closed. Its absence means the tool never got there.
        #
        # The alternative this replaces was `if "traps=" in out: ... else traps = 0`, and
        # that `else` is the single most expensive line in this file. It made all of the
        # following into "zero hits occurred":
        #
        #   * `timeout` killed the probe mid-window (the tool is still waiting on its
        #     ring, so the summary is never reached);
        #   * the site was refused and the refusal went to stderr;
        #   * the binary was the wrong architecture and never ran;
        #   * the thread exited and the tool took an early path.
        #
        # Each of those is a fact about the harness. Each was read as a fact about the
        # target's code, which is the defect this project has paid for most often -- most
        # expensively when it reported a whole 66MB engine as never executing.
        #
        # A clean run that found nothing still prints `traps=0`, so the finding this
        # function exists to report survives intact.
        #
        # A site refused before the ring existed (rdmulti prints `not armed` and NO
        # summary for it) is a real, distinguishable outcome, not a parse failure: the
        # caller gets armed=False and traps left at -1 rather than an exception, because
        # "this site had no comparator" is a finding about the pool, not about the output.
        if require_summary:
            if not re.search(r"\btraps=(\d+)\s+shown=", out):
                # Distinguish "refused, so never armed" from "ran and printed nothing".
                # Only the former is a legitimate absence of a summary line.
                if re.search(r"^\s*not armed\s*$", out, re.M):
                    res.traps = -1
                    res.armed = False
                    return res
                raise ParseError(
                    "rdwatch/rdwatchd/rdbt/rdmulti", out,
                    expected="'traps=<n> shown=<n>' as the terminal summary line, or "
                             "'not armed' for a site the device refused",
                    got=f"no terminal summary line; the run did not finish "
                        f"({'traps=' in out and 'traps= is present but malformed' or 'no traps= at all'})")
        m = re.search(r"\btraps=(\d+)\s+shown=", out)
        if m:
            res.traps = int(m.group(1))

        # lost= / lapped= are how the device says its sample set is INCOMPLETE.
        #
        # The device counts PERF_RECORD_LOST and the range a lapped ring overwrote,
        # because in the default non-overwritable mode a dropped record leaves no
        # other trace: the run that lost 40k of 41k samples is otherwise identical to
        # one that saw a quiet target. That makes `traps` a lower bound rather than a
        # count, and a caller that reads traps without this has no way to know.
        #
        # WHICH TOOLS REPORT THEM, and the absence is now an error rather than a zero:
        # rdwatch, rdbt and rdmulti print `lost=` and `lapped=` on their summary line.
        # rdwatchd does NOT -- its summary is `traps=%d shown=%d head=%llu tail=%llu`
        # with no loss fields at all, so a watchpoint run cannot be lossy and cannot be
        # incomplete in the ring sense.
        #
        # So the default to 0 has to be scoped to the tool that can actually report it.
        # Reading a missing `lost=` as 0 for an execute probe would be claiming the
        # sample set was complete when the tool was never asked -- and the caller, who
        # branches on `complete`, has no way to see the difference.
        #
        # The presence of the marker already tells us which tool this is, and the marker
        # is now required above, so this is a fact about the format rather than a guess.
        reports_loss = "lapped=" in out
        res.lost = 0
        res.lapped = 0
        res.reports_losses = reports_loss
        if reports_loss:
            m = re.search(r"\blost=(\d+)", out)
            if not m:
                raise ParseError(
                    "rdwatch/rdbt/rdmulti", out,
                    expected="'lost=<n>' alongside 'lapped=' on the summary line",
                    got="the summary reports 'lapped=' but has no 'lost='")
            res.lost = int(m.group(1))
            res.lapped = int(re.search(r"\blapped=(\d+)", out).group(1))

        for line in out.splitlines():
            if "ip=" not in line:
                continue
            sample = {}
            for tok in line.split():
                if "=" not in tok:
                    continue
                k, v = tok.split("=", 1)
                # Hex, and hex REQUIRED rather than defaulted to. Every device binary
                # prints sample fields with %#lx, so the value is always hex and
                # int(v, 16) is right -- but a bare decimal would parse to a DIFFERENT
                # plausible number rather than fail, and that is the shape of bug this
                # project keeps paying for. So a value with a 0-9 and no hex digit
                # (`x0=412`) is refused instead of read as 0x412 = 1042.
                if not re.fullmatch(r"0[xX][0-9a-fA-F]+|[0-9a-fA-F]+", v):
                    continue
                if v.isdigit() and not v.startswith(("0x", "0X")) and len(v) > 8:
                    # A long all-decimal run cannot be a 64-bit address printed with
                    # %#lx; it is some other field that happened to contain '='.
                    continue
                try:
                    val = int(v, 16)
                except ValueError:
                    continue
                if k == "ip":
                    res.ip = val          # kept: for a watchpoint this IS the answer
                elif k == "mem":
                    res.mem = val
                else:
                    sample[k] = val
            if sample:
                res.regs.append(sample)

        # Frame chains, by the same parse for both tools. rdbt prints them for one site and
        # rdmulti prints them inside a multi-site block, but the lines are identical, so
        # extracting them here rather than in each caller means a change to the frame
        # format cannot be applied to one tool and forgotten for the other.
        #
        # Every chain found is kept, one per `ip=` line, so a site that traps more than once
        # yields a chain per trap rather than only the last. Frames follow their own ip,
        # so they append to the chain that line opened; an empty chain means the site
        # trapped with a null frame pointer, which stays distinct from "never trapped".
        cur = None
        for line in out.splitlines():
            s = line.strip()
            if s.startswith("ip="):
                cur = []
                res.frame_chains.append(cur)
                continue
            # ret is (0x)?([0-9a-fA-F]+) rather than 0x[0-9a-fA-F]+ for two reasons, both real.
            #
            # ZERO: printf's %#lx prints 0 as "0", not "0x0" -- the alternate-form marker
            # is only used for nonzero values. So the last frame of every chain, the one
            # whose return address is null, is "ret=0" and a regex demanding 0x silently
            # drops it. Every chain came back one frame short of what was walked, which
            # made the reported depth a count of what parsed rather than what existed.
            #
            # UPPERCASE: the capture is matched case-insensitively so a hand-written
            # fixture using 0xAAAA is not silently empty while the device's lowercase
            # output works.
            # The device prints the verdict BETWEEN the frame number and the fields:
            #   frame 0: fp=0x... ret=0x...
            #   frame 1: REJECTED fp=0x... ret=0x... (printable ASCII, not code)
            # so the optional REJECTED has to be allowed in that exact position, and
            # captured, not merely searched for later. A pattern that skips it fails to
            # match the rejected line at all, which is the same as accepting it.
            # The hex runs are bounded to 16 digits, and that is load-bearing rather
            # than tidiness. `[0-9a-fA-F]+` accepts a 20-digit value, and every
            # consumer then does arithmetic or `.to_bytes(8, ...)` on it --
            # `looks_like_text` in valid() raises OverflowError on a value over 64
            # bits, so an over-long ret= turned "do not believe this frame" into a
            # traceback from the function whose job is to explain why not.
            #
            # 16 digits is exactly a 64-bit value, and the device prints %#lx, so
            # every real frame matches. An over-long one is not a frame pointer.
            m = re.match(r"frame\s+\d+:\s+(?P<rej>REJECTED\s+)?"
                         r"fp=(?:0x)?(?P<fp>[0-9a-fA-F]{1,16})\s+"
                         r"ret=(?:0x)?(?P<ret>[0-9a-fA-F]{1,16})(?:\s|$)", s)
            if m and cur is not None:
                # A rejected frame carries the SAME fp=/ret= fields as a good one, so a
                # parser that only looked for those filed it alongside real frames --
                # which is how ret=0x3736353433323130 (the ASCII string "01234567") read
                # as a return address through eight runs. Recorded as a rejection, kept
                # out of `frames`, and kept at all so it can be inspected.
                if m.group("rej"):
                    reason = s.split(")", 1)[-1].strip() if ")" in s else ""
                    res.rejected.append((int(m.group("fp"), 16),
                                         int(m.group("ret"), 16), reason))
                    continue
                # Named groups: the optional "0x" prefix would otherwise shift the
                # indices, and miscounting them silently pairs each frame's fp with
                # another frame's return address.
                cur.append((int(m.group("fp"), 16), int(m.group("ret"), 16)))
        # `frames` is the first chain, so the single-site API keeps meaning what it always
        # meant: the chain at the trap. frame_chains is the addition.
        res.frames = res.frame_chains[0] if res.frame_chains else []

        return res

    def trap_multi(self, tid, addrs, regs=None, secs: int = 20,
                   n_want: int = 8, depth: int = 0) -> dict:
        """Arm execute breakpoints at several addresses at once.

        Returns {addr: WatchResult} -- one entry per address asked for, whether or not it
        armed and whether or not it fired. Every address present is the point: a caller
        that gets back a subset cannot tell "this address never executed" from "this
        address was dropped", and those are opposite findings.

        Raises if asked for more sites than the measured pool. The device would refuse
        the excess politely and the caller would get a partial answer; failing here costs
        one adb round trip instead of one per probe, and says which number was wrong.

        n_want is PER SITE, because that is what tracing a chain means: N samples from
        each link, not N samples in total landing wherever the loop happens to be. A site
        that never fires does not shorten the others.

        depth>0 also walks the x29 frame chain at every trap, recovering each site's
        callers from the target's own stack at that instant. x29 is added to the mask when
        it is missing, because without a frame pointer there is nothing to walk and the
        device would refuse -- which reads as a broken tool rather than a missing register.
        """
        addrs = list(addrs)
        if not addrs:
            raise ValueError("trap_multi needs at least one address")
        if len(set(addrs)) != len(addrs):
            raise ValueError("trap_multi got a repeated address; "
                             "each site costs a comparator from the pool")
        if len(addrs) > POOL_SIZE:
            raise ValueError(
                f"{len(addrs)} sites requested but the measured pool on this device is "
                f"{POOL_SIZE} ({RDMULTI} refused the excess with ENOSPC). Split the "
                f"request, or trace the innermost {POOL_SIZE} links.")
        for a in addrs:
            check_watchpoint(a, "x", 8)

        regs = list(regs) if regs else list(DEFAULT_REGS)
        if depth > 0 and "x29" not in regs:
            regs.append("x29")
        addrs_x = " ".join(f"{a:x}" for a in addrs)
        # depth is LAST and optional: the argument list before it is positional (the tids
        # have no count, so they must be taken from the front), and appending to the end
        # keeps every existing call shape working.
        out = self.device.sh(
            f"timeout {secs + 5} {RDMULTI} {tid} {len(addrs)} {addrs_x} "
            f"{mask_for(regs):#x} {secs} {n_want} {depth} 2>&1", timeout=secs + 25)

        # The run as a whole must have reached its summary. `_parse_multi` gates each
        # BLOCK, but a `timeout`-killed sweep still prints every per-site header it
        # managed before the cut -- so without this, a run that died after site 2 of 6
        # comes back with two real results and four entries holding the refusal or no
        # data at all, which is the same silence this is meant to remove. rdmulti prints
        # its summary inside every armed site's block, so one is enough.
        #
        # EVERY SITE REFUSED is a complete run that legitimately has no summary anywhere:
        # rdmulti prints `not armed` and skips the block body for each one, so the output
        # is all headers and refusals. That is a real finding -- no comparator was
        # available -- and it is what _parse_multi's per-site path is for. Only a run with
        # NEITHER a summary NOR a refusal is a run that died.
        every_site_refused = (len(re.findall(r"^\s*not armed\s*$", out, re.M))
                              >= len(addrs))
        if not re.search(r"\btraps=(\d+)\s+shown=", out) and not every_site_refused:
            raise ParseError("rdmulti", out,
                             expected="'traps=<n> shown=<n>' in at least one site block, "
                                      "or 'not armed' for every site",
                             got="the multi-site run produced no summary at all, so it "
                                 "did not finish")
        results = self._parse_multi(out, tid, addrs)
        # Per site, and only for the silent ones. A multi-site run is exactly where this
        # matters most: one address stale after a restart and another genuinely dead
        # would otherwise come back as one undifferentiated set of zeros, which is the
        # failure mode this check exists to prevent -- repeated once per site.
        for a, r in results.items():
            self._check_mapped(r, a)
        return results

    def backtrace_multi(self, tid, addrs, regs=None, secs: int = 20,
                        n_want: int = 1, depth: int = 16) -> dict:
        """Arm several addresses and walk the frame chain at each of them, in one pass.

        Returns {addr: [(fp, ret), ...]} for the sites that fired, innermost frame first.

        This is the combination that needed two passes before -- rdmulti could arm several
        links but not walk frames, rdbt could walk frames but only at one address. The
        reason they have to be together rather than merely sequential is that a second
        pass is a second moment: the chain observed then is not necessarily the chain
        observed now, and "who called this" is exactly the question where that matters.

        Sites that did not fire are absent. Use trap_multi() when you need to tell a quiet
        site from one that was refused for want of a comparator.
        """
        res = self.trap_multi(tid, addrs, regs=regs, secs=secs, n_want=n_want,
                              depth=depth)
        return {a: r.frames for a, r in res.items() if r.fired}

    def _parse_multi(self, out: str, tid, addrs) -> dict:
        """Split rdmulti's tagged blocks and run each through the single-site parser.

        Two shapes have to be told apart, and both were wrong in the first version:

          * "site 0x..." on its own line is a header, opening a block.
          * "site 0x... NOT ARMED: perf_event_open: No space left on device" is the
            refusal notice, and it goes to STDERR -- which adb interleaves into the same
            stream, in an order not guaranteed to match stdout. Treating it as a header
            creates a phantom block, so the refusal of one address is counted twice and
            the result has more sites in it than were requested.
          * "...not armed" (no "site" prefix) is the body of an already-open block.

        Blocks are then handed to _parse(), so a multi-site sample and a single-site
        sample are parsed by the same code and cannot drift apart.
        """
        blocks, key = {}, None
        for line in out.splitlines():
            head = re.match(r"\s*site\s+(0x[0-9a-f]+)\s*$", line)
            if head:
                key = int(head.group(1), 16)
                blocks.setdefault(key, [])
                continue
            refused = re.match(r"\s*site\s+(0x[0-9a-f]+)\s+NOT ARMED", line)
            if refused:
                key = int(refused.group(1), 16)
                blocks.setdefault(key, []).append(line)
                continue
            if key is not None:
                blocks[key].append(line)

        # Key by the address that was REQUESTED, not by whatever the device echoed.
        # Echoing is normally identical, but a caller that asked about 0x4001 should not
        # silently get a dict keyed 0x4000 because that is how the banner rounded it.
        results = {}
        for want in addrs:
            body = blocks.get(want)
            if body is None:
                # No block at all: the site never appeared. Reported as an unarmed result
                # with the raw output so the cause is visible, not as an absent key.
                res = WatchResult(addr=want, tid=str(tid), raw=out)
                res.traps = -1
                res.armed = False
                results[want] = res
                continue
            res = self._parse("\n".join(body), tid, want, require_summary=False)
            res.armed = "not armed" not in "\n".join(body).lower()
            if not res.armed:
                # A REFUSED site has no trap count at all -- the device never programmed a
                # comparator, so no count exists to report. traps defaults to 0, which is
                # the one value that must not survive here: 0 means "armed, and the code
                # did not run", which is the opposite finding, and `fired` reads it as a
                # measurement. -1 is what the no-block case above already used for exactly
                # this, so the two refusals are reported the same way.
                res.traps = -1
            elif res.traps == 0 and "traps=" not in "\n".join(body):
                # A TRUNCATED site. The block has no terminal "traps=<n> shown=<n>" line,
                # so the count is unknown -- and 0 is the one value that must not survive
                # that, because 0 means "armed, and the code did not run". The whole-run
                # gate in trap_multi only requires that SOME site produced a summary, so
                # a run where site 0 has one and site 1 was cut off passes that gate and
                # would otherwise report site 1 as a cold address.
                #
                # -1 is the same answer the no-block and refused cases give, and it means
                # "no count exists", not "zero".
                res.traps = -1
                res.armed = False
                res.raw = "\n".join(body)
            results[want] = res

        return results

    def watch_data(self, tid, addr: int, length: int = 8, mode: str = "w",
                   regs=None, secs: int = 6, n_want: int = 1) -> WatchResult:
        """Arm a data watchpoint on a memory address.

        Defaults are the safety, not a convenience: n_want=1 and secs=6. A caller who
        forgets the arguments gets one sample and cannot storm the render thread, which
        is the same reasoning as holdbyte's mandatory SIGALRM -- an unbounded watchpoint
        on a hot field costs a trap per write for as long as it is armed.

        Use res.writer() for the instruction that faulted. `mem` is corroboration only;
        on this kernel it carries the WCR BAS byte offset rather than the faulting
        address.
        """
        return self.trap(tid, addr, regs=regs, secs=secs, n_want=n_want,
                         mode=mode, length=length)

    def bt_trap(self, tid, addr: int, regs=None, secs: int = 20,
                n_want: int = 1, depth: int = 16,
                chase=None, n_chase: int = 1, save=None, as_=None,
                want_exit: int = 0, n_exit: int = 1, exit_skip: int = 0) -> WatchResult:
        """Arm a breakpoint and walk the x29 frame chain at each trap.

        rdbt, not rdwatch: it reads [fp] and [fp+8] for each frame INSIDE the trap
        window. That placement is the whole feature -- a hardware breakpoint does not
        stop the thread (the kernel consumes the exception and execution continues), so
        by the time a host-side reader walked the chain, the frames underneath would
        already be gone. That is also why stack scanning after a breakpoint has never
        worked in this project.

        `depth` is capped at 64 device-side. `frames` is a list of (fp, return_address)
        innermost first, and it is EMPTY unless the tool printed frame lines -- a chain
        that silently did not happen must not read as a short chain.

        x29 is added to the mask if absent. rdbt refuses a mask without it, and that
        refusal is correct: there is no frame pointer to walk, and inventing a chain from
        some other register would produce plausible-looking nonsense.

        `chase` takes one Chase or a list, and reads the named fields out of the given
        registers INSIDE the same trap window. That is the point of it: a hardware
        breakpoint does not stop the thread, so x1 at the moment of the trap and x1 read
        a round trip later are not the same pointer. n_chase limits how many traps chase
        at all -- the default of 1 is deliberate, since one snapshot of a struct usually
        answers the question and a chase on every one of ~700 traps per second costs far
        more than it is worth.
        """
        regs = list(regs) if regs else list(DEFAULT_REGS)
        if "x29" not in regs:
            regs = regs + ["x29"]
        # x30 only matters for want_exit, where it is the caller's resume address and
        # is preferred over the frame chain -- a caller that adjusts its own x29 is not
        # a frame record, and the chain then yields a stack address instead of code.
        # Adding it unconditionally costs one comparator, and rdbt's pool has room.
        if want_exit and "x30" not in regs:
            regs = regs + ["x30"]
        # `as_` is how a chased pointer becomes NAMED fields rather than a bare address.
        # An ArgSpec carries both halves -- the register holding the pointer and the
        # struct it points at -- so `chase=ball_at("x1")` is the whole ordinary case.
        # Splitting them would let the two halves disagree about which register was
        # decoded, and passing the same object twice would be the only way to name both.
        if as_ is None:
            items = chase if isinstance(chase, (list, tuple)) else [chase]
            items = [i for i in items if i is not None]
            as_specs = [i for i in items if isinstance(i, ArgSpec)]
            chase = [i.to_chase() if isinstance(i, ArgSpec) else i for i in items]
        else:
            as_specs = [as_] if not isinstance(as_, (list, tuple)) else list(as_)
            if not chase:
                raise ValueError(
                    "as_ describes what a chased pointer holds, but no chase was given. "
                    "as_ without chase would decode nothing and say so by accident.")
            items = chase if isinstance(chase, (list, tuple)) else [chase]
            items = [i for i in items if i is not None]
            if len(as_specs) != len(items):
                if len(as_specs) != 1:
                    raise ValueError(
                        f"as_ has {len(as_specs)} entries for {len(items)} chase specs; "
                        f"give one per spec, or a single one to apply to all")
                as_specs = as_specs * len(items)
            chase = [c.to_chase() if isinstance(c, ArgSpec) else c for c in items]

        cl = chase if isinstance(chase, list) else [chase]
        for c in cl:
            if c.reg not in regs:
                regs.append(c.reg)
        # The ArgSpec's register must be captured too, since that is where its struct is
        # -- and after a plain Chase replaced it, the two are not the same register.
        for a in as_specs:
            if isinstance(a, ArgSpec) and a.arg_reg not in regs:
                regs.append(a.arg_reg)

        cmd = (f"timeout {secs + 5} {RDBT} {tid} {addr:x} {mask_for(regs):#x} "
               f"{secs} {n_want} {depth}")
        if as_specs:
            # The STRUCT's offsets go to the device, not the caller's -- they are what
            # gets validated on the way back, and a spec naming fields the struct does
            # not have would decode into a dict the validator cannot check.
            cl = [a.to_chase() if isinstance(a, ArgSpec) else a for a in as_specs]
        if chase:
            # QUOTED, because the spec is space-separated and this is a shell command
            # line. Unquoted, "x0:0x0=u64 x1:0x0=u64 1" became three arguments: rdbt read
            # n_want as the spec, depth as its companion, and n_chase as depth -- then
            # reported "1 spec, first 0 traps" and carried on. A chase that silently
            # chases nothing while looking successful is worse than no chase at all.
            cmd += f" '{chase_spec(chase)}' {n_chase}"
        elif want_exit:
            # The slots are POSITIONAL on the device (argv[7]=chase, argv[8]=n_chase,
            # argv[9]=want_exit), so with no chase they must still be filled. Skipping
            # them put want_exit in argv[7] where parse_chase_all read "1" as a spec
            # that matched no register -- and the probe reported zero traps, which is
            # indistinguishable from a target that is not running.
            cmd += " '' 0"
        if want_exit:
            # The exit arm has to be a DEVICE-side thing, and the reason is structural
            # rather than a matter of tuning. A hardware breakpoint does not stop the
            # thread: the kernel consumes the exception and the caller resumes ~1.5 ms
            # later. Arming the second breakpoint from here means sleeping, an adb round
            # trip, and an ioctl -- all longer than the window. So rdbt walks the chain
            # and arms the return address inside the trap window, before the thread runs
            # on. `exit_skip` chooses which frame's [x29+8] to use, for the same reason
            # ExitHook.skip exists: a C main() is reached through __libc_start_main.
            cmd += f" {int(want_exit)} {int(n_exit)} {int(exit_skip)}"
        out = self.device.sh(cmd + " 2>&1", timeout=secs + 25)

        res = self._parse(out, tid, addr)

        # _parse() already extracted the frame chains -- that is where they moved to so
        # rdbt and rdmulti share one parser. The previous code walked the output a
        # SECOND time here and overwrote res.frames, which meant the two parsers could
        # disagree: the duplicate accepted "ret=0" while _parse required a 0x prefix,
        # so the live path silently dropped the terminating frame that the duplicate
        # kept. Two parsers for one format is how that happened. Taking theirs.
        #
        # Only the cap is applied here, because depth is a request about how much of
        # the chain the caller wants, not a parsing concern.
        if res.frames and len(res.frames) > depth:
            res.frames = res.frames[:depth]
        res.exit = self._parse_exit(out)
        res.chase = self._parse_chase(out)
        # Typed decoding of whatever was chased. The device already read the bytes
        # inside the trap window, so this names them here rather than re-reading them
        # -- a host-side read would race the thread and get the NEXT frame's values.
        res.decoded = [self._decode_struct(c, a) for c, a in zip(res.chase, as_specs)]
        res.saved_to = self._maybe_save(res, save)
        return res

    @staticmethod
    def _maybe_save(res, save):
        """Persist when asked, and only when asked.

        Opt-in rather than automatic: recording every trap changes what a run leaves
        behind and accumulates without bound. `save` may be a path or True for the
        default location, and the path comes back on the result so a caller can print
        it without having to reconstruct the filename.
        """
        if save is None or save is False:
            return None
        from .capture import save_capture
        return save_capture(res, path=None if save is True else str(save))

    @staticmethod
    def _decode_struct(chase_entry, as_spec):
        """Name the fields of one chased struct, and say whether the name is warranted.

        The chase entry is (reg, pointer, [(off, type, value, via)]); the ArgSpec says
        which struct those offsets belong to. The values were read inside the trap window
        and are decoded here rather than re-read -- a host-side read would race the thread
        and get the next frame's struct.

        A failed validation is returned whole, with its reason. Returning the fields
        anyway would be the worst option available: every one of them is individually
        plausible and the whole is wrong.
        """
        if not isinstance(as_spec, ArgSpec):
            return None
        reg, ptr, fields = chase_entry
        got = {}
        for off, typ, val, via in fields:
            if off is None or via:
                continue                     # a refusal, not a field
            # The device prints f64/f32 with a decimal point and ints in hex, and the
            # chase parser already coerced both to int/float. A float type arriving as an
            # int means the value was printed as a whole number, which for a f64 is a
            # formatting artifact rather than a different number.
            got[_field_name(as_spec.struct, off, typ)] = val
        out = {"reg": reg, "ptr": ptr, "struct": as_spec.struct.name,
               "site": as_spec.site}
        if as_spec.struct.validator is not None:
            problem = as_spec.struct.validator(got)
            if problem:
                # The fields are DROPPED, not flagged. A struct that failed validation is
                # not a struct with some fields missing -- it is a different struct, and
                # every field in it is individually plausible while the whole is wrong.
                # Shipping them alongside ok=False is how a caller that reads `fields`
                # first gets a confident wrong answer.
                out["ok"] = False
                out["why"] = problem
                return out
        out["ok"] = True
        out["fields"] = got
        return out

    @staticmethod
    def _parse_exit(out: str) -> dict:
        """Read the device-side exit line into {ret, addr, frame, why}.

        rdbt arms the return address INSIDE the trap window, so this is the value the
        function actually returned -- not the value it was going to return, and not a
        guess from the entry sample.

        MISSED IS DISTINCT FROM ZERO. rdbt prints `exit: armed at ... but did not fire`
        when the caller had already returned. That says nothing about the function, and
        reporting it as ret=0 would read as "this function returns zero" -- the exact
        failure this project keeps paying for. So a miss leaves `ret` None and fills
        `why`, and a caller cannot mistake it for a reading.
        """
        r = {"ret": None, "addr": 0, "frame": None, "missed": False, "why": ""}
        for line in out.splitlines():
            line = line.strip()
            if not line.startswith("exit:"):
                continue
            if "did not fire" in line:
                r["missed"] = True
                r["why"] = ("armed at the return address but it did not fire: the caller "
                            "had already returned. This says nothing about the function's "
                            "return value.")
                continue
            if "no return address" in line:
                r["why"] = f"the walk found no return address at {line}"
                continue
            m = re.search(r"x0=(0x[0-9a-fA-F]+|\d+)", line)
            if m:
                # The VALUE's own base, not the offset's. rdbt prints with "%#lx", which
                # gives "0" and NOT "0x0" for a zero return -- so a pattern that required
                # the 0x prefix never matched a zero, and a function that RETURNED ZERO
                # was reported as "the device reported no exit sample". That is the same
                # confusion the docstring above is about, in the opposite direction: a
                # real zero must not read as a miss.
                r["ret"] = int(m.group(1), 0)
            m = re.search(r"frame (\d+) at (0x[0-9a-fA-F]+)", line)
            if m:
                r["frame"] = int(m.group(1))
                r["addr"] = int(m.group(2), 16)
        return r

    @staticmethod
    def _parse_chase(out: str) -> list:
        """Read the chase lines into [(reg, [(off, type, value), ...]), ...].

        One entry per TRAP that chased, so a caller can see whether the value was stable
        across samples or whether this is a single reading of something that moves.

        Lines look like:
            chase x1 = 0x7f1a2b3c40
              +0x10 f64 136.000000
              +0x20 f64 412.500000
              via +0x8 -> 0x7f1a2b4d80
                +0x0 0x1234

        NOTE THE VIA LEVEL'S SHAPE.  It has NO TYPE TOKEN.  The first level prints
        "    +0x10 f64 136.000000" -- offset, type, value -- but the second level prints
        "      +0x0 0x1234", because rdbt.c prints it with

            printf("\\n      +%#llx %#lx", (unsigned long long)off, (unsigned long)raw);

        with no type.  So the via level's value is ALWAYS the raw bytes as hex, whatever
        the declared type was, and it must be read as hex.  A parser that demands a type
        token here drops every via-level field -- which is the whole point of the via
        machinery, and which made @via= useless while looking like it worked.
        """
        entries, cur, via = [], None, False
        for line in out.splitlines():
            s = line.strip()
            if s.startswith("chase "):
                # Three shapes, and all three matter:
                #   "chase x0 = 0x7f1a..."                      the register held a pointer
                #   "chase x0 -- register is zero"               it did not
                #   "chase x0 = 0x7f1a... -- not mapped, ..."    the pointer was not mapped
                # The third was matched by the FIRST pattern, because re.match anchors
                # at the start and the refusal tail is simply not matched by anything --
                # so an unmapped pointer parsed as a chase with an EMPTY field list,
                # which is exactly what "the chase never ran" looks like.
                #
                # So the refusal-with-a-value shape is matched FIRST, and it records
                # the reason, the way the "register is zero" shape does.
                m = re.match(r"chase (x\d+) = (0x[0-9a-f]+) -- (.+)$", s)
                if m:
                    cur = [m.group(1), int(m.group(2), 16), []]
                    entries.append(cur)
                    via = False
                    cur[2].append((None, "refused", m.group(3), False))
                    cur = None
                    continue
                m = re.match(r"chase (x\d+) = (0x[0-9a-f]+)", s)
                if m:
                    # A LIST, not a tuple: the "via" branch below assigns to cur[1],
                    # and item assignment on a tuple raises TypeError -- so a chase that
                    # followed a pointer through a via chain crashed the parser instead
                    # of returning a result.
                    cur = [m.group(1), int(m.group(2), 16), []]
                    entries.append(cur)
                    via = False
                    continue
                m = re.match(r"chase (x\d+) -- (.+)$", s)
                if m:
                    # ptr 0 with the reason, so the entry exists and says why it is empty
                    cur = [m.group(1), 0, []]
                    entries.append(cur)
                    via = False
                    cur[2].append((None, "refused", m.group(2), False))
                    cur = None
                continue
            if cur is None:
                continue
            if s.startswith("via "):
                via = True
                m = re.search(r"-> (0x[0-9a-f]+)", s)
                if m:
                    cur[1] = int(m.group(1), 16)
                continue
            # The offset is printed with printf("%#llx"), which yields "0" -- NOT "0x0"
            # -- for a zero offset. A pattern requiring the 0x prefix therefore drops
            # exactly the field at +0, which is the magic the validator checks first, and
            # the decode then reports "magic was not readable" for a struct whose magic
            # was captured correctly a line above.
            # The VALUE alternation puts hex FIRST. Decimal first matches the leading "0" of
            # "0xdeadbeef" and stops there, leaving "xdeadbeef" unconsumed -- so a u64
            # came back as 0, while the same field printed correctly a line above.
            #
            # THE BASE IS TAKEN FROM THE VALUE, NOT FROM THE OFFSET. The offset is
            # printed with "%#llx", so it ALWAYS carries an "0x" prefix -- and the old
            # code used that prefix to decide how to read the VALUE, so every u8 and u32
            # (which the device prints in DECIMAL) was parsed as hex:
            #
            #     +0xa8 u32 15   -> 21        (should be 15)
            #     +0x48 u8 200  -> 512       (should be 200)
            #
            # ball_index lives at +0xA8 and reads 0..15, so indexes 10..15 came back as
            # 16..21: six of sixteen balls reporting the wrong index. The validator did
            # not catch it because the fields it checks are halfwidth (f64, unaffected)
            # and state (1 or 4, single digits that read the same in either base).
            #
            # THE VIA LEVEL IS A DIFFERENT SHAPE, AND NEEDS ITS OWN PATTERN.  rdbt.c
            # prints the second level with
            #
            #     printf("\n      +%#llx %#lx", (unsigned long long)off, raw)
            #
            # -- offset and value, and NO TYPE.  The first level prints its type
            # ("+0x10 f64 136.000000"); the second level does not, because it prints the
            # RAW BYTES rather than a decoded number.  So a pattern that requires a type
            # token matches the first level and not the second, and every via-level field
            # was DROPPED -- silently, into an entry that looked complete.  That is the
            # failure this whole module is about: a plausible empty result read as
            # "nothing there" rather than "nothing was read".
            #
            # The value there is ALWAYS hex, whatever the declared type was: it is the
            # raw bytes, and rdbt prints them with "%#lx".  A zero prints as "0", which
            # is why the value pattern takes the "0" form as well.
            if via:
                m = re.match(r"\+?(0[xX])?([0-9a-f]+)\s+(0x[0-9a-f]+|0)$", s)
                if m:
                    digits, raw = m.group(2), m.group(3)
                    try:
                        val = int(raw, 16) if raw[:2].lower() == "0x" else int(raw, 10)
                    except ValueError:
                        val = None
                    # The type is not on the wire, so it is not invented: the field is
                    # recorded as "raw", which says the value is the bytes and not a
                    # decoded number of any particular type.
                    cur[2].append((int(digits, 16), "raw", val, via))
                continue
            m = re.match(r"\+?(0[xX])?([0-9a-f]+)\s+(u8|u32|u64|f32|f64)\s+"
                         r"(0x[0-9a-f]+|-?[\d.]+)", s)
            if m:
                _offset_prefix, digits, typ, raw = m.groups()
                try:
                    if "." in raw:
                        val = float(raw)                    # f32/f64 print with a point
                    elif raw[:2].lower() == "0x":
                        val = int(raw, 16)                  # u64 prints as 0x...
                    else:
                        val = int(raw, 10)                  # u8/u32 print in decimal
                except ValueError:
                    val = None
                cur[2].append((int(digits, 16), typ, val, via))
        return entries

    def backtrace(self, tid, addr: int, depth: int = 16, **kw) -> list:
        """Just the return addresses, innermost first. Empty if it did not fire."""
        return [ret for _, ret in self.bt_trap(tid, addr, depth=depth, **kw).frames]

    def callers(self, tid, addr: int, within=None, depth: int = 16) -> list:
        """Return addresses that fall inside a mapping's range.

        `within` is (lo, hi). Filtered, this is the answer to "who calls this, inside
        this library" -- the frame chain runs on into libc and _start, and the ones that
        matter for a question about the engine are the ones inside the engine.
        """
        frames = [ret for _, ret in self.bt_trap(tid, addr, depth=depth).frames]
        if within is None:
            return frames
        lo, hi = within
        return [f for f in frames if lo <= f < hi]

    def watch(self, tid, addr: int, regs=None, secs: int = 20):
        """Yield register dicts, one per trap.

        A generator over a completed run rather than a live stream. A live stream would
        need a persistent armed breakpoint, and holding one on this thread is exactly
        what the 700-traps-per-second note above warns about -- so every use here is
        bounded and disarms itself.
        """
        res = self.trap(tid, addr, regs, secs, n_want=0)
        for sample in res.regs:
            yield sample

    def count(self, tid, addr: int, secs: int = 6, control=None) -> int:
        """Trap count for one address -- the cheap liveness question.

        THE AMBIGUITY IS NOW UNREPRESENTABLE rather than documented. The old body was
        `if control is None: return self.trap(...).traps`, which returned a bare 0 for a
        run that measured nothing -- the same three-line docstring admitted a zero is
        ambiguous between "this code does not run", "the gate is not held", "the tid is
        wrong" and "the process exited", and then returned exactly that zero anyway.

        A zero now REQUIRES a control, because a zero without one cannot be acted on:
        the three live explanations need three different responses, and picking the wrong
        one is what sent this project after dead code for hours. The caller who genuinely
        wants the raw number -- a caller already holding a control of their own, or one
        measuring a rate where 0 is a legitimate sample -- says so by name.

        THE NO-CONTROL PATH USED TO RETURN THE AMBIGUOUS VALUE ANYWAY. It returned
        `trap(...).traps`, which is 0 for "armed, and the code did not run" -- the very
        ambiguity the docstring says is unrepresentable. It returns -1 instead, which is
        this package's standing "no count exists": the probe never armed, the probe's
        output was truncated, or the address was not mapped. A caller that wants the
        bare number asks for `count_unchecked`, by name.
        """
        if control is None:
            res = self.trap(tid, addr, ["x0"], secs, n_want=1)
            if not res.armed or res.traps < 0:
                return -1
            if res.traps == 0:
                raise RuntimeError(
                    f"{addr:#x} was armed and trapped ZERO times in {secs}s. That is "
                    "ambiguous between 'this code does not run', 'the gate is not held', "
                    "'the tid is wrong' and 'the process exited', and the four need four "
                    "different responses. Pass a control=(tid, addr) that must fire, or "
                    "use count_unchecked() if a bare zero is a legitimate sample.")
            return res.traps
        counts = self.liveness(tid, [addr], secs, control=control)
        return counts.get(addr, -1)

    def count_unchecked(self, tid, addr: int, secs: int = 6) -> int:
        """The bare trap count, for a caller that already has a control of its own.

        Exists so `count()` can demand one without removing the capability. Every caller
        in this package that reaches for it holds a control it already measured, or is
        accumulating a series where a zero is a data point rather than a conclusion --
        a trap RATE over time, where "never fired" is one sample of the distribution and
        not a finding about the code.
        """
        return self.trap(tid, addr, ["x0"], secs, n_want=1).traps

    def liveness(self, tid, addrs, secs: int = 6, control=None) -> dict:
        """Trap counts for several addresses, with an optional control.

        The control is the whole point. A silent control means the probe was measuring
        nothing -- the gate was not held, the thread was busy, the process had exited --
        and a zero for every candidate then says nothing at all. This happened twice:
        "no movement" and "the aim function is dead" were both really "the sampler was
        not looking".
        """
        all_addrs = list(addrs)
        if control is not None:
            all_addrs = [control] + list(addrs)
        counts = self.device.probe(tid, all_addrs, secs)
        if control is not None:
            c = counts.get(control, -1)
            if c <= 0:
                raise RuntimeError(
                    f"control {control:#x} was silent ({c} traps), so the counts below "
                    "measure nothing. Check the gate is held and the tid is the one "
                    "that runs the code.")
        return counts

    def thread_watcher(self, pid: int | str) -> "ThreadWatcher":
        """Construct a ThreadWatcher for multi-thread tracing in `pid`."""
        return ThreadWatcher(self, pid)


@dataclass
class ThreadInfo:
    """One live thread of a process."""
    tid: int
    comm: str


class ThreadWatcher:
    """Manages thread pools and multi-thread hardware breakpoint broadcast.

    Modern Android games and runtimes (Unity, Unreal Engine, Godot, ART) distribute
    work across worker thread pools (e.g. 'JobWorker0..N', 'UnityMain', 'RenderThread').
    Hardware breakpoints arm on a single thread id (`tid`); ThreadWatcher discovers
    threads by regex pattern and coordinates multi-thread sampling and monitoring.
    """

    def __init__(self, watch: "Watch", pid: int | str):
        self.watch = watch
        self.device = watch.device
        self.pid = str(pid)

    def list_threads(self) -> list[ThreadInfo]:
        """Enumerate all live threads under /proc/<pid>/task/.

        ONE awk, not one fork per thread. The obvious `for f in ...; do cat $f/comm;
        done` costs a `cat` process per thread: on the live game (296 threads) that
        measured 9.4-33 s per call, and sample_pool() then samples each thread serially
        on top of it.

        The tid is taken from FILENAME, never zipped from a second command. `ls` gives
        tids in lexical order while the glob gives them sorted too, but a thread that
        exits between the two commands shifts every row after it -- measured 81 of 295
        rows wrong, which would silently attribute one thread's name to another's tid.
        Reading the name from the same path that carries the tid cannot drift.
        """
        out = self.device.sh(
            f"cd /proc/{self.pid}/task 2>/dev/null && "
            f"awk 'FNR==1{{print FILENAME, $0}}' */comm 2>/dev/null | sed 's|/comm||'"
        )
        threads = []
        for line in out.splitlines():
            parts = line.strip().split(None, 1)
            if parts and parts[0].isdigit():
                tid = int(parts[0])
                comm = parts[1] if len(parts) > 1 else ""
                threads.append(ThreadInfo(tid=tid, comm=comm))
        threads.sort(key=lambda t: t.tid)
        return threads

    def find_threads(self, pattern: str) -> list[ThreadInfo]:
        """Find threads whose comm matches regex `pattern`."""
        rx = re.compile(pattern, re.IGNORECASE)
        return [t for t in self.list_threads() if rx.search(t.comm)]

    def sample_pool(self, pattern: str, addr: int, regs=None, secs: int = 5,
                    n: int = 100, every: int = 1) -> dict[int, Sample]:
        """Sample hardware breakpoints across all threads matching `pattern`.

        Returns a dictionary mapping tid -> Sample.
        """
        targets = self.find_threads(pattern)
        if not targets:
            raise RuntimeError(f"no threads matching {pattern!r} found in process {self.pid}")
        results = {}
        for t in targets:
            results[t.tid] = self.watch.sample(
                t.tid, addr, regs=regs, secs=secs, n=n, every=every
            )
        return results


