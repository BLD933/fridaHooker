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

VALID_MODES = ("x", "r", "w", "rw")
VALID_LENGTHS = (1, 2, 4, 8)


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

    @property
    def fired(self) -> bool:
        return self.traps > 0

    def __bool__(self):
        return self.fired

    def first(self) -> dict | None:
        return self.regs[0] if self.regs else None

    def writer(self) -> int:
        """The instruction that trapped -- for a data watchpoint, the writer.

        `ip` is stripped from every sample during parsing, so it is carried here
        separately rather than inside the register dicts. That strip is correct for an
        execute breakpoint, where you already know the address, and it is wrong for a
        watchpoint, where `ip` is the entire answer: "who writes this field".
        """
        return self.ip or 0


class Watch:
    def __init__(self, device: Device):
        self.device = device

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
        except Exception:
            # A failed check must not turn a silent probe into an error. "Unknown" is a
            # legitimate answer and the caller still has traps=0 to reason about.
            res.mapped = None
        return res

    def _parse(self, out: str, tid, addr: int) -> WatchResult:
        """Turn raw tool output into a WatchResult.

        One parser for rdwatch, rdwatchd and rdbt rather than three. The register
        parsing here has been wrong twice -- once when the banner's `addr=` was mistaken
        for a sample field, once when `ip` was discarded outright -- and a second copy
        of it is a third chance at the same bug.
        """
        res = WatchResult(addr=addr, tid=str(tid), raw=out)

        for line in out.splitlines():
            if line.startswith("slot order"):
                res.slot_order = line.split(":", 1)[1].split()
                break

        if "traps=" in out:
            try:
                res.traps = int(out.split("traps=")[1].split()[0])
            except (IndexError, ValueError):
                res.traps = -1

        for line in out.splitlines():
            if "ip=" not in line:
                continue
            sample = {}
            for tok in line.split():
                if "=" not in tok:
                    continue
                k, v = tok.split("=", 1)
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
            m = re.match(r"frame\s+\d+:\s+fp=(?:0x)?(?P<fp>[0-9a-fA-F]+)\s+"
                             r"ret=(?:0x)?(?P<ret>[0-9a-fA-F]+)", s)
            if m and cur is not None:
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
            res = self._parse("\n".join(body), tid, want)
            res.armed = "not armed" not in "\n".join(body).lower()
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
                n_want: int = 1, depth: int = 16) -> WatchResult:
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
        """
        regs = list(regs) if regs else list(DEFAULT_REGS)
        if "x29" not in regs:
            regs = regs + ["x29"]

        out = self.device.sh(
            f"timeout {secs + 5} {RDBT} {tid} {addr:x} {mask_for(regs):#x} "
            f"{secs} {n_want} {depth} 2>&1", timeout=secs + 25)

        res = self._parse(out, tid, addr)

        # _parse() already extracted the frame chains -- that is where they moved to so
        # rdbt and rdmulti share one parser. This used to walk the output a second time
        # and overwrite res.frames, which meant the two parsers could disagree: the
        # duplicate accepted "ret=0" while _parse required a 0x prefix, so the live path
        # silently dropped the terminating frame that the duplicate kept. Two parsers for
        # one format is how that happened.
        #
        # Only the cap is applied here, because depth is a request about how much of the
        # chain the caller wants, not a parsing concern.
        if res.frames and len(res.frames) > depth:
            res.frames = res.frames[:depth]
        return res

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

        Pass `control` (an address that must fire) and this refuses to return a number
        it cannot trust. Without that, a bare zero is ambiguous between "this code does
        not run", "the gate is not held", "the tid is wrong" and "the process exited",
        and those have very different consequences. Two conclusions in this project were
        wrong for exactly that reason.
        """
        if control is None:
            return self.trap(tid, addr, ["x0"], secs, n_want=1).traps
        counts = self.liveness(tid, [addr], secs, control=control)
        return counts.get(addr, -1)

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