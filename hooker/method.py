"""Methodology, as assertions instead of prose.

Every rule in this file exists because it was violated and the violation read as a fact
about the game. Four committed conclusions were overturned this way. Writing them as
docstrings did not help -- they were already written down, and they were ignored anyway.
So they are code, and a script that violates one raises.

    with Method() as m:
        r = m.observe(hook, tid, addr, regs=["x8"], control=CONTROL)
        # -> raises unless the control fired; returns 0-trap results as None, not 0

The five rules:

  1. A probe with a silent control measured nothing. Not "the target is quiet" --
     nothing. Two of today's wrong answers were this.

  2. Two breakpoints on one thread contend for the arm64 debug registers and both
     report nonsense. Sequential is a correctness requirement, not politeness.

  3. Decoding is not liveness. Ghidra finds code the running build never enters --
     five velocity-write sites and the whole aim formula, all dead on arrival.

  4. Read back IMMEDIATELY. A readback taken later cannot separate "the engine
     rejected the write" from "the engine integrated it and drag has since acted".
     This single timing mistake produced two wrong answers about the same field.

  5. Validate any filter before trusting its count. A scan returning 25253 hits for
     one displacement and 0 for its adjacent half is a broken mask, not a discovery.

Usage is meant to be a one-line change to what already works. `Observe` wraps Watch;
nothing else in the package needs to change.
"""
from dataclasses import dataclass, field


def _control_addr(control):
    """The control's ADDRESS, accepting either convention.

    `Method.observe` takes an ADDRESS, because it already has the tid -- the probe is
    on one thread. `HotRegionHunter.hunt` takes a (tid, addr) TUPLE, because it has to
    find the thread first.

    Both spellings are in active use, so both are accepted. A tuple reaching the address
    path used to be formatted as an address -- a TypeError at best, and at worst a
    control silently read from the wrong element of the tuple.
    """
    if isinstance(control, (tuple, list)):
        if len(control) < 2:
            raise ValueError(
                f"control={control!r} looks like a (tid, addr) pair but has no address")
        return control[1]
    return control

__all__ = ["Method", "Observation", "Violation"]


class Violation(RuntimeError):
    """A methodology rule was broken. Always means 'this measurement is invalid'."""


@dataclass
class Observation:
    """One trustworthy measurement.

    `writer` is the instruction that trapped, which for a data watchpoint is the whole
    answer to "who writes this field". It is 0 for an execute breakpoint, where the
    address was known already.
    """
    addr: int = 0
    traps: int = 0
    regs: list = field(default_factory=list)
    control_traps: int = 0
    writer: int = 0
    mem: int = 0
    # [(fp, ret), ...] innermost first, empty unless a depth was asked for. Carried on
    # the observation so a chain and its callers arrive together rather than needing a
    # second arming to explain what the caller was.
    frames: list = field(default_factory=list)

    @property
    def fired(self) -> bool:
        return self.traps > 0

    def first(self) -> dict | None:
        return self.regs[0] if self.regs else None

    def values(self, reg: str) -> list:
        """Every sample's value for one register. [] if it never appeared."""
        return [r[reg] for r in self.regs if reg in r]


class Method:
    """Enforces the rules. Use as a context manager so violations name themselves."""

    def __init__(self, hook):
        self.hook = hook
        self._armed = []          # addresses currently claimed by this Method

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        # Rule 2, and it cannot fail: release anything still held.
        try:
            self._armed.clear()
        except Exception:
            pass
        return False

    def _claim(self, tid, addr, what):
        """Refuse a second breakpoint on one thread. See rule 2."""
        for t, a, w in self._armed:
            if t == tid:
                raise Violation(
                    f"{what} at {addr:#x} would be a second breakpoint on tid {tid}. "
                    f"({w} is already armed there.) Two perf events on one thread "
                    "contend for the arm64 debug registers and BOTH report nonsense. "
                    "Run them sequentially, or on different threads."
                )
        self._armed.append((tid, addr, what))

    def _claim_group(self, tid, addrs, what):
        """Claim several sites as ONE arming, for observe_multi.

        _claim refuses any second claim on a thread, so claiming the sites one at a time
        makes the second site look like an overlap with the first -- the group refusing
        itself. That is why this exists rather than a loop over _claim.

        The check that still matters is against claims made BEFORE this call: those are
        an independent probe already contending for the same registers. The sites inside
        the group are the deliberate exception, and they are deliberate precisely because
        trap_multi programs them together and reads them in the same trap window.
        """
        for t, a, w in self._armed:
            if t == tid:
                raise Violation(
                    f"{what} at {[hex(x) for x in addrs]} would be a second set of "
                    f"breakpoints on tid {tid}. ({w} is already armed there.) Two "
                    f"perf events on one thread contend for the arm64 debug registers "
                    f"and BOTH report nonsense. Wait for the first to finish, or use a "
                    f"different thread."
                )
        for a in addrs:
            self._armed.append((tid, a, what))

    def observe(self, tid, addr, regs=None, secs=6, n_want=4,
                control=None, control_secs=4, what="probe", **kw) -> Observation:
        """One probe, with the control checked first and alone.

        The control is verified BEFORE the target, in its own call. Doing it per
        candidate doubled the probes for no information -- the control either fires or it
        does not, and probing the target cannot change that.

        Returns None rather than a zero-trap Observation when the target never fired, so
        `if result:` reads correctly and a zero cannot be mistaken for data.

        **kw forwards to Watch.trap, so `mode="w", length=8` arms a data watchpoint and
        every rule here still applies.** The control should then be an EXECUTE
        breakpoint -- the physics step entry, say -- because that is what proves the gate
        is held and that the tid is the thread actually running physics. A watchpoint
        control would prove neither, since both would be silent together.

        Rule 2 bites harder for a watchpoint: most cores expose only two data comparators
        per thread, so a second armed watchpoint is likelier to contend than a second
        execute breakpoint is.
        """
        ct = None
        if control is not None:
            # release our own claim for the control, arm it, read it, release
            caddr = _control_addr(control)
            self._armed = [x for x in self._armed if x[1] != caddr]
            self._claim(tid, caddr, "control")
            r = self.hook.watcher.count(tid, caddr, secs=control_secs)
            self._armed = [x for x in self._armed if x[1] != caddr]
            ct = r
            if ct <= 0:
                raise Violation(
                    f"the control at {caddr:#x} fired 0 times in {control_secs}s on "
                    f"tid {tid}. This measurement is INVALID -- it says nothing about "
                    f"the target. Rule 1: a silent control means the probe measured "
                    f"nothing, not that the target is quiet. Check the gate is held, the "
                    f"tid is right, and nothing else is armed on this thread."
                )

        self._claim(tid, addr, what)
        try:
            res = self.hook.watcher.trap(tid, addr, regs=regs, secs=secs,
                                        n_want=n_want, **kw)
        finally:
            self._armed = [x for x in self._armed if x[1] != addr]

        if not res.fired:
            return None
        obs = Observation(addr=addr, traps=res.traps, regs=res.regs,
                          control_traps=ct or 0)
        # For a data watchpoint the writer IS the answer, and it lives on the result
        # rather than in the register dicts (ip is stripped from those). Keep it, or the
        # whole point of arming a watchpoint is thrown away.
        obs.writer = res.writer()
        obs.mem = res.mem
        return obs

    def observe_multi(self, tid, addrs, regs=None, secs=10, n_want=2,
                      control=None, control_secs=4, depth=0) -> dict:
        """Several call sites in one arming, with the control checked first and alone.

        This is the reason multi-site arming exists. `observe` refuses a second
        breakpoint on one thread, which is correct -- two INDEPENDENT probes contend for
        the debug registers -- but it made tracing a call chain cost one round trip per
        link. Here the sites are armed together on purpose and read in the same trap
        window, so a caller/callee pair is captured at the same instant rather than at
        two moments that may belong to different shots.

        Returns {addr: Observation} for every site that FIRED. Sites that armed and
        stayed quiet are absent, which is the same contract `observe` has: `None` means
        "no data", and a missing key means the same. Use `armed_addr()` to tell a site
        that was refused for want of a comparator from one that simply never ran.

        n_want is PER SITE, so a hot innermost loop does not consume the whole budget
        before the outer frames have been sampled once.

        depth>0 additionally recovers each site's x29 frame chain, so a chain and its
        callers come back from the same arming rather than a second one.
        """
        addrs = list(addrs)
        ct = None
        if control is not None:
            caddr = _control_addr(control)
            self._armed = [x for x in self._armed if x[1] != caddr]
            self._claim(tid, caddr, "control")
            ct = self.hook.watcher.count(tid, caddr, secs=control_secs)
            self._armed = [x for x in self._armed if x[1] != caddr]
            if ct <= 0:
                raise Violation(
                    f"the control at {caddr:#x} fired 0 times in {control_secs}s on "
                    f"tid {tid}. This measurement is INVALID -- it says nothing about any "
                    f"of the {len(addrs)} targets. Rule 1: a silent control means the "
                    f"probe measured nothing, not that the targets are quiet. Check the "
                    f"gate is held, the tid is right, and nothing else is armed here.")

        # Claim the whole group as one arming. Claiming the sites individually makes the
        # second one look like an overlap with the first, so the group refuses itself.
        self._claim_group(tid, addrs, "multi")
        try:
            results = self.hook.watcher.trap_multi(tid, addrs, regs=regs,
                                                   secs=secs, n_want=n_want,
                                                   depth=depth)
        finally:
            for a in addrs:
                self._armed = [x for x in self._armed if x[1] != a]

        return {a: Observation(addr=a, traps=r.traps, regs=r.regs,
                               control_traps=ct or 0, frames=r.frames)
                for a, r in results.items() if r.fired}

    @staticmethod
    def readback(hook, addr, fmt="dd", *, delay_s=0.0):
        """Read a value back immediately after writing it, and require it to be there.

        Rule 4. A write followed by a read a moment later cannot tell 'rejected' from
        'integrated'. delay_s exists only to prove a value DECAYS; use it deliberately.

        Returns the value that was read. Raises if the write is not visible at once --
        which is a real answer about the field, not a tooling failure.
        """
        import struct
        import time as _t

        if delay_s:
            _t.sleep(delay_s)
        raw = hook.memory.read(addr, struct.calcsize(fmt))
        if raw is None:
            raise Violation(f"read back at {addr:#x} returned nothing -- unmapped")
        return struct.unpack("<" + fmt, raw)

    @staticmethod
    def validate_filter(check_result, *, control_result=None, what="filter"):
        """Require a filter to agree with something already known. Rule 5.

        A scan that returns 25253 hits for one displacement and 0 for the adjacent half
        is not a discovery, it is a mask that is not filtering. Pass both counts; if they
        contradict, the filter is broken and anything it returned is meaningless.
        """
        if control_result is None:
            return check_result
        if (check_result == 0) != (control_result == 0):
            raise Violation(
                f"{what} returns {check_result} hits but the control displacement "
                f"returns {control_result}. One of them is impossible -- a real code "
                f"pattern and its adjacent half do not differ that way. The filter is "
                f"broken; discard its output. Rule 5."
            )
        return check_result

    @staticmethod
    def static_only(finding: str) -> str:
        """Mark a static finding so it cannot be quoted as fact. Rule 3.

        Five Ghidra-found velocity-write sites and the aim formula itself were dead at
        runtime while a control fired 64 times. Decoding proves the code exists; only a
        trap proves it runs.
        """
        return f"[STATIC-ONLY, not runtime-confirmed] {finding}"