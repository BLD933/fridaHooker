"""Hook: the entry point for any target.

    hook = Hook("com.example.game")
    step = hook.find_function("fd7bbda9")

General on purpose. Nothing here knows what a ball is. The physics-specific helpers for
one target live in targets/ and are mixed in explicitly by that target's module.
"""
import predict_shot as P
from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs

from .device import Device
from .gate import Gate
from .memory import Memory
from .transport import FpsimdResult
from .watch import Watch

_DECODER = None


class StaleAddressError(RuntimeError):
    """The address is not in the target's address space at all.

    Not the same as "this code never ran". ASLR moves the engine's base every launch, so
    every address derived from a previous launch points into nothing, and a breakpoint
    there reads traps=0 -- byte for byte identical to a real negative result. This exists
    to make those two distinguishable, because collapsing them is how this project has
    drawn four confident wrong conclusions about the game.

    Subclasses RuntimeError so any existing `except RuntimeError` around a probe keeps
    working; it is exported so a caller can catch this specific case and relaunch.
    """


def _decoder():
    """A shared Capstone disassembler for arm64 little-endian.

    Built once: find_function decodes a window per candidate, and a common prologue can
    occur thousands of times, so constructing a Cs each time is the cost.
    """
    global _DECODER
    if _DECODER is None:
        _DECODER = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    return _DECODER


class Hook:
    """One target process on one device."""

    def __init__(self, package: str, serial: str | None = None,
                 device: Device | None = None):
        self.package = package
        self.device = device or Device(serial)
        self.memory = Memory(self.device)
        self._watcher = Watch(self.device)
        self._pid = None
        self._base = None
        self._modules = None
        self._regions = None
        self.tid = None              # set by a target module, or supplied

    def _bind_memory(self, pid) -> None:
        """Bind Memory once the pid is known, so scripts need not thread it through."""
        if self.memory.pid != str(pid):
            self.memory.bind(pid)

    # ------------------------------------------------------------- identity

    @property
    def pid(self) -> str:
        """The target's pid, cached. Raises rather than returning None.

        A bare `adb` against two attached devices fails with "more than one device",
        which surfaces as an empty result and reads as "the game is not running". That
        cost a confusing few minutes once, so the failure has a name now.
        """
        if self._pid is None:
            p = self.device.pid_of(self.package)
            if not p:
                raise RuntimeError(
                    f"{self.package} is not running on "
                    f"{self.device.serial or 'the default'}. "
                    "If more than one device is attached, set ADB_DEV or pass serial.")
            self._pid = p
            self._bind_memory(p)
        return self._pid

    def refresh(self) -> None:
        """Forget the cached pid and base -- call after the target restarts.

        Every address in this project is per-process, so a relaunch invalidates all of
        them. A stale pid read as "the code never runs" more than once. Memory's binding
        goes with it: the next `pid` access rebinds to the new process.

        THE TID GOES WITH THEM. A thread id is per-process too, and the new process
        allocates thread ids from the same counter -- so the old tid number is often
        LIVE in the new process, on a different thread. require_tid checks that the tid
        EXISTS, not that it is the right thread, so a stale tid passes every check and
        every measurement is then about the wrong thread with no error anywhere. The
        project's own note: "Engine thread is MCRenderer, not the pid -- tid changes per
        launch."
        """
        self._pid = None
        self._base = None
        self._modules = None
        self._regions = None
        self.tid = None
        self.memory.pid = None

    @property
    def base(self) -> int:
        """Start of the target's first executable mapping."""
        if self._base is None:
            self._base = self.device.engine_base(self.pid)
        return self._base

    @property
    def modules(self):
        """Every real library mapped into the target, read once and cached.

        Invalidated by refresh(), and it MUST be: after a relaunch every address in the
        map belongs to the previous process, so a cached map would confidently name the
        wrong library for a live frame -- the exact failure every other cache here
        guards against by clearing _pid and _base in the same place.
        """
        if self._modules is None:
            from .modules import ModuleMap
            self._modules = ModuleMap.of(self.pid, self.device)
        return self._modules

    @property
    def regions(self):
        """Every mapping in the target, with a category each.

        What a captured address IS, so a suspicious one is obvious rather than
        something to be noticed. Invalidated by refresh() for the same reason
        _pid/_base/_modules are: after a relaunch every address in it belongs to the
        previous process.
        """
        if self._regions is None:
            from .regions import RegionMap
            self._regions = RegionMap.of(self.pid, self.device)
        return self._regions

    @property
    def watcher(self) -> Watch:
        return self._watcher

    # ---------------------------------------------------------- finding code

    def find_functions(self, pattern, verify: bool = True,
                       expect_callers=None, limit: int = 64) -> list:
        """Candidate function entries matching `pattern`, in address order.

        THIS IS A CANDIDATE LIST, NOT A FINDER. Measured against the engine: the
        prologue `fd7bbda9` (stp x28, x27) yields MORE THAN 4,000 verified matches, and
        the physics step at 0x789195edd4 is not among the first 4,000. Narrowing by
        caller count does not rescue it -- (1,50) gave a function with 19 callers, (2,4)
        gave one with 4, and both were wrong. No single prologue identifies one function
        in a binary this size.

        So use it when you want to REDUCE a region, not when you want to locate a known
        function. For that:

          * a rare pattern, distinctive enough to be unique in this binary
          * find_step_and_fetch(), which checks the body for a second instruction as
            well as the prologue, and is what the 8 Ball Pool target uses
          * Ghidra, which has call graphs

        Probing candidates is a real discriminator -- of 12 probed, 6 fired, and those
        were genuinely different live functions -- so this is useful for "which of these
        does the target actually execute", just not for "where is function X".

        verify=True decodes a window ENDING at each candidate and accepts only ones
        where the pattern begins an instruction, which removes mid-instruction matches.
        """
        want = bytes.fromhex(pattern) if isinstance(pattern, str) else bytes(pattern)
        if len(want) % 4:
            raise ValueError(f"pattern {want.hex()} is {len(want)} bytes, "
                             "not a whole number of instructions")

        # Fast path: use daemon memory scanner directly over socket if available,
        # avoiding dumping tens of megabytes of .text across USB.
        if (not expect_callers and hasattr(self.device, "mem_scan")
                and hasattr(self.device, "text_range")
                and not getattr(self.device, "text", None)):
            try:
                t_start, t_end = self.device.text_range(self.pid)
                scan_limit = limit * 4 if verify else limit
                matches = self.device.mem_scan(self.pid, pattern=want, lo=t_start, hi=t_end, max_hits=scan_limit)
                if matches:
                    if not verify:
                        return matches[:limit]
                    md = _decoder()
                    out = []
                    for addr in matches:
                        if addr % 4 == 0:
                            if hasattr(self.device, "read_mem"):
                                window = self.device.read_mem(self.pid, addr - 16, 32)
                                if window and len(window) == 32 and self._starts_an_instruction(md, window, 16):
                                    out.append(addr)
                                    if len(out) >= limit:
                                        return out
                    if out:
                        return out
            except Exception:
                pass

        data = open(self.device.dump_text(self.pid), "rb").read()
        text = self.device.text_range(self.pid)[0]

        md = _decoder()
        targets = self._branch_targets(data, text) if expect_callers else {}
        out, pos, skipped = [], 0, 0
        while len(out) < limit:
            idx = data.find(want, pos)
            if idx < 0:
                break
            pos = idx + 4
            if not verify:
                out.append(text + idx)
                continue
            if idx % 4 or not self._starts_an_instruction(md, data, idx):
                continue
            addr = text + idx
            if expect_callers:
                lo_n, hi_n = expect_callers
                if not (lo_n <= targets.get(addr, 0) <= hi_n):
                    skipped += 1
                    continue
            out.append(addr)

        if not out:
            raise LookupError(
                f"no verified function matches {want.hex()}"
                + (f" with {expect_callers[0]}-{expect_callers[1]} direct callers "
                   f"({skipped} skipped)" if expect_callers else "")
                + ". The pattern may be absent, may never fall on an instruction "
                  "boundary, or may be too common to identify one function.")
        return out

    def find_function(self, pattern, verify: bool = True,
                      expect_callers=None) -> int:
        """The first verified match -- ONLY trustworthy for a pattern that is rare.

        In a binary this size most prologues are not rare: the engine's common one
        matches 4,000+ functions. Use find_functions() and discriminate, or use a
        target-specific finder that checks a second instruction.
        """
        return self.find_functions(pattern, verify, expect_callers, limit=1)[0]

    def find_by_probe(self, candidates, secs: int = 4, control=None) -> list:
        """Keep only the candidates this target actually executes. [(addr, traps)].

        The discriminator that works where prologue matching does not: of 12 candidates
        probed against the physics thread, 6 fired and those were genuinely different
        live functions. Requires hook.tid, or pass one; a wrong address simply does not
        fire, which is the honest signal.

        ONE DEVICE PASS. Every candidate is probed in a single `probesites.sh`
        invocation, not one adb round trip each. That is not only faster -- twelve
        candidates at ~10s a piece is two minutes of round trip, during which the
        physics state moves, so two candidates measured a minute apart are not
        comparable and the counts do not describe one instant. One pass also means the
        counts come from a single window, which is what makes "these six fire, those
        six do not" a statement about the target rather than about timing.

        Pass `control` -- an address known to fire -- or the result means nothing when
        everything returns zero.
        """
        tid = self.tid
        if not tid:
            raise RuntimeError("hook.tid is unset; set it or pass one via self.tid first")

        # Verify the control ONCE. Doing it per candidate doubled the probes for no
        # extra information: the control either fires or it does not, and nothing about
        # probing a candidate changes that.
        if control is not None:
            self.watcher.liveness(tid, [control], secs=secs, control=control)

        addrs = [c for c in candidates]
        if not addrs:
            return []
        counts = self.device.probe(tid, addrs, secs=secs)

        # The default here is now DEAD, and deliberately so. The comment used to justify
        # it -- "an address the device did not answer for is a ZERO, not a missing key"
        # -- described a real ambiguity, and the fix was to remove the ambiguity rather
        # than pick a side: Device.probe() now raises when any requested site has no
        # ADDR line, so every key in `counts` came from a line the device actually
        # printed. Verified by asking for two sites and answering one; the call raises
        # before this comprehension is reached.
        #
        # So a zero read here is always a MEASURED zero, and `.get(a, 0)` says only
        # "measured as zero", never "was not asked".
        return [(a, counts.get(a, 0)) for a in addrs if counts.get(a, 0) > 0]

    def _branch_targets(self, data: bytes, start: int) -> dict:
        """Address -> how many direct branches point at it. {addr: count}.

        Built in one pass. BL is op 0b100101, B is 0b000101, and the 26-bit signed
        immediate is scaled by 4 from the instruction after the branch.
        """
        counts = {}
        for off in range(0, len(data) - 4, 4):
            w = int.from_bytes(data[off:off + 4], "little")
            op = (w >> 26) & 0x3F
            if op not in (0x25, 0x05):
                continue
            imm = w & 0x03FFFFFF
            if imm & 0x02000000:
                imm -= 0x04000000
            t = start + off + (imm << 2)
            counts[t] = counts.get(t, 0) + 1
        return counts

    def _not_found(self, want: bytes, start: int) -> str:
        return (f"prologue {want.hex()} not found in the first executable mapping "
                f"(starting {start:#x}). If the code lives above that mapping's end, "
                "widen the scan -- that boundary is where a lot of real code starts.")

    def _starts_an_instruction(self, md, data: bytes, idx: int) -> bool:
        """Does a decoded instruction begin exactly at `idx`?

        Decodes a window ending at idx. If an instruction ends exactly there, then idx is
        a boundary. If the decode instead runs past idx, idx falls inside one.
        """
        if idx == 0:
            return True
        window_start = max(0, idx - 64)
        for ins in md.disasm(data[window_start:idx], window_start):
            if ins.address + ins.size == idx:
                return True
        # No instruction ended exactly at idx within 64 bytes. If the bytes decode
        # cleanly up to idx and idx itself decodes, it is very likely a boundary that
        # followed an undecodable region -- treat it as a match rather than rejecting a
        # real prologue.
        return idx % 4 == 0 and bool(list(md.disasm(data[idx:idx + 4], idx)))

    # ------------------------------------------------------------- watching

    def thread_reaching(self, func_addr: int) -> str:
        """Which thread executes a function. Found by hit count, never by name.

        Two threads in one target were both named MCRenderer and which one reached the
        physics changed between launches. The name filter is not the answer, so the search
        arms a breakpoint on every thread at once (tidscan) rather than filtering first.

        THE MAPPING CHECK COMES FIRST, and that ordering is the point. Before tidscan
        this scanned ~280 threads and only then guessed from the failure that the address
        was probably stale. Guessing after spending the scan tells the caller nothing it
        did not already suspect. Checking /proc/<pid>/maps first costs one round trip and
        either ends the call immediately with StaleAddressError or raises the odds that
        the silence which follows is a real finding about the code.
        """
        # An execute breakpoint needs an executable mapping. Without need="x" a stale
        # address can land inside a guard or data region and be reported mapped, which
        # would send the caller off chasing dead code -- the exact mistake this guards.
        if not self.device.is_mapped(self.pid, func_addr, need="x"):
            near = self.device.nearest_mapping(self.pid, func_addr)
            hint = ""
            if near:
                lo, hi, perms = near
                hint = (f" The nearest mapping is {lo:#x}-{hi:#x} {perms}"
                        f"{' -- that is ' + str(func_addr - lo) + ' bytes in' if lo <= func_addr < hi else ''}")
            raise StaleAddressError(
                f"{func_addr:#x} is not in an executable mapping of pid {self.pid}. "
                f"Every address here is per-process, so a restart invalidates all of "
                f"them; you are almost certainly using the previous launch's base.{hint} "
                f"Call hook.refresh() to re-derive it, or Hook(...) again for a new pid.")

        tid, hits = P.pick_physics_tid(self.pid, self.base, func_addr)
        if not tid:
            # The address IS mapped, so this is now a statement about the code and not
            # about our bookkeeping. Say so, because that is the whole difference the
            # check above bought.
            raise RuntimeError(
                f"{func_addr:#x} is mapped in pid {self.pid} and executable, but no "
                f"thread reached it during the scan window. The address is live; the "
                f"code did not run. Either the physics thread changed or the window was "
                f"too short for a one-shot path.")
        return str(tid)

    def watch(self, func_addr: int, regs=None, secs: int = 20):
        """Watch a function, yielding register dicts. Finds the tid if unset."""
        tid = self.tid or self.thread_reaching(func_addr)
        yield from self._watcher.watch(tid, func_addr, regs, secs)

    def watch_here(self, func_addr: int, regs=None, secs: int = 20):
        """Watch, using an already-known tid. Never spends the two-minute search."""
        if not self.tid:
            raise RuntimeError("hook.tid is unset; use watch() to find it first")
        self.device.require_tid(self.tid)
        return self._watcher.watch(self.tid, func_addr, regs, secs)

    def capture_at(self, addr: int, regs, secs: int = 15, n_want: int = 1) -> dict:
        """Arm at an address on the known tid and return the first sample.

        The generic form of what PhysicsGate does at the fetch. Returns {} when nothing
        fired, so the caller can tell "no trap" from "no register" -- those are different
        problems and one of them is usually a stale address.

        The {} stays falsy on purpose. Adding "traps" and "mapped" keys to a silent
        result would make the dict truthy, and every `if result:` in this codebase would
        then read a failed probe as data -- precisely the mistake this project keeps
        making, reintroduced through a convenience method. The mapping verdict lives on
        the WatchResult (res.mapped) for callers that want the diagnosis; reaching it is
        one trap() call, and the empty dict still refuses to masquerade as a sample.
        """
        if not self.tid:
            raise RuntimeError("hook.tid is unset; set it or use watch() to find it")
        self.device.require_tid(self.tid)
        res = self._watcher.trap(self.tid, addr, regs, secs, n_want)
        return res.first() or {}

    # ------------------------------------------------------------- writing

    def kpm(self):
        """The KPM bridge for this hook's device. Built once and kept.

        Reached through a property rather than a constructor argument so that a Hook
        built for the read path does not require kfrida_cli to be present -- most
        callers never write anything, and making them deploy a binary they do not use
        would make the read path depend on the write path.
        """
        if getattr(self, "_kpm", None) is None:
            from .kpm import Kpm
            self._kpm = Kpm(device=self.device)
        return self._kpm

    def write_reg(self, addr: int, value: int, reg: int = 0) -> str:
        """Write one GPR of the function at `addr`, at its entry. Returns the
        module's own response text.

        WHAT THIS IS: the value is placed in the register BEFORE the instruction at
        `addr` runs, so this is what the FUNCTION sees -- a different argument, not a
        different return. Verified on btshape: arm second_arg, write x1, and the
        function returns the written value.

        `reg` is 0..3, which is what the KPM carries. Beyond that is refused here
        rather than sent on to be rejected, and the refusal names the reason.

        x0 IS SPECIAL ONLY IN THAT skip_func ALSO sets it. `skip_func` writes x0 and
        redirects pc to the caller, so the function does not run -- that is a return
        value replacement, and it is a different act from writing an argument.
        `write_reg(addr, v, reg=0)` leaves the function running.

        Float and SIMD registers are a different matter and not a limit of this code.
        `struct pt_regs` is `regs[31] + sp + pc + pstate` and has no d0/s0 in it, so the
        DEBUG EXCEPTION has nowhere to put one. That is a statement about the mechanism,
        not about the kernel: NT_PRFPREG is a separate ptrace note type carrying a
        528-byte `user_fpsimd_state` with vregs[32], and a write to it reads back
        identical on this device (pt_fpsimd.c) -- so `PtraceLeave` can, and a float here
        is only reachable because a position or velocity is a `double` in MEMORY. Write
        it there.

        RETURNS TEXT, NOT A BOOLEAN. `ERR: hw address not hooked` is the answer when
        no rule is armed at `addr`, and it is a finding about the address the caller
        usually needs to see. A False would collapse "the module refused" and "the
        write landed" into one value, and the second is a much stronger claim.

        The rule must already be armed; this does not arm it. `arm_kpm()` does, and
        re-arming on every write would re-plant a breakpoint each time.
        """
        if not 0 <= reg <= 3:
            raise ValueError(
                f"reg={reg} is out of range. The KPM carries x0..x3 (write_mask is a "
                f"u32 and write_vals is 4 entries), which covers every real arm64 call "
                f"signature. Float and SIMD are a separate matter: struct pt_regs has no "
                f"d0/s0 in it, so no mask can reach one here whatever its width. "
                f"(ptrace CAN -- NT_PRFPREG carries vregs[32] -- so if you need a float "
                f"argument or return, use hooker.PtraceLeave.) For a position or "
                f"velocity, write memory.")
        return self.kpm().write(addr, reg, value)

    def read_float_regs(self, tid: int | None = None) -> FpsimdResult | None:
        """Read floating-point and vector registers (d0..d31, s0..s31, fpsr, fpcr).

        Uses ptrace NT_PRFPREG (528-byte struct user_fpsimd_state). Unlike the KPM
        kernel exception frame which only contains GPRs (struct pt_regs), this reads
        the hardware SIMD/FP register file directly from the thread.
        """
        target_tid = tid if tid is not None else (self.tid or self.pid)
        return self.device.transport.read_fpsimd(int(self.pid), int(target_tid))

    def interceptor(self):
        """The Frida-shaped attach/detach facade. Built once and kept.

        Same reasoning as kpm(): a Hook that is only used for reading should not have
        to construct anything write-related.
        """
        if getattr(self, "_interceptor", None) is None:
            from .intercept import Interceptor
            self._interceptor = Interceptor(self)
        return self._interceptor

    def write_ret(self, addr: int, value: int) -> str:
        """Overwrite x0 when the function at `addr` RETURNS. This is onLeave.

        The body runs. The caller receives `value`. That is the difference from
        `write_reg`, which changes what the function SEES, and the difference from
        `skip_func`, which stops the body from running at all.

        The function must have been entered at least once, because the return address
        is captured at its entry. The module says so by name --
        `ERR: function not entered yet` -- rather than arming a breakpoint at 0, which
        would be a trap in an unmapped page and a crash on the first call.

        So the order is: arm, let it be called once, then write_ret. `Interceptor`
        does that for you; this is the raw form.
        """
        return self.kpm().write_ret(addr, value)

    def arm_kpm(self, addr: int, nargs: int = 4) -> str:
        """Arm the KPM's function hook at `addr`, which write_reg then modifies.

        Address resolution is the CLI's job: it reads /proc/<pid>/maps for the base
        and walks the on-device ELF for the symbol, so `addr` may be a plain integer
        or one of the CLI's own spec forms via `spec=` below.

        IT ATTACHES FIRST, and that is the part that is not optional. The module
        cannot arm anything until it has been told which process: hw_arm_at returns
        -2 at the top when g_target_tgid is 0, and the module reports that as

            ERR: kernel refused hw breakpoint (remote patch failed)

        which is a HARDWARE sentence for "you never told me what to hook". Every
        script that worked called kpm.attach() by hand before arming; anything that
        did not got this, on a pool with six free slots. Attaching here rather
        than leaving it to the caller is the fix, because the requirement is
        unconditional -- it is not a special case of Interceptor.

        It arms on self.tid when set, else self.pid. `pid` is a package lookup
        (`pidof <package>`), so a Hook pointed at something that is not an
        installed package -- btshape, any test target -- resolves to nothing.
        `tid` is what every read path here already requires, so this makes the
        write path agree with the read path.
        """
        target = self.tid if self.tid else self.pid
        if not target:
            raise RuntimeError(
                "arm_kpm needs a target: set hook.tid, or construct the Hook for a "
                "running package so hook.pid resolves.")

        # The module must be told WHICH PROCESS before it can arm anything: hw_arm_at
        # returns -2 at the top when g_target_tgid is 0, and the module reports that
        # as "kernel refused hw breakpoint (remote patch failed)" -- a hardware
        # sentence for "you never told me what to hook". Attaching here rather than
        # leaving it to the caller is the fix: every script that worked called
        # kpm.attach() by hand first, and anything that did not got the same opaque
        # refusal.
        kpm = self.kpm()
        kpm.attach(int(target))
        return kpm.arm(int(target), self._spec(addr), nargs)

    def _spec(self, addr) -> str:
        """An address as the CLI wants it: `0x...` for an int, verbatim for a spec."""
        return f"{addr:#x}" if isinstance(addr, int) else str(addr)

    def exit_at(self, addr: int, regs=None, secs: int = 12, depth: int = 8,
                struct=None, delay: float = 0.0, regions=None,
                skip: int = 0, want_exit: bool = True) -> dict:
        """Capture a function's entry AND its return value, in one call.

        Frida's `onEnter`/`onLeave`, as far as perf breakpoints allow it. One arming:
        rdbt walks the frame chain and programs a second breakpoint at the caller's
        resume address INSIDE the trap window, so both are live before the thread runs
        on. `x0` at that second breakpoint is what the function returned.

        Doing it from the host instead -- sleep, adb round trip, arm -- loses the race
        every time: the window is ~1.5 ms on a 700 Hz loop and an arming takes longer.
        That is why the arming is device-side and not a second Python phase.

        `missed` is still a real outcome and is still never reported as a zero: it says
        the caller had already returned, which says nothing about the return value.

        Read-only. There is no kernel path that writes a target's registers without
        ptrace, and this app's anti-tamper kills both ptrace and injection. `ret` is
        readable; it is not replaceable.

        `regions` is the memory map of the process being hooked. It defaults to this
        Hook's own -- right when hooking the game -- but a test that targets a different
        process must pass that process's map, or every address is judged against the wrong
        layout.
        """
        if not self.tid:
            raise RuntimeError("hook.tid is unset; set it or use watch() to find it")
        self.device.require_tid(self.tid)
        from .exit import ExitHook
        return ExitHook(self._watcher, regions or self.regions).capture(
            self.tid, addr, regs=regs, secs=secs, depth=depth,
            struct=struct, delay=delay, skip=skip, want_exit=want_exit)

    def capture_multi(self, addrs, regs=None, secs: int = 15,
                      n_want: int = 2) -> dict:
        """Arm several addresses on the known tid and return {addr: sample dict}.

        The cost of capture_at, paid once instead of per address. This matters because
        the sites are read in the SAME trap window: for a caller/callee pair, two
        separate captures may belong to two different shots, which is not a comparison.

        {addr: {}} for every address, fired or not, so an empty dict means "no sample
        here" rather than "never looked".
        """
        if not self.tid:
            raise RuntimeError("hook.tid is unset; set it or use watch() to find it")
        self.device.require_tid(self.tid)
        res = self._watcher.trap_multi(self.tid, addrs, regs=regs, secs=secs,
                                       n_want=n_want)
        return {a: (r.first() or {}) for a, r in res.items()}

    def capture_backtrace_multi(self, addrs, regs=None, secs: int = 15,
                                n_want: int = 1, depth: int = 16) -> dict:
        """Arm several addresses on the known tid and return each one's callers.

        {addr: [(fp, ret), ...]} for every address, innermost frame first. Sites that
        fired with an empty chain are present with an empty list, which means "trapped,
        frame pointer was null"; sites that never fired are present with None. That
        distinction is the reason this returns a key for everything rather than only the
        hits: "trapped but no frames" and "never trapped" are opposite findings.
        """
        if not self.tid:
            raise RuntimeError("hook.tid is unset; set it or use watch() to find it")
        self.device.require_tid(self.tid)
        res = self._watcher.trap_multi(self.tid, addrs, regs=regs, secs=secs,
                                       n_want=n_want, depth=depth)
        return {a: (r.frames if r.fired else None) for a, r in res.items()}

    # ---------------------------------------------------------------- gates

    def gate(self, addr: int, value: int = 1, secs: int = 600) -> Gate:
        """Hold any byte, for the duration of a block."""
        return Gate(self, addr, value, secs)

    # ---------------------------------------------------------------- memory analysis & RTTI

    def scanner(self, data_type: str = "f32", region: str | tuple[int, int] = "anon"):
        """Create a stateful multi-pass differential memory scanner bound to this process."""
        self._bind_memory(self.pid)
        return self.memory.scanner(data_type=data_type, region=region)

    def dump_vtable(self, addr: int, max_methods: int = 64):
        """Inspect and dump virtual method table and Itanium C++ RTTI metadata."""
        self._bind_memory(self.pid)
        return self.memory.dump_vtable(addr, max_methods=max_methods)

    def inspect_object(self, addr: int, size: int = 0x80, class_name: str | None = None):
        """Classify and reconstruct member fields and vtable of an object instance in memory."""
        self._bind_memory(self.pid)
        return self.memory.inspect_object(addr, size=size, class_name=class_name)

    def find_pointer_chain(self, target_addr: int, max_depth: int = 3, max_offset: int = 0x1000, limit: int = 20):
        """Find stable multi-hop pointer chains leading from static modules to target_addr."""
        self._bind_memory(self.pid)
        return self.memory.find_pointer_chain(
            target_addr, max_depth=max_depth, max_offset=max_offset, limit=limit, modules=self.modules
        )

    def watch_struct(self, addr: int, size: int = 0x80):
        """Monitor an unknown struct at addr and detect typed field mutations."""
        self._bind_memory(self.pid)
        return self.memory.watch_struct(addr, size=size)

    # ---------------------------------------------------------------- speedhack

    def set_speed(self, factor: float) -> None:
        """Set physics clock speed multiplier (e.g. 0.2 for slow-motion, 2.0 for fast-forward)."""
        if not hasattr(self, "_speedhack") or self._speedhack is None:
            from .speed import SpeedHack
            self._speedhack = SpeedHack(self)
        self._speedhack.set_speed(factor)

    def get_speed(self) -> float:
        """Get active physics clock speed multiplier."""
        if not hasattr(self, "_speedhack") or self._speedhack is None:
            from .speed import SpeedHack
            self._speedhack = SpeedHack(self)
        return self._speedhack.get_speed()

    def speed(self, factor: float):
        """Context manager temporarily applying a speed multiplier during a block."""
        if not hasattr(self, "_speedhack") or self._speedhack is None:
            from .speed import SpeedHack
            self._speedhack = SpeedHack(self)
        return self._speedhack.speed(factor)

    # ---------------------------------------------------------------- telemetry

    def trace_function(self, addr: int, max_hits: int = 5, secs: float = 10.0, capture_return: bool = False):
        """Trace native ARM64 function invocations, AAPCS arguments, and return values."""
        from .tracer import FunctionTracer
        return FunctionTracer(self, addr, max_hits=max_hits, secs=secs, capture_return=capture_return)

    # ---------------------------------------------------------------- sigmaker

    def make_sig(self, addr: int, max_length: int = 128, **kwargs):
        """Generate shortest unique ARM64 AOB signature for function at addr."""
        from .sigmaker import SigMaker
        return SigMaker(mem=self.memory, modules=self.modules, hook=self).make_signature(
            addr, max_length=max_length, **kwargs
        )

    def find_sig(self, sig, **kwargs) -> int:
        """Find the unique matching address of signature in target text."""
        from .sigmaker import SigMaker
        return SigMaker(mem=self.memory, modules=self.modules, hook=self).find_signature(
            sig, **kwargs
        )

