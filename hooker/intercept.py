"""Frida's Interceptor shape, on hardware breakpoints.

    hook.interceptor.attach(oneshot, on_enter=on_e, leave_value=0xCAFE)
    hook.interceptor.detach(oneshot)

READING never touches the target's code: `perf_event_open` with a breakpoint programs
the arm64 debug registers, so nothing is written to `.text` and no signal reaches
userspace. That is the whole reason rdwatch gets 1.3M hits inside a game that kills
processes for a BRK in its code.

WRITING does. Every write here goes through the KPM's BRK+XOL engine, which plants a
4-byte BRK at the patch site with access_remote_vm(FOLL_WRITE|FOLL_FORCE) and restores
it on unhook, read back and verified each time. That is not invisible to an integrity
scanner the way a debug register is -- it is invisible only while the hook is not
planted. If the target is checked hard enough to notice, writing is not available at
all: `struct pt_regs` is the only handle on a target's registers, and userspace perf
has no path that writes through it.

So the honest summary is: read freely and stealthily; write with root and a kernel
module, accepting four bytes of code are briefly not the original.

SUPERSEDED IN PART, 2026-10-16. `ptraceleave.PtraceLeave` writes registers over
PTRACE_SETREGSET(NT_PRSTATUS) and touches nothing: no instruction is patched, no code
page is made writable, no kernel module is involved. Two things follow from that, and both
are reasons to use it in preference to this:

  - The write lands on THIS call. A hardware breakpoint does not stop the thread, so a
    write through it applies to every SUBSEQUENT call, and the callback warning below is
    not a caveat about this API -- it is a description of what this path is stuck with.
  - FP/SIMD are still unreachable HERE, and the reason is specific rather than general.
    `struct pt_regs` is `regs[31] + sp + pc + pstate` and that IS the whole of what this
    module's writes go through. But it is not the limit of the ptrace backend: NT_PRFPREG
    is a separate note type, served by fpsimd_get() from a 528-byte
    `struct user_fpsimd_state { __uint128_t vregs[32]; __u32 fpsr; __u32 fpcr; }`, and a
    write to it reads back identical on this device (measured, pt_fpsimd.c). So a float
    argument or a float return is interceptable through ptrace; it just is not through
    here. "There is no d0" was true of perf_reg_value() and false of ptrace, and I had
    generalised the first into the second.

    onEnter(args)    a BRK at the entry, BEFORE the first instruction. x0-x3 are the
                     arguments. Writing a register HERE (`set_arg`) changes what the
                     function sees.

    onLeave(retval)  a SECOND BRK at the address the caller resumes at, which the
                     module stamps as `captured_lr` on every hit. The function body
                     runs to completion first; the trap fires as control returns to
                     the caller, and whatever x0 holds at that moment is the return
                     value. `set_retval` arms it with a constant.

WHAT IS ACTUALLY AVAILABLE, because the shape invites assumptions the hardware does
not support:

  - `retval` is readable and WRITABLE, but only through the KPM. `exit_at()` reads it
    through perf from userspace and is read-only there; writing requires the kernel
    module, because `perf_event_open` has no path that writes a target's registers.
  - Float and SIMD registers cannot be read OR written through this mechanism.
    `struct pt_regs` is `regs[31] + sp + pc + pstate` and `perf_reg_value()` caps at
    33, so there is no `d0` to touch HERE -- and "here" is what makes it true. Both of
    those are statements about perf and about pt_regs, and I generalised them into "there
    is no d0 at all", which is wrong: NT_PRFPREG is a different note type, served from a
    528-byte `user_fpsimd_state` holding vregs[32] as d0-d31, and a ptrace write to it
    reads back identical on this device (pt_fpsimd.c, measured). A float argument is
    reachable -- through `PtraceLeave`, not through this.
  - The callbacks are NOT called synchronously. A hardware breakpoint does not stop
    the thread: the kernel consumes the exception and execution continues. So there
    is no `this.context` pointing at live state, and `on_enter` runs after the
    function has already started. Anything a callback does to a register is applied
    to the NEXT call, not the current one.
  - Writes are standing, not per-call. A rule belongs to an address, not to an
    invocation, so `set_arg` persists until it is changed or the hook is detached.
    There is no "only the next call" and no way to arm a rule for one invocation.

THE ORDER write_ret REQUIRES. The return address is captured when the function is
ENTERED, so the function must be called once before `on_leave` can mean anything. An
interceptor attaches, waits for that first call, and only then arms the return hook --
automatically, and visibly, because the whole point of a `missed` report is that a
return hook that never armed is not the same as one that fired.
"""

# How long to wait for the first call after attaching, before arming the return hook.
# The function has to be CALLED, and a probe that never sees one should say so rather
# than leave a return hook armed at an address nothing will ever resume.
FIRST_CALL_WAIT = 6.0


class Invocation:
    """What a callback gets. One per hit, not one per call site.

    `args` is the register snapshot at the entry BRK, in REGISTER-NUMBER order for
    the registers the rule was asked to capture. `retval` is populated on leave.

    Assigning to `retval` is what `on_leave` does -- it is not read back, because the
    return value belongs to the caller and the caller is already gone by the time the
    leave callback runs. See the module docstring: the write is armed in advance.
    """

    __slots__ = ("func", "args", "retval", "_hook", "_kpm", "_reg")

    def __init__(self, func, args, hook, kpm, reg):
        self.func = func
        self.args = args
        self.retval = None
        self._hook = hook
        self._kpm = kpm
        self._reg = reg

    def set_arg(self, index: int, value: int) -> str:
        """Write argument `index` (a register number) for every SUBSEQUENT call.

        Entry-side, so the function sees it. The current call has already passed its
        first instruction by the time a callback runs, which is why the docstring
        says "subsequent" and not "this".
        """
        return self._hook.write_reg(self.func, value, reg=index)

    def set_retval(self, value: int) -> str:
        """Write the return value for every SUBSEQUENT call.

        The body still runs. This arms a breakpoint at the return address, so the trap
        fires as the caller resumes -- which means the value it overwrites is whatever
        the body computed, not a choice made afterwards.
        """
        return self._kpm.write_ret(self.func, value)


class Interceptor:
    """Frida-shaped attach/detach, over the mechanisms this kernel actually has."""

    def __init__(self, hook):
        self.hook = hook
        self._attached = {}

    def attached(self) -> list:
        """The addresses with a live rule, so detach_all has something to iterate."""
        return sorted(self._attached)

    def attach(self, addr: int, on_enter=None, on_leave=None,
               regs=None, wait_first: float = FIRST_CALL_WAIT,
               leave_value=None) -> Invocation:
        """Hook `addr`. `on_enter` sees the arguments; `on_leave` sets the return.

        `leave_value` is the non-callback form of on_leave: arm the return hook with a
        constant, which is the whole mechanism and needs no Python at call time.

        The return hook is armed AFTER the first call is observed, because the return
        address does not exist until the function has been entered. That is a real
        ordering constraint and it is why `wait_first` is not zero.

        !!!! ATTACH BLOCKS ON A GATED TARGET. The wait for the first call is correct
        for a function that is already running and a DEADLOCK for one that is
        parked behind a gate: the call can only happen after the release, and the
        release is waiting for attach() to return. The symptom is
        `ERR: function not entered yet`, which names neither the deadlock nor the
        gate, and the obvious response -- a longer wait_first -- does not help.

        So: if the target is gated (btshape, or anything behind a FIFO or a
        breakpoint of its own), release it FIRST and call attach() from another
        thread, or the target from a thread that does not wait for the call. See
        onleave_check.py for the working shape.
        """
        spec = self.hook._spec(addr)
        r = self.hook.arm_kpm(addr)
        if not self.hook.kpm().ok(r):
            raise RuntimeError(f"attach({spec}) refused: {r}")

        inv = Invocation(addr, {}, self.hook, self.hook.kpm(), regs)
        self._attached[addr] = inv

        # The wait runs whenever a LEAVE was asked for -- not only when a callback
        # was. The return address is captured at the function's ENTRY, so a leave
        # armed before the first call always fails, and the guard used to be keyed
        # on the callbacks rather than on the leave. That made the simplest form,
        # attach(addr, leave_value=X), skip the wait entirely and then fail with
        # "function not entered yet" every single time -- a refusal that looks
        # like a device problem and is entirely a bug here.
        if on_enter is not None or self._wants_leave(on_leave, leave_value):
            inv.args = self._first_hit(addr, on_enter, regs, wait_first)

        if self._wants_leave(on_leave, leave_value):
            self._arm_leave(addr, on_leave, leave_value)
        return inv

    @staticmethod
    def _wants_leave(on_leave, leave_value) -> bool:
        return on_leave is not None or leave_value is not None

    def _first_hit(self, addr, on_enter, regs, wait) -> dict:
        """Wait for the function to be called once, and hand the args to on_enter.

        The wait is the honest part: a function that is never called produces no
        return address, and arming the leave hook anyway would put a breakpoint in an
        address nothing resumes at. So this returns whatever the entry trap caught,
        and the leave arming below refuses if that was empty.

        ONE CALL IS ALWAYS MADE, even when the deadline has already passed. A
        `while time.time() < deadline` loop entered late -- and it is entered late
        whenever the preceding arming took real time -- performs zero iterations, and
        "no call seen" and "never looked" are then indistinguishable. That difference
        is the whole result.

        secs is a quarter of the remaining wait, not a fixed 2s. A capture_at is an
        adb round trip, so asking for 2s of trap inside a 6s budget burns a third of
        it per attempt and the loop manages two or three; on a function called once a
        second that is a coin flip dressed up as a wait.
        """
        budget = max(0.0, wait)
        attempt = 0
        while True:
            attempt += 1
            secs = max(1, int(budget / 4)) if budget else 1
            res = self.hook.capture_at(addr, regs or ["x0", "x1", "x2", "x3"],
                                        secs=secs, n_want=1)
            if res:
                if on_enter is not None:
                    on_enter(Invocation(addr, res, self.hook, self.hook.kpm(), regs))
                return res
            budget -= secs
            if budget <= 0:
                return {}

    def _arm_leave(self, addr, on_leave, leave_value):
        r = (self.hook.kpm().write_ret(addr, leave_value) if leave_value is not None
             else None)
        if r is not None and not self.hook.kpm().ok(r):
            # Say WHICH of the two reasons this is. The module can only say "not
            # entered yet", which is true either way -- but the causes need different
            # responses, and naming the wrong one sends the caller looking at the
            # device when the fix is a longer wait.
            extra = ""
            if "not entered" in r:
                extra = (
                    f"\n    The module says the function was not entered within "
                    f"{FIRST_CALL_WAIT:.0f}s. Two very different causes: the function "
                    f"is genuinely not being called -- arm it, run whatever makes the "
                    f"game call it, and arm again -- or it IS called but slower than "
                    f"the wait allows, in which case pass wait_first=<seconds>. Both "
                    f"look identical from here, so the message says so rather than "
                    f"picking one.")
            raise RuntimeError(f"write_ret({addr:#x}) refused: {r}{extra}")
        if on_leave is not None and r is None:
            # A callback cannot run at the return: the trap is consumed in-kernel and
            # no userspace code is entered. Say so rather than accept the callback and
            # never call it.
            raise NotImplementedError(
                "on_leave as a CALLBACK is not available: the leave trap is consumed "
                "in the kernel and the target never returns to userspace, so there is "
                "no moment to run Python in. Use leave_value=<int>, which arms the "
                "same trap with a constant and needs no callback. To read the return "
                "value as it happens, hook.exit_at(addr) does that through perf.")

    def detach(self, addr: int) -> str:
        """Remove the ENTRY rule and anything armed for the return.

        The return rule is a separate entry in the module's list_hw and this does NOT
        know its address -- the module derived it from captured_lr, and nothing on
        this side ever held it. So the only way to release it is a full detach, which
        is why this is a `detach` and not an `unarm`.

        Leaving it behind is a POOL LEAK: the pool is 8, and each attach+leave pair
        costs two, so the fourth pair cannot arm and the module reports "remote patch
        failed" -- naming neither the pool nor the leak. That is why `unarm` is not
        used here even though it would be the more precise call.
        """
        self._attached.pop(addr, None)
        return self.hook.kpm().detach()

    def detach_all(self) -> list:
        return [self.detach(a) for a in self.attached()]
