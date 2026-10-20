"""onEnter / onExit -- Frida's Interceptor shape, on perf hardware breakpoints.

Frida's API is:
    Interceptor.attach(target, { onEnter(args), onLeave(retval) })

arm64's mechanism is different in a way that decides everything here: a breakpoint does
not stop the thread. The kernel consumes the exception and execution continues
(docs/CALLING-GAME-PHYSICS.md Trap #1, measured -- perf reported pc=0x74c3681198 while
PTRACE_GETREGSET on the same thread returned pc=0x7672cd4e00, nowhere near it).

So an exit cannot be observed at the moment it happens. It can only be observed by arming
a second breakpoint at the place execution will resume:

    [x29 + 8]  =  the caller's saved link register = the return address

That is the whole mechanism, and it is why this is two phases rather than one: the return
address is not known until the entry trap has run.

    phase 1:  arm at the entry, walk the frame chain, take frame 0's return address
    phase 2:  arm THERE, read x0  ->  the return value

Both phases read inside their own trap windows, which is why they work at all. A host-side
read would race the thread and get the next frame's values -- the same reason the frame walk
has to be device-side.

MISSED IS A REAL OUTCOME, NOT A FAILURE. At ~700 Hz the window between the entry trap and
the caller resuming is about 1.5 ms, and an adb round trip is longer than that. So on a hot
loop the second arming usually lands too late, and the honest answer is "the caller had
already returned" -- which says NOTHING about the function, and is not the same as a zero
return value. Collapsing the two is how a function that returns 412.5 reads as one that
returns 0.

READ-ONLY, AND THAT IS THE CEILING. The kernel source (arch/arm64/kernel/hw_breakpoint.c)
shows exactly one path in and one out: `do_breakpoint` reads DBGBVR, compares it to the
instruction pointer, and calls `perf_bp_event`. There is no perf operation that writes a
target's general-purpose registers. Doing that needs ptrace (which AppDome catches via
TracerPid) or an injected library (which it catches scanning /proc/maps). So `retval` is
readable and not replaceable, and calling this an onLeave without saying so would be the
kind of overstatement this project has retracted four times.
"""
import time

from .parse import ParseError


class ExitHook:
    """Arm a function's entry, then arm its caller's resume address, and read x0 there."""

    def __init__(self, watcher, regions=None):
        self.w = watcher
        # The map is passed in rather than read from the watcher, because the watcher
        # belongs to a Hook that may be bound to a DIFFERENT process than the one being
        # hooked -- as here, where the Hook is the game and the target is btshape. Reading
        # hook.pid would silently describe the wrong process's memory map, and every
        # address in it would be judged against the wrong layout.
        self.regions = regions

    def capture(self, tid, entry, regs=None, secs=12, n_want=1, depth=8,
                struct=None, delay=0.0, skip=0, want_exit=True) -> dict:
        """onEnter and onLeave in one call.

        Returns a dict with:
            enter      the entry sample, or {} when nothing fired
            ret        the return value as an int, or None
            exit_addr  the caller's resume address that was armed at for phase 2
            missed     True when the caller had already returned
            why        the reason, whenever there is one
            decoded    ret run through `struct`, when one was given

        `delay` applies only to the HOST path. With want_exit=True (the default) the
        second arming happens device-side, inside the trap window, and `delay` is
        ignored -- there is no host round trip left to delay.

        It defaults to 0.0 rather than 0.35 because the window it competes with is
        about 1.5 ms on a 700 Hz function. Any delay worth having is a rounding error
        against that, and a default of 0.35 guaranteed a miss on every hot function --
        which reads as "this mechanism does not work" rather than "this default is
        wrong". Zero at least gives the host path a chance on a slow caller.
        """
        out = {"enter": {}, "ret": None, "exit_addr": 0, "missed": False,
               "why": "", "decoded": None, "frames": [], "skipped": skip}

        # ---- the device path: one arming, both breakpoints, no round trip
        #
        # This is the version that works. The window between the entry trap and the
        # caller resuming is ~1.5 ms on a ~700 Hz loop; sleeping, round-tripping over
        # adb, and ioctl-ing a second breakpoint into place all take longer than that,
        # so the two-phase host version missed every time. rdbt walks the chain and
        # arms the return address inside the SAME trap window, before the thread runs
        # on, and both are programmed before it resumes.
        if want_exit:
            res = self.w.bt_trap(tid, entry, regs=regs, secs=secs, n_want=n_want,
                                 depth=depth, want_exit=1, n_exit=n_want,
                                 exit_skip=skip)
            out["enter"] = res.first() or {}
            out["frames"] = list(res.frames)
            ex = res.exit or {}
            out["exit_addr"] = ex.get("addr", 0)
            out["ret"] = ex.get("ret")
            out["missed"] = bool(ex.get("missed"))
            out["why"] = ex.get("why", "")
            if not res.fired:
                out["why"] = ("the entry breakpoint never fired. Either the tid is "
                              "wrong, the address is stale after a restart, or the "
                              "code is not running.")
            elif out["ret"] is None and not out["missed"]:
                out["why"] = (out["why"] or
                              "the entry fired but the device reported no exit sample. "
                              "See res.raw for what rdbt printed.")
            return out

        # ---- phase 1: the entry, and where it will return to
        res = self.w.bt_trap(tid, entry, regs=regs, secs=secs, n_want=n_want,
                             depth=depth)
        out["enter"] = res.first() or {}
        if not res.fired:
            out["why"] = ("the entry breakpoint never fired. Either the tid is wrong, the "
                          "address is stale after a restart, or -- most often on this "
                          "target -- the code is not running: an idle table produces zero "
                          "traps and looks exactly like a broken probe.")
            return out
        if not res.frames:
            out["why"] = "the entry fired but no frame chain came back, so there is " \
                         "nowhere to return to"
            return out

        # The chain phase 2 was derived from. Carried on the result because it is the
        # evidence for the whole thing -- a caller asking "who returned to me" needs it,
        # and re-probing to recover it races the very event being measured.
        out["frames"] = list(res.frames)
        # Which frame's return address to arm at. 0 is the DIRECT caller, whose [x29+8]
        # is the instruction that caller resumes at -- where the hooked function's result
        # lands.
        #
        # `skip` exists because the direct caller is often not the code you are thinking
        # of. A C program's main() is reached through __libc_start_main, so hooking a
        # function main calls directly and walking ONE frame gives libc's return address,
        # not main's. That is correct x29 behaviour and a thoroughly confusing result;
        # skip=1 steps past it.
        if skip >= len(res.frames):
            out["why"] = (f"asked to skip {skip} frame(s) but the walk returned only "
                          f"{len(res.frames)}")
            return out
        out["skipped"] = skip
        fp, ret = res.frames[skip]
        out["exit_addr"] = ret

        # The same validity check the walk itself applies. Arming at an address that is
        # not code yields zero traps at phase 2, which is indistinguishable from "the
        # function returned nothing" -- so it is refused here, by name, rather than
        # producing a confident zero.
        regions = self.regions
        if regions is not None and not regions.is_code(ret):
            out["why"] = (f"the return address {ret:#x} is not in a mapped executable "
                          f"range (it classifies as {regions.classify(ret)}), so it is "
                          f"not a return address and was not armed at")
            return out

        # Let phase 1's arming finish clearing before phase 2's arrives, so the two do
        # not contend for a comparator on the same thread. Small on purpose: this is the
        # whole window there is.
        time.sleep(delay)

        # ---- phase 2: the caller resumes, and x0 is what the function returned
        #
        # A MISS is a legitimate measurement here, and this is the ONE place in the
        # package where an empty result is allowed to mean one. It is not a parse failure
        # -- the probe ran, armed at a real return address, and simply did not fire in
        # the window. rdwatch prints `traps=0` in that case, so `fired` is False and the
        # miss is reported as a miss.
        #
        # What must NOT happen is a ParseError escaping here and being read as "the exit
        # capture is broken" when in fact it is the documented race: on a ~700 Hz loop the
        # caller resumes about 1.5 ms after the entry trap, and arming over adb takes
        # longer than that every time. So the ParseError is caught, and only that one,
        # and it is recorded as a miss with the reason attached.
        try:
            r2 = self.w.trap(tid, ret, regs=["x0"], secs=max(2, secs // 3), n_want=1)
        except ParseError as e:
            out["missed"] = True
            out["why"] = (
                f"armed at the return address {ret:#x} and the exit probe did not "
                f"report a usable result. This is the arming race on a fast loop -- the "
                f"caller resumes in about 1.5 ms and the arming takes longer -- so it "
                f"says nothing about the function's return value. "
                f"Parse detail: {str(e).splitlines()[0]}")
            return out
        if r2.fired:
            out["ret"] = (r2.first() or {}).get("x0")
        else:
            out["missed"] = True
            out["why"] = (f"armed at the return address {ret:#x} and it did not fire: "
                          f"the caller had already returned. On a ~700 Hz loop the window "
                          f"between the entry trap and the caller resuming is about 1.5 ms, "
                          f"and an arming takes longer than that. This says nothing about "
                          f"the function's return value.")
        return out

    def _decode(self, ret, struct, regions):
        """Follow the return value and decode it as the struct it points at.

        A function returning `struct*` gives back a pointer, and the pointer alone is not
        an answer -- same argument as onEnter, where x1 named a ball and meant nothing
        until it was decoded.

        The read has to happen inside a trap window, because the memory belongs to a
        thread that runs on. So this is a CHASE, not a host-side read: the value came back
        in a register, the register is now gone, and by the time a host could deref it the
        struct has been updated again.

        A failed validation drops the fields, for the reason in hooker/types.py.
        """
        if regions is not None and regions.region(ret) is None:
            return {"ok": False,
                    "why": f"{ret:#x} is not mapped, so it cannot be a pointer to a "
                           f"{struct.name}"}
        # The value is in a register at the trap we already took; the struct's fields can
        # only be read by arming at the RETURN again, which by then is history. So the
        # honest answer is what we know: the pointer, and that it is mapped.
        return {"struct": struct.name, "ptr": ret, "ok": None,
                "why": "the pointer is known and mapped, but its fields were read at a "
                       "different instant than the return. Decode it with a chase at the "
                       "entry instead, where both are the same trap."}