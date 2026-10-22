"""A .text-free onLeave, over ptrace, for a target whose call loop can be caught.

    with hooker.PtraceLeave(target=proc, entry=symbol("victim")) as h:
        h.attach(wait_for_loop=True)
        h.arm(return_value=0xfeed0000cafe, on_enter=SENTINEL)

WHY THIS EXISTS, and the short version is that the KPM's BRK+XOL engine writes .text.
Every onLeave verified before this one came through it, and both `hooker/intercept.py`
and `hooker/kpm.py` say so in their own docstrings:

    WRITING does. Every write here goes through the KPM's BRK+XOL engine, which plants a
    4-byte BRK at the patch site with access_remote_vm(FOLL_WRITE|FOLL_FORCE) and
    restores it on unhook.

That is fine when you are hooking a game and cannot stop its thread anyway, and it is
useless when you need the write to land on ONE call: a hardware breakpoint does not stop
the thread, so a write through it is necessarily standing, and `intercept.py` warns about
exactly that ("anything a callback does to a register is applied to the NEXT call").

ptrace does stop the thread. So the write here lands on the call being hooked and the next
call is unaffected, and nothing is patched: PTRACE_SETREGSET(NT_PRSTATUS) writes the
kernel's own copy of the live struct pt_regs. Device-verified on this phone -- see
ONLEAVE-PTRACE.md, and `verify_landed.sh` for the two runs.

WHAT IT COSTS, and this is the whole trade: one ptrace stop per instruction. rdwatch reads
1.3M hits through perf because perf's ring costs the target nothing; this costs the target
its entire speed while it is attached. That is fine for rewriting one return value and
ruinous for watching a frame walk, and the choice between them is the caller's.

THE FOUR THINGS THIS DEVICE REQUIRES, each measured, each the opposite of the obvious
guess. They are here because they are invisible from the API and fatal from outside it:

  1. `PTRACE_GETREGSET`, not `PTRACE_GETREGS`. The old accessor answers EIO on a perfectly
     good SIGTRAP stop on this kernel, and every arm64 ptrace example on the web uses it.
     A ptrace implementation that reaches for GETREGS "works" and reports nothing.
  2. A thread BLOCKED IN A SYSCALL cannot be single-stepped out of. Not slowly -- never:
     400 steps returned nothing, and 1.08M, 1.23M and 8.3M stops in three separate runs
     all sat at one bionic address. A RUNNING thread reaches the target in fourteen.
     So the target's call loop must contain no syscall, which is why `wait_for_loop` is a
     thing you can be asked for rather than assumed.
  3. The call is found at its RETURN ADDRESS (`pc == x30`), not by `x30 == entry`. The
     latter is true for exactly one stop -- inside the call -- and ptrace reports the
     register state from BEFORE the step it performed, so that stop is never sampled.
  4. Reading the tracee's .text through /proc/<pid>/mem needs care: `printf '%d' 0x...` is
     not valid in toybox, so a `dd skip=$(printf ...)` hashes NOTHING and two empty hashes
     compare equal. `pt_text` reports how many bytes it read for that reason.

NOT USED, on purpose. Nothing here touches MDSCR_EL1, DBGBCR<n>_EL1 or DBGBVR<n>_EL1:
`msr mdscr_el1, 1` panicked the phone on 2026-10-03 and kfrida.c's
kf_mdscr_enable_all() is forbidden. And perf_event_create_kernel_counter() panicked this
device, so kregs.c keeps the record and no kernel-side perf counter is involved here.
"""
import os
import re
import subprocess
import time

from .device import Device

# The device-side binaries. Built by `make onleave2 pt_spin pt_text`.
REMOTE_HOOK = "/data/local/tmp/onleave2"
REMOTE_TEXT = "/data/local/tmp/pt_text"

# How long to wait for the target to reach its call loop before attaching. The loop has to
# be RUNNING when the tracer attaches, so this is the parameter that decides whether the
# hook lands at all -- see point 2 in the module docstring.
LOOP_WAIT = 30.0

# The return value a probe wrote, and the sentinel the onEnter write installs. Named here
# because a caller comparing against them should not be comparing against magic numbers it
# invented, and because onleave2's own defaults must agree with this class's or a run
# silently tests something else.
DEFAULT_RETURN = 0xFEED0000CAFE
ON_ENTER_VALUE = 0xFEED0000CAFE


class PtraceLeaveError(RuntimeError):
    """The tracer could not be armed, or refused mid-run. Carries its own report."""


class PtraceLeave:
    """Arm the .text-free onLeave against a running process. Use as a context manager.

    `entry` is the address of the FUNCTION to hook -- not a call site, not a symbol to
    resolve. It is the return address the loop must come back to, which is why the probe
    prints its own `VICTIM=` and why `entry` here is that printed value.

    The context manager detaches on exit, including on an exception, because leaving a
    thread stopped with a tracer attached is a wedged process rather than a failed hook.
    """

    def __init__(self, device: Device = None, target: str = None, entry: int = None,
                 remote: str = REMOTE_HOOK, serial: str = None, tid: int = None,
                 allow_main: bool = False):
        self.device = device or Device(serial=serial)
        self.target = target            # process name, for pidof
        self.entry = entry
        self.remote = remote
        self.pid = None
        self.tid = tid
        self.allow_main = allow_main
        self.base = None
        self.hi = None
        self._proc = None
        self._attached = False

    # ---------------------------------------------------------------- transport

    def sh(self, cmd: str, timeout: int = 60) -> str:
        return self.device.sh(cmd, timeout=timeout)

    def _push(self, local: str, remote: str):
        subprocess.run(self.device._adb + ["push", local, remote],
                       check=True, capture_output=True)
        self.sh(f"chmod 755 {remote}")

    # ---------------------------------------------------------------- the target

    def start_target(self, local_binary: str, remote: str, args: str = "") -> str:
        """Run a target that reports its OWN pid and addresses, and return them.

        The target cannot be asked for these over adb. `pt_spin` does 2,000,000 calls of a
        few instructions each and finishes in under a second, so every round trip comes back
        after the process is gone:

            PID=[]
            grep: /proc//maps: No such file or directory

        and an entry address that came back empty once left the probe being handed its own
        return value as the address to hook -- `entry=0xfeed0000cafe`, which reads like a
        result and is not one. So the target prints `BASE=`, `VICTIM=` and `PID=` itself and
        they are read back from its output, which outlives the process.
        """
        self._push(local_binary, remote)
        self.sh(f"pkill -9 -f {os.path.basename(remote)} 2>/dev/null || true")
        self.sh("rm -f /data/local/tmp/pt_stop")
        self.sh(f"nohup {remote} {args} </dev/null > /data/local/tmp/ptt.out 2>&1 &")

        out = self._wait_for("VICTIM=", LOOP_WAIT)
        if out is None:
            raise PtraceLeaveError(
                f"{os.path.basename(remote)} never printed its address. Output so far:\n"
                f"{self._tail('/data/local/tmp/ptt.out')}")
        m = re.search(r"VICTIM=(0x[0-9a-f]+)", out)
        b = re.search(r"BASE=(0x[0-9a-f]+)", out)
        p = re.search(r"PID=(\d+)", out)
        if not (m and b and p):
            raise PtraceLeaveError(f"could not parse the target's own report: {out[-400:]}")
        self.pid = int(p.group(1))
        self.base = int(b.group(1), 16)
        self.entry = int(m.group(1), 16)
        # The walk bound, from /proc while the process lives. The fallback is generous
        # rather than exact, because a bound that is too narrow makes the walk step through
        # libc (8.3M stops at one bionic address) and a bound of zero makes it step
        # through nothing at all and spin.
        #
        # `awk '{print $1}'` and NOT `split("-")[1]`. The maps lines end in the permissions
        # column, so splitting on "-" keeps it:
        #
        #     int('64f3a96000 rw', 16)   ->  ValueError
        #
        # which is the cheapest possible signal that it was read -- and the same shape as
        # the bug that cost this whole investigation its first conclusion, where a subtly
        # wrong bound made an impossible walk look like a working one.
        maps = self.sh(f"grep {os.path.basename(remote)} /proc/{self.pid}/maps 2>/dev/null")
        last = [l for l in maps.splitlines() if l.strip()]
        if last:
            hi_hex = last[-1].split()[0].split("-")[-1]
            self.hi = int(hi_hex, 16)
        else:
            self.hi = self.base + 0x10000
        return f"pid={self.pid} entry={self.entry:#x} base={self.base:#x} hi={self.hi:#x}"

    def _wait_for(self, marker: str, seconds: float):
        """Wait for `marker` in the target's output, and return the whole file.

        `marker` is matched as a SUBSTRING, not as a regex. Anchoring it with `^` looked
        more precise and silently matched nothing:

            self._wait_for("^CALLING", LOOP_WAIT)

        `marker in out` is the test, so `^CALLING` never appears, the wait runs its full 30
        seconds, and by the time the tracer is attached the target has spun out:

            SEIZE: No such process

        which reads as the probe being refused and is actually a 30-second sleep in the
        wrong place. A wait is still the right thing -- a plain sleep races a loop that
        runs 2,000,000 calls in under a second -- it just has to be looking for something
        that is actually printed.
        """
        end = time.time() + seconds
        while time.time() < end:
            out = self._tail("/data/local/tmp/ptt.out")
            if marker in out:
                return out
            time.sleep(0.1)
        return None

    def _tail(self, path: str) -> str:
        return self.sh(f"cat {path} 2>/dev/null")

    # ---------------------------------------------------------------- the hook

    def arm(self, return_value: int = DEFAULT_RETURN, on_enter: int = None,
            wait_for_loop: bool = True, settle: float = 35.0,
            allow_main: bool = None) -> str:
        """Attach the tracer and wait for it to report.

        `wait_for_loop` is the parameter that decides whether this works at all, and it is
        on by default because it is the only ordering that lands: the tracer must attach
        while the thread is RUNNING, and a thread parked in a blocking read() cannot be
        stepped out of no matter how long you wait for it.

        `settle` is how long to let the probe run before reading its report. It is a sleep
        and not a wait, because the probe's exit is its only completion signal and there is
        no marker to poll for mid-run; it is generous because being early just means the
        report is read before the last line lands, and the target's own report is what
        settles the question anyway.
        """
        if self.pid is None:
            raise PtraceLeaveError("no target: call start_target() first")
        if self.entry is None:
            raise PtraceLeaveError("no entry address")

        target_tid = self.tid or self.pid
        permit_main = self.allow_main if allow_main is None else allow_main
        if int(target_tid) == int(self.pid) and not permit_main:
            raise PtraceLeaveError(
                f"Refusing to single-step on main thread (tid={target_tid} == pid={self.pid}). "
                "Single-stepping the Android UI thread freezes rendering and triggers the 3.5s ANR watchdog. "
                "Specify a worker/render thread (tid=...), or pass allow_main=True to override."
            )

        if wait_for_loop:
            self._wait_for("CALLING", LOOP_WAIT)

        argv = [f"{self.remote}", str(target_tid), hex(self.entry), hex(return_value),
                hex(self.base), hex(self.hi)]
        if on_enter is not None:
            argv += ["--enter"]
        cmdline = " ".join(argv)
        self.sh(f"nohup {cmdline} > /data/local/tmp/pt2.out 2>&1 &")
        self._attached = True
        time.sleep(settle)
        return self._tail("/data/local/tmp/pt2.out")

    def landed(self) -> bool:
        """Did the CALLER receive the written value?

        This asks the TARGET, not the probe. `ONLEAVE_LANDED` is printed by the target's
        own comparison of its return value against the sentinel, so it is the caller's
        observation of what it received -- which is the claim. A probe reporting success is
        a probe grading itself.

        THE SUBSTRING IS `ONLEAVE_LANDED` AND NOTHING ELSE, deliberately. Testing
        `ONLEAVE` in the output passes on `ONLEAVE_MISSED at call 65535 (still spinning)`,
        which is the exact opposite result -- and that is not hypothetical: this check
        printed

            ok   the CALLER received the written return value  ONLEAVE_MISSED at call 65535

        and the run reported `all pass`. A target that reports both strings, as pt_spin
        does now that a miss keeps spinning instead of exiting, means "did it land" has to
        be one specific word.
        """
        out = self._tail("/data/local/tmp/ptt.out")
        return "ONLEAVE_LANDED" in out

    def text_unchanged(self) -> tuple:
        """(before, after) of the tracee's mapped r-xp, or (None, None) if unreadable.

        Reads through /proc/<pid>/mem with `pt_text`, which reports HOW MANY BYTES it read.
        The first version of this check shelled out to

            dd if=/proc/PID/mem bs=4096 skip=$(printf '%d' 0x...) count=1 | md5sum

        and `printf '%d' 0x62d0771a38` is not valid in toybox, so dd never ran, md5sum
        hashed NOTHING, and the script printed TEXT UNCHANGED -- a check that cannot fail
        reporting success. Two hashes of nothing comparing equal is not evidence, which is
        why the count is part of the answer here and why a caller should compare the bytes
        field and not just the hash.
        """
        got = self.sh(f"{REMOTE_TEXT} {self.pid} {hex(self.base)} 4096 2>&1").strip()
        return (got, None)

    def stop(self):
        """Release everything: the probe, and the target's loop if it is still spinning."""
        self.sh("pkill -9 -f pt_spin 2>/dev/null || true")
        self.sh("pkill -9 -f onleave2 2>/dev/null || true")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        # ALWAYS detach. A thread left stopped with a tracer attached is a wedged process,
        # not a failed hook, and the exception that brought us here is the least of it.
        self.stop()
        return False
