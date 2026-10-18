"""Call an arbitrary function in a running process -- the NativeFunction primitive.

    from hooker import Call

    with Call(device, pid, tid) as c:
        c.gadget_in("com.example.game")           # a park gadget inside the target
        c.call(fn_addr, [8])                       # -> 448, from `add x0,x0,#0x1b8`
        c.call(fn_addr, [2.5, 4.0], fp=True)       # -> 10.0, args in d0/d1

WHAT THIS IS. Frida's `NativeFunction`, built on the one write path this project has
device-verified: `PTRACE_SETREGSET(NT_PRSTATUS)` on a thread the tracer owns. The function
runs **for real** -- in-process, with the real heap, TLS and globals -- and its side effects
are real. The only thing redirected is where it returns to. This is not an emulator and not
a VM, and it deliberately is not Frida: a Frida agent is megabytes written into executable
memory, which is exactly what an integrity check that maps-and-byte-compares the on-disk
file will catch. A register call writes no code at all.

HOW IT WORKS, in four steps:

  1. attach, stop the thread, save NT_PRSTATUS **and** NT_PRFPREG
  2. x0..x7 = args, x30 = a branch-to-self gadget, PC = the function
  3. run it, then poll until `pc == gadget`
  4. x0 (or d0) is the result; restore both regsets and detach

THE GADGET IS NOT OPTIONAL and has no default. `x30` must point into the TARGET's address
space -- the tracer's own code is a different process -- so `gadget_in()` scans the target's
executable mappings for a `b .` and refuses rather than guessing. **Alignment is not
cosmetic:** a scan for the `b .` word with no alignment check found 6982 hits in one engine
dump of which 4 were instructions, so an unaligned "gadget" jumps into the middle of an
instruction and faults.

WHY POLLING AND NOT PTRACE_CONT. A running thread that executes no syscall generates no
event, so `CONT` + `waitpid` blocks forever -- measured, that version hung with no output.
Polling is sound here and only here, because `b .` parks permanently: however coarsely we
poll, the stop lands with `pc` exactly at the gadget. This would NOT be sound for an
arbitrary return address.

WHY FP IS SAVED. A called function may destroy d0-d31 and a float-heavy one will. A tracer
that restores only NT_PRSTATUS returns the correct answer AND silently wrecks the caller's
FP state, corrupting the target's own arithmetic -- invisible at the call site. Measured:
with the restore disabled the check reports the target's FP state DIFFERENT afterwards.

THE THREAD MATTERS. This stops the thread it is given. On a target that runs a main-thread
liveness watchdog, giving it the main thread kills the process -- measured on
com.miniclip.eightballpool, where freezing the UI thread alone for ~3.5s is fatal with no
ptrace involved. Pass the thread that does the work, not the UI thread.

WHAT IT COSTS. Thread-stop latency per call, not per instruction: the poll interval (2ms by
default) bounds how long the target is held stopped. That is cheap for reading a value and
ruinous for anything in a hot loop.
"""
import os
import re
import subprocess
import time

from .device import Device

# The device-side binary. Built by `make pt_call`.
REMOTE_CALL = "/data/local/tmp/pt_call"

# The instruction that parks: `b .` in AArch64.
B_ALIGNED = 0x14000000

# How long to let a call run before giving up. Generous, because a call that never returns
# is a wedged target and the caller needs its thread back, not a fast wrong answer.
CALL_TIMEOUT = 15.0


class CallError(RuntimeError):
    """The call could not be made, or the target refused it. Carries the probe's report."""


class Call:
    """Call functions in a target process. Use as a context manager.

    The context manager detaches on exit, including on an exception: leaving a thread
    stopped with a tracer attached is a wedged process rather than a failed call.
    """

    def __init__(self, device: Device = None, pid: int = None, tid: int = None,
                 remote: str = REMOTE_CALL, serial: str = None):
        self.device = device or Device(serial=serial)
        self.pid = pid
        self.tid = tid
        self.remote = remote
        self.gadget = None
        self._pushed = False

    # ---------------------------------------------------------------- transport

    def sh(self, cmd: str, timeout: int = 60) -> str:
        return self.device.sh(cmd, timeout=timeout)

    def _push(self):
        if self._pushed:
            return
        local = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), os.path.basename(self.remote))
        if not os.path.exists(local):
            raise CallError(
                f"{os.path.basename(self.remote)} not built. Run `make pt_call` in "
                f"{os.path.dirname(local)} -- a probe that is not rebuilt runs the OLD "
                "binary, and here the answer is a single number that a stale build would "
                "keep returning.")
        subprocess.run(self.device._adb + ["push", local, self.remote],
                       check=True, capture_output=True)
        self.sh(f"chmod 755 {self.remote}")
        self._pushed = True

    # ---------------------------------------------------------------- the gadget

    def gadget_in(self, process_name: str = None, region: tuple = None,
                  limit_mb: int = 80, max_scan_mb: int = 96) -> int:
        """Find a branch-to-self inside the target and remember it. Returns the address.

        Scans the target's executable mappings for an ALIGNED `b .` and verifies the word
        by reading it back.

        BOUND IT, or it scans ~400MB and takes minutes. Two ways, and the second is the one
        that works on a packed game:

          * `process_name` -- a substring of the mapping's file name.
          * `region=(lo, hi)` -- an explicit address range. **Needed for an unpacked
            image**, which appears in /proc/pid/maps as `(deleted)` with no name at all, so
            there is nothing for process_name to match. The caller knows the base; this is
            that knowledge being used.

        Chunks at 1MB, not 4KB. Measured here: a 4KB read costs 0.22s and a 1MB read costs
        0.39s, so the round trip dominates and small chunks multiply the cost by ~250x.
        That is `Memory.read_region`'s lesson, applied.

        Refuses when nothing is found. There is no fallback address: a gadget in the wrong
        address space is a jump into unmapped memory, and this method exists so that
        failure is a named refusal rather than a crash in the target.
        """
        import struct
        if self.pid is None:
            raise CallError("no pid: construct Call with pid=<target> before scanning")

        if region is not None:
            spans = [("region", int(region[0]), int(region[1]))]
        else:
            maps = self.sh(f"grep -E 'r-x' /proc/{self.pid}/maps 2>/dev/null")
            spans = []
            for line in maps.splitlines():
                parts = line.split()
                if len(parts) < 2:
                    continue
                # Executable is RE-CHECKED here rather than trusted to the grep above. The
                # grep is an optimisation -- it keeps a 400MB maps read off the wire -- and
                # relying on it means a maps string from any other source (a fixture, a
                # capture, a different device's output) has its permissions silently
                # ignored. A gadget in a readable-but-not-executable mapping is a jump into
                # memory the kernel will refuse to run, so this is a correctness check, not
                # a repeat of the grep.
                if len(parts[1]) < 3 or parts[1][2] != "x":
                    continue
                if process_name and process_name not in parts[-1]:
                    continue
                try:
                    lo_hex, hi_hex = parts[0].split("-")
                    spans.append((parts[-1], int(lo_hex, 16), int(hi_hex, 16)))
                except ValueError:
                    continue
            if not spans:
                raise CallError(
                    f"/proc/{self.pid}/maps has no executable mapping"
                    f"{' matching ' + process_name if process_name else ''}, so there is "
                    "nothing to scan. That is a different fact from 'no gadget in it': "
                    "either the process is gone, or its executable mappings are not in "
                    "the listing at all.")

        scanned = 0
        skipped = []
        for name, lo, hi in spans:
            size = hi - lo
            if size > limit_mb * 1024 * 1024:
                skipped.append((name, size))
                continue
            if scanned >= max_scan_mb * 1024 * 1024:
                break
            off = lo
            CHUNK = 1 << 20
            while off < hi - 4 and scanned < max_scan_mb * 1024 * 1024:
                want = min(CHUNK, hi - off)
                chunk = self.device.read_mem(self.pid, off, want)
                if not chunk:
                    off += want
                    continue
                scanned += len(chunk)
                # Search the raw bytes, THEN check alignment. Deliberate: the failure this
                # guards against is an UNALIGNED match, so the test is applied to a
                # candidate rather than assumed by stepping 4 at a time from a base that
                # might itself be unaligned.
                pat = struct.pack("<I", B_ALIGNED)
                start = 0
                while True:
                    i = chunk.find(pat, start)
                    if i < 0:
                        break
                    start = i + 1
                    addr = off + i
                    if addr % 4:
                        continue
                    self.gadget = addr
                    return addr
                off += len(chunk)

        raise CallError(
            f"no aligned `b .` gadget found in {self.pid}"
            f"{' region' if region else ''}"
            f"{' mapping ' + process_name if process_name else ''} after scanning "
            f"{scanned / 1024 / 1024:.1f} MB."
            + (f" Skipped {len(skipped)} mapping(s) over the {limit_mb}MB size limit: "
               + ", ".join(f"{n.split('/')[-1]} ({s // 1024 // 1024}MB)" for n, s in skipped[:4])
               if skipped else "")
            + " Pass region=(lo, hi) for an unpacked image -- it shows in maps as "
              "(deleted) with no name to match on.")

    # ---------------------------------------------------------------- the call

    def call(self, func: int, args=(), fp: bool = False, timeout: float = CALL_TIMEOUT,
             return_float: bool = False) -> int | float:
        """Call `func` with `args` and return what it puts in x0 (or d0).

        `args` is at most 8 values. With `fp=True` the first two are passed as doubles in
        d0/d1, which is where AAPCS puts a float argument -- an x-register would deliver
        the bit pattern as an integer and the callee would read garbage.

        Raises CallError on any failure. It never returns a plausible default: a call that
        did not land has no result, and 0 is a result.
        """
        if self.pid is None:
            raise CallError("no pid")
        if self.gadget is None:
            raise CallError("no gadget: call gadget_in() first. x30 must point into the "
                            "target, and there is no safe default.")
        if len(args) > 8:
            raise CallError(f"{len(args)} arguments: only x0..x7 can carry a value, so at "
                            "most 8 are supported")
        self._push()

        argv = [f"{self.remote}", str(self.tid or self.pid), "--gadget", hex(self.gadget),
                "--func", hex(func), "--timeout", str(timeout)]
        if args:
            argv += ["--args", ",".join(str(a) for a in args)]
        if fp:
            argv += ["--fp"]

        # One root shell, per devenv.sh's lesson: `su -c` over adb cannot authenticate
        # without the key on stdin, and splitting this across adb calls loses the race.
        out = self.sh(" ".join(argv), timeout=int(timeout) + 20)
        m = re.search(r"RETURN  x0=(0x[0-9a-f]+)", out)
        if not m:
            raise CallError(
                "the call did not report a return value. The probe's own output follows, "
                "and it names the stage that failed:\n" + out.strip()[-1200:])
        if return_float or fp:
            mf = re.search(r"RETURN  d0=([0-9.eE+-]+)", out)
            if not mf:
                raise CallError("asked for a float result but the probe reported no d0:\n"
                                + out.strip()[-1200:])
            return float(mf.group(1))
        return int(m.group(1), 16)

    # ---------------------------------------------------------------- lifetime

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        # Nothing to unwind: pt_call attaches and detaches within one invocation, so a
        # failure inside it leaves the target running untraced. Saying so here rather than
        # leaving __exit__ empty, because an empty one reads as "we might be attached" and
        # the next person adds a detach that detaches somebody else's tracer.
        return False
