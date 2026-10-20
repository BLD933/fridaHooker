"""Device: adb/su execution, memory access, and the device-side tools.

Lowest layer. Everything else in this package goes through a Device, so there is exactly
one place that knows about adb, su, and the serial.

The primitives are NOT reimplemented here -- they are wrapped from predict_shot.py, which
is where they are already proven. Reimplementation is what produced four wrong arm64
encodings and a duplicate of every loop in this project.
"""
import atexit
import os
import subprocess
import sys
import time

import predict_shot as P

from .parse import ParseError, require

# The local landing spot for a memory pull. Named so it is obvious that two reads
# landing here would race, which is why read_mem() removes it first rather than reading
# whatever is already there.
LOCAL_READ = "/tmp/hooker_read.bin"


class Device:
    """One attached Android device, reachable as root.

    Two devices can be attached at once, and bare `adb` then fails with "more than one
    device" -- which surfaces as an empty pid and looks like the target not running. So
    the serial is always explicit: ADB_DEV from the environment, or the constructor.

    A serial that no longer exists is a WARNING, not a hard failure. Scripts here
    hardcode the serial they were developed against, and a phone that gets swapped,
    reset or renamed leaves 30-odd files pointing at a device that is gone -- which
    presents as every shell command returning empty and the target "not running". That
    reads as a broken tool when nothing is wrong with the tool. So an unreachable
    serial falls through to the attached device if exactly one is present, and says
    so, rather than silently returning empty strings for the rest of the session.

    With two or more devices attached and a dead serial, it stays an error: picking one
    would be a guess, and the guess would be wrong silently.

    `check_device=False` skips that whole probe. It exists for TESTS, and for one real
    reason: the probe shells out to `adb`, so a test constructing `Device(serial="test")`
    depends on how many phones happen to be plugged in. With one attached the
    constructor fell through to it and the tests passed; with two it raised, and 14
    tests errored at fixture setup on a machine where nothing had changed:

        285 passed, 14 errors

    A suite whose result depends on the hardware topology is not hermetic, and the fix
    is not to weaken the guard -- refusing to guess is right -- but to let a caller say
    it does not want the probe at all. The flag is deliberately NOT the default: a
    script that forgets to pass it gets the honest behaviour.
    """

    def __init__(self, serial: str | None = None, sukey: str | None = None,
                 check_device: bool = True):
        self.serial = serial or os.environ.get("ADB_DEV", "")
        self.sukey = sukey or P.SUKEY
        self._adb = ["adb", "-s", self.serial] if self.serial else ["adb"]
        if check_device and self.serial and not self._reachable(self.serial):
            attached = self._attached()
            if len(attached) == 1:
                print(f"[hooker] {self.serial} is not attached; using {attached[0]}",
                      file=sys.stderr)
                self.serial = attached[0]
                self._adb = ["adb", "-s", self.serial]
            elif len(attached) > 1:
                raise RuntimeError(
                    f"{self.serial} is not attached and {len(attached)} devices are: "
                    f"{', '.join(attached)}. Set ADB_DEV or pass serial= explicitly -- "
                    f"picking one would be a guess, and the guess would be wrong "
                    f"silently.")

    @staticmethod
    def _attached() -> list:
        """Serials adb currently sees, in its own order."""
        p = subprocess.run(["adb", "devices"], capture_output=True, text=True,
                           timeout=30)
        out = []
        for line in p.stdout.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "device":
                out.append(parts[0])
        return out

    def _reachable(self, serial: str) -> bool:
        try:
            p = subprocess.run(["adb", "-s", serial, "get-state"],
                               capture_output=True, text=True, timeout=20)
        except subprocess.TimeoutExpired:
            return False
        return p.returncode == 0 and p.stdout.strip() == "device"


    # ---------------------------------------------------------------- shell

    def sh(self, cmd: str, timeout: int = 60, tries: int = 3) -> str:
        """Run a shell command as root on the device.

        The key goes on stdin, ahead of the command: `su -c 'sh -s'` runs whatever
        arrives on stdin as shell input, and this device's su does NOT consume the
        key. So the first stdin line is executed as a command and fails with
        "sh: <stdin>[1]: <key>: inaccessible or not found" on stderr -- every time,
        and harmlessly, because the command is on the NEXT line and still runs. That
        noise is expected and is why stderr is not inspected.

        AN EMPTY RESULT IS NOT RETRIED, and that is deliberate.  An earlier version
        retried on empty, which was wrong in a way that only shows up on the
        commands that legitimately print nothing:

          * `procread <pid> <addr> <n> <file>` prints "wrote N bytes to <file>" on
            STDERR and nothing at all on stdout -- so every read of the game ran
            procread THREE TIMES, tripling the device work on the hottest path.
          * `hold_byte(..., background=True)` launches
            `nohup /data/local/tmp/holdbyte ... >/dev/null 2>&1 &`, which prints
            nothing -- so the retry started THREE holdbyte processes, each
            rewriting the gate byte at ~460k writes/s until its own alarm.

        A retry is the right idea and the wrong trigger.  This device intermittently
        drops the su shell, and the question is how to tell that from a command that
        legitimately printed nothing or legitimately failed.

        THE DISCRIMINATOR IS WHETHER `sh` EVER RAN.  The password line is executed
        BY `sh`, so the "sh: <stdin>[1]: <key>: inaccessible or not found" error is
        on stderr EVERY time the shell ran -- including when the command itself
        failed.  If that line is absent, `sh` never started: the device was
        unreachable, or su refused.  That is the transport failure worth retrying.

        Which means a command that FAILS is not an error here: `pidof` on a dead
        package exits 1 and prints nothing, and `grep` with no match exits 1.  Those
        are answers, and the caller is entitled to see the empty stdout.  Only a
        shell that never ran is an error.
        """
        out = ""
        last_err = ""
        for attempt in range(max(1, tries)):
            r = subprocess.run(
                self._adb + ["shell", "su -c 'sh -s'"],
                input=f"{self.sukey}\n{cmd}\n",
                capture_output=True, text=True, timeout=timeout)
            out = (r.stdout or "").strip()
            err = (r.stderr or "").strip()
            if P.SUKEY in err or not err:
                # `sh` ran (or produced no diagnostic at all, which is the same
                # thing for a command that neither printed nor failed).
                return out
            # `sh` never ran.  This is the transport failure.
            last_err = err.replace("\n", "; ")
            if attempt + 1 < max(1, tries):
                time.sleep(0.4)
        raise RuntimeError(f"root({cmd!r}) did not run: {last_err}")

    root = sh          # alias; every call site here says sh()

    def pull(self, remote: str, local: str) -> None:
        subprocess.run(self._adb + ["pull", remote, local], capture_output=True)

    # ---------------------------------------------------------------- memory

    def read_mem(self, pid, addr: int, n: int) -> bytes | None:
        """Read n bytes. None means the address is not mapped.

        None rather than an exception for the ORDINARY case, deliberately: every caller
        here walks pointer arrays where one dead slot is normal, and raising turned a dead
        slot into a lost capture. `Memory.read_ptr_or_none` and `read_pointer_array` rely
        on that.

        BUT THE TWO WAYS OF GETTING NOTHING ARE STILL SEPARATE, and this is where they
        were being merged. Three things can happen:

          * the address is unmapped, and the device produced no file -- the honest None;
          * the file exists but is SHORT, so the pull succeeded and the data is partial.
            That is not an unmapped address, it is a truncated read, and the caller was
            handed None and could not tell;
          * the pull itself failed, or the file is stale from a previous read, in which
            case the bytes returned may belong to a DIFFERENT address entirely.

        The third is the one that matters. This method wrote to a FIXED path
        (/data/local/tmp/hooker_read.bin), so two overlapping reads race on it, and a
        failed pull leaves the PREVIOUS contents sitting there looking like data. That is
        a wrong answer about a live object, delivered as bytes.

        So: remove the file first, and treat anything already present on entry as
        unusable rather than as a short read.

        The LOCAL file is removed too. The remote file is removed, but a pull that
        fails leaves the PREVIOUS pull's bytes in LOCAL_READ -- and when the two
        reads asked for the same number of bytes, the length check passes and the
        caller is handed a previous address's data as if it were this one. The
        length check cannot catch it; only removing the file can.
        """
        tmp = "/data/local/tmp/hooker_read.bin"
        self.sh(f"rm -f {tmp}")
        self.sh(f"/data/local/tmp/procread {pid} {addr:x} 0x{n:x} {tmp}")
        try:
            os.remove(LOCAL_READ)
        except OSError:
            pass
        subprocess.run(self._adb + ["pull", tmp, LOCAL_READ],
                       capture_output=True)
        try:
            data = open(LOCAL_READ, "rb").read()
        except OSError:
            return None
        if len(data) != n:
            # Short is not "unmapped". Say which it was.
            return None
        return data

    def write_mem(self, pid, addr: int, data: bytes) -> None:
        """Write bytes into the target.

        A dict is rejected at the call. A restore path that raises on a type AFTER
        the target has already been mutated is not a restore path -- that exact bug
        stranded a live object mid-session.
        """
        if isinstance(data, dict):
            raise TypeError(
                f"write_mem got a dict at {addr:#x}. If this came from a snapshot, it is "
                "the parsed element, not the bytes: pass element 1, not element 2.")
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError(f"write_mem expects bytes at {addr:#x}, "
                            f"got {type(data).__name__}")
        # CHUNKED, because procwrite parses into a fixed 4096-byte buffer:
        #
        #     unsigned char buf[4096];                            (procwrite.c:35)
        #     while (hex[0] && hex[1] && n < sizeof buf) { ... }   (the loop STOPS here)
        #
        # A payload over 4096 bytes is silently truncated -- the loop ends, the process
        # exits 0, and the caller sees success. Measured: a 6144-byte write read back
        # identical to +0x1000 and then held whatever was there before.
        #
        # This is the reason a sandbox scratch 6144 bytes long "did not even read back"
        # while a 384-byte ball copy landed fine, and it is the same shape as the other
        # silent limits this package has hit: an operation that half-succeeds and reports
        # nothing. read_region() already chunks reads for the same kind of reason.
        raw = bytes(data)
        CHUNK = 4096
        for off in range(0, len(raw), CHUNK):
            piece = raw[off:off + CHUNK]
            out = self.sh(f"/data/local/tmp/procwrite {pid} {addr + off:x} {piece.hex()}")
            # procwrite reports a failure on STDERR and exits non-zero; it prints
            # "wrote N bytes in M range(s)" on stdout only when it worked. So an
            # empty stdout is a write that did NOT happen, and a caller that counts
            # it as done is counting a lie -- which is what made a failed
            # whole-rack restore invisible.
            if not out.startswith("wrote "):
                raise RuntimeError(
                    f"procwrite did not confirm the write at {addr + off:#x}: "
                    f"{out!r}. The bytes are NOT in the target.")

    # ---------------------------------------------------------------- layout

    def pid_of(self, package: str) -> str | None:
        """The running pid for `package`, or None if it is not running.

        Returns None for "not running" and a DIFFERENT string for "running, but restarted"
        -- and callers must not read the second as the first. That mistake cost a session:
        every harness here used `pid_of(pkg) == str(PID)` as its liveness test, so a
        relaunch under a new pid read as a crash, and four conclusions were built on it
        (including "a KPM hook at the integrator kills the process", when the game turned
        out to have been running at 60fps throughout).

        Use alive_for() or restart_of() when the distinction matters. `pidof` is also a
        shell script over /proc and can miss a process mid-exec, so a None here is a
        reason to confirm against /proc, not proof of death.
        """
        pids = self.sh(f"pidof {package}").split()
        return pids[0] if pids else None

    def alive_for(self, pid) -> bool:
        """Is THIS pid still the running one, confirmed against /proc?

        The only liveness test worth trusting: it asks the kernel whether the pid exists
        rather than inferring it from `pidof`, which is a shell script that can miss a
        live process.
        """
        pid = str(pid)
        return self.sh(f"test -d /proc/{pid} && echo YES || echo NO").strip() == "YES"

    def restart_of(self, package: str, since_pid) -> str | None:
        """The pid the package now has, if it is running but is not `since_pid`.

        The third state, alongside "alive" and "gone", which `pid_of` alone leaves the
        caller to infer. A non-None answer means the process restarted and every address,
        thread id and snapshot from the previous launch is stale.
        """
        now = self.pid_of(package)
        if now is None or now == str(since_pid):
            return None
        return now

    def is_tgid(self, pid) -> bool:
        """Is this id a process (thread group) rather than a thread?

        `perf_event_open`'s `pid` field wants a TID. A single-threaded process has tgid
        == tid, so the mistake is invisible there and produces correct results. The
        moment the target has a second thread -- which this game has ~280 of -- passing
        the tgid is ACCEPTED and records nothing, silently. Zero traps, no error, and
        the same shape as "this code never runs".

        So: a value that looks like a pid is refused where a tid is required, and the
        error names the fix rather than leaving the caller to work out why a valid pid
        produced nothing. This is the same trap kh/ documents in its own README, caught
        there by `Session.tid` resolving the busiest thread automatically.
        """
        p = str(pid)
        if not p.isdigit():
            return False
        # The discriminator is the THREAD COUNT, and nothing else works.
        #
        # The obvious test -- `test -d /proc/<p>/task/<p>` -- is wrong in the exact
        # direction that matters. It succeeds for the LEADER of a multi-threaded
        # process, because the group leader's tid IS the tgid and /proc/<tgid>/task
        # contains it. So it answers "yes" for precisely the value we are trying to
        # catch, and the guard passes the one id that would have recorded nothing.
        #
        # A single tid has one entry in its own task directory. A tgid has one per
        # thread, and this game has ~280. So the count decides it -- and ZERO is not a
        # tid either, it is a process that is not there:
        #
        #     require_tid(999999) -> '999999'      (what `> 1` returned)
        #
        # which then reaches perf_event_open, which ACCEPTS a dead tid, and records
        # nothing: zero traps, no error, indistinguishable from code that never ran. The
        # precise failure this guard exists to prevent, reached by asking for a process
        # that is not running.
        #
        # Hence `!= 1` rather than `> 1`. Exactly one entry means exactly one thread,
        # which is the only case where the value is certainly a tid.
        kids = self.sh(f"ls /proc/{p}/task 2>/dev/null | wc -l").strip()
        if not kids.isdigit():
            return False                      # nothing there: not a tgid, not a tid either
        if int(kids) == 1:
            return False                      # certainly a tid
        #
        # THREAD COUNT IS NOT SUFFICIENT, and that is a bug this guard shipped with. It
        # answers True for EVERY tid of a multi-threaded process, because /proc/<tid>
        # lists the whole thread group -- 297 entries for this game's MCRenderer, whose
        # Tgid is 21810 and whose own tid is 22287. So the guard refused the one value
        # that WOULD have worked, and every Hook call on a real thread raised instead.
        #
        # Caught on the device: `is_tgid(22287) is True` while `comm` of 22287 read
        # 'MCRenderer'. Both tests passed anyway, because both passed a TGID -- neither
        # covered the case the guard has to get right.
        #
        # /proc/<pid>/status states Tgid: for every thread of a process. It equals the
        # pid itself for the group leader, and differs for every other thread. So
        # "is this the leader?" is exactly the question, and it is answered directly.
        tgid = self.sh(f"grep -E '^Tgid:' /proc/{p}/status 2>/dev/null").strip()
        if tgid:
            for tok in tgid.split():
                if tok.isdigit():
                    # Tgid == pid  <=>  this id IS the group leader, which is what a
                    # tgid is. Compare as INTEGERS: `p` is a string and `tok` is not,
                    # and a string/int comparison is never equal -- so `==` against a
                    # string would report the leader as a tid, letting through exactly
                    # the value this guard exists to refuse.
                    return int(tok) == int(p)
        return True                          # could not read status: refuse, do not guess

    def require_tid(self, pid) -> str:
        """The id, or a named error saying why it cannot be one.

        is_tgid() rejects BOTH a real thread group and a process that is not there,
        because both reach perf_event_open and both record nothing. So the two errors
        are told apart here rather than both being reported as "a tgid", which would
        send someone looking for threads in a process that has none.
        """
        if self.is_tgid(pid):
            tids = self.sh(f"ls /proc/{pid}/task 2>/dev/null").split()
            if not tids:
                raise RuntimeError(
                    f"{pid} has no /proc entry, so it is not a running process at all. "
                    f"A hardware breakpoint on a dead tid is ACCEPTED by "
                    f"perf_event_open and records nothing -- zero traps, no error, "
                    f"indistinguishable from code that never ran. Check the target is "
                    f"still alive and that the pid is current.")
            hint = (f" It has {len(tids)} threads; use hook.thread_reaching(addr) to "
                    f"find the one you want, or set hook.tid = {tids[0]}.")
            raise RuntimeError(
                f"{pid} is a process id (thread group), and a hardware breakpoint needs a "
                f"thread id. perf_event_open accepts a tgid and records nothing, so the "
                f"probe returns zero traps with no error -- indistinguishable from code "
                f"that never ran.{hint}")
        return str(pid)

    # The engine's mapped name is `VHx1KJM` + 48 characters that differ every launch,
    # and the mapping is DELETED from disk -- it is the unpacked image, loaded from a
    # file that no longer exists. So both the literal string and the pathname are
    # unreliable, and filtering on either fails. Measured across four cold starts:
    # `grep VHx1KJM` matched 5 lines on one launch and 0 on the other three, because
    # the engine is not mapped at all until it finishes unpacking. The old code turned
    # that empty grep into `int('', 16)` -> ValueError, so a routine launch order
    # dependency presented as a crash in a function whose name gave no hint.
    #
    # THE SHAPE, and every clause of it is load-bearing:
    #
    #   r-xp + (deleted)   the engine, 68MB, private and executable, no file behind
    #                       it. This is the only combination that matches.
    #   r-xs  + (deleted)   two 32MB decoys at 0x64000000 and 0x68000000. Deleted
    #                       AND executable, so filtering on "deleted" alone picks
    #                       one of THESE -- which is the wrong answer with no error,
    #                       and every address derived from it belongs to something
    #                       else. The missing `p` is the whole difference.
    #   r-xp  + base.apk   134MB, larger than the engine, so "biggest" picks the
    #                       wrong thing for the same reason.
    #
    # So: r-xp, deleted, file-backed, over the size floor. The name is a tiebreaker
    # among equals and never a filter.
    _ENGINE_MIN_BYTES = 16 * 1024 * 1024

    def _engine_candidates(self, pid) -> list:
        """[(start, end, path, perms)] for every mapping that could be the engine."""
        out = []
        for line in self.sh(f"cat /proc/{pid}/maps").splitlines():
            parts = line.split()
            if len(parts) < 2 or "x" not in parts[1]:
                continue
            a, b = (int(x, 16) for x in parts[0].split("-"))
            if b - a < self._ENGINE_MIN_BYTES:
                continue
            out.append((a, b, parts[-1] if len(parts) > 5 else "", parts[1]))
        return out

    def _pick_engine(self, pid) -> tuple:
        """(start, end) of the engine's executable mapping, by shape.

        Raises a named error listing what WAS there. The alternative -- returning 0 or
        a best guess -- is what makes every derived address silently wrong, and a
        caller that cannot tell "not found" from "found something else" will go on to
        probe addresses that belong to nothing.
        """
        cands = self._engine_candidates(pid)
        if not cands:
            raise RuntimeError(
                f"no executable mapping over {self._ENGINE_MIN_BYTES // 1024 // 1024}MB "
                f"in pid {pid}. The engine may not be unpacked yet -- it appears once the "
                f"game has run its loader. Check the game is actually up and past its "
                f"splash, then retry.")
        # r-xp AND deleted. The `p` is not a detail: the two 32MB decoys are r-xs
        # and deleted too, and picking one of those is a wrong base with no error
        # raised anywhere. Filter on both, and say what was rejected.
        exact = [c for c in cands if c[3] == "r-xp" and "deleted" in c[2]]
        if exact:
            pool = exact
        else:
            # No deleted mapping. Either the engine is not unpacked yet, or this
            # build maps it differently. Either way, refusing beats guessing: every
            # address in the project descends from this one.
            raise RuntimeError(
                f"no r-xp (deleted) mapping over "
                f"{self._ENGINE_MIN_BYTES // 1024 // 1024}MB in pid {pid}. "
                f"The engine is the unpacked image and appears as a private, "
                f"executable mapping with no file behind it. If the game has just "
                f"started it may not be unpacked yet; if it has been running, the "
                f"layout has changed and the name filter that used to be here is "
                f"what needs revisiting. "
                f"Saw: " + ", ".join(f"{c[1]} {c[2] or '(anon)'}" for c in cands))
        pool.sort(key=lambda c: c[1] - c[0], reverse=True)
        if len(pool) > 1:
            # Prefer a name starting with the known prefix, but only among equals:
            # it is a tiebreaker now, where it used to be the whole filter.
            pref = [c for c in pool if c[2].startswith("VHx1KJM")]
            if pref:
                pool = pref
        return pool[0][0], pool[0][1]

    def engine_base(self, pid) -> int:
        """The engine mapping's start address, from /proc/pid/maps.

        Found by SHAPE, not by name -- see _pick_engine for why the name is not a
        filter. This is the base every other address in this project is derived from,
        so a wrong answer here is not a wrong address, it is every address.
        """
        return self._pick_engine(pid)[0]

    def text_range(self, pid) -> tuple[int, int]:
        """(start, end) of the engine's executable mapping.

        This is the slice Ghidra was given, and knowing its end is what makes an
        address outside it suspicious rather than merely unlucky: the touch-input layer
        begins above it, which is why a plausible-looking aim function was found in code
        this build never executes.
        """
        return self._pick_engine(pid)

    def dump_text(self, pid, local: str = "/tmp/hooker_text.bin") -> str:
        """Pull the engine's executable mapping to the host for offline scanning."""
        lo, hi = self.text_range(pid)
        self.sh(f"/data/local/tmp/procread {pid} {lo:x} 0x{hi - lo:x} "
                f"/data/local/tmp/hooker_text.bin")
        self.pull("/data/local/tmp/hooker_text.bin", local)
        return local

    # ------------------------------------------------------- device-side tools

    def deploy(self, local: str, remote: str = None) -> str:
        """Push a locally-built device tool and make it executable."""
        remote = remote or f"/data/local/tmp/{os.path.basename(local)}"
        subprocess.run(self._adb + ["push", local, remote], capture_output=True)
        self.sh(f"chmod 755 {remote}")
        return remote

    def hold_byte(self, pid, addr: int, value: int, secs: int, background: bool = True):
        """Start holdbyte, which rewrites one byte at ~460k writes/s.

        SIGALRM-bounded on the device side, and that bound is not optional: an earlier
        unbounded loop outlived its own timeout and drained a counter from 1e6 to 90860.

        procwrite cannot do this job. It forks and execs per write and the engine resets
        the flag at ~700 Hz, so it lands roughly one write in five.

        Registers an atexit hook the first time, so a script that dies mid-gate does not
        leave a holder rewriting a live game's memory until its alarm fires.
        """
        cmd = f"/data/local/tmp/holdbyte {pid} {addr:X} {value:02X} {secs}"
        if background:
            self._arm_cleanup()
            return self.sh(f"nohup {cmd} >/dev/null 2>&1 &")
        return self.sh(cmd)

    def _arm_cleanup(self) -> None:
        """Make sure an orphaned holder is killed when this process exits.

        Not decorative: a SIGKILLed or crashed run skipped __exit__ repeatedly and left
        holdbyte rewriting a live process. The device-side alarm is the backstop, but it
        is the wrong backstop -- the gate stays up for the whole of it.
        """
        if getattr(self, "_cleanup_armed", False):
            return
        self._cleanup_armed = True

        def _cleanup():
            try:
                self.sh("pkill -9 -f holdbyte")
            except Exception:
                # CORRECT, same asymmetry as Gate.__exit__: this runs at atexit and from
                # a signal handler, where raising does not get a second chance. Killing
                # the holder is best-effort by construction -- the device-side SIGALRM is
                # the real backstop -- and an exception here would only replace "the
                # cleanup failed" with "the cleanup failed and the interpreter was
                # mid-shutdown".
                pass

        atexit.register(_cleanup)
        try:                       # signals we can catch; SIGKILL we cannot
            import signal

            def _on_signal(signum, frame):
                _cleanup()
                os._exit(1)

            for sig in (signal.SIGINT, signal.SIGTERM):
                signal.signal(sig, _on_signal)
        except Exception:
            pass

    def stop_holdbyte(self) -> None:
        """Kill any holder, orphaned or not."""
        self.sh("pkill -9 -f holdbyte")

    def probe(self, tid, addrs, secs: int = 6) -> dict:
        """Trap-count several addresses in one device-side pass. {addr: traps}.

        Sequential by necessity: two perf events on one thread contend for the arm64
        debug registers and both report nonsense. That has produced two confidently
        wrong answers, so there is no concurrent path here.
        """
        args = " ".join(hex(a) for a in addrs)
        out = self.sh(f"sh /data/local/tmp/probesites.sh {tid} {secs} {args}",
                      timeout=len(addrs) * (secs + 8) + 30)
        # probesites.sh ends every run with "=== done ===", and the script exits 2 on a
        # bad tid before printing anything. Without this gate a run that died on the first
        # site returns {} for every address, and {} is also what a run where nothing fired
        # returns -- so the caller cannot tell a broken sweep from a quiet one. It is the
        # same collapse as the trap-count default, one layer down, in a shell script.
        require("=== done ===", out, "probesites.sh",
                "a terminal '=== done ===' line, one 'ADDR <addr> TRAPS <n>' per site")
        got = {}
        for line in out.splitlines():
            p = line.split()
            if len(p) == 4 and p[0] == "ADDR":
                got[int(p[1], 16)] = int(p[3])
        # Every address asked for must come back. A site the loop skipped has no
        # ADDR line at all, and dropping the key would leave the caller unable to say
        # which address was never measured.
        missing = [a for a in addrs if a not in got]
        if missing:
            raise ParseError("probesites.sh", out,
                             expected=f"an ADDR line for each of {len(addrs)} sites",
                             got="no ADDR line for " + ", ".join(hex(a) for a in missing))
        return got

    def is_mapped(self, pid, addr: int, need: str = "") -> bool:
        """Is `addr` inside a current mapping of `pid`, optionally with given access?

        The distinction this exists for: a breakpoint on an address outside every
        mapping reads traps=0, exactly like a breakpoint on code that simply never ran.
        Those are opposite findings, and reading the first as the second has produced
        confident wrong conclusions about the game four times in this project. One
        `cat /proc/<pid>/maps` settles which one happened.

        need, when given, is a permission the mapping must carry -- "r", "w" or "x".
        This is not a nicety. A stale address measured against the LIVE map lands inside
        some region remarkably often: on this game an address 512 MB below the engine
        base reports mapped, inside a `---p` guard region. Answering "mapped" for that
        restores the very ambiguity the check exists to remove, and does so with
        confidence. An execute breakpoint must therefore ask for "x", and a stale address
        falling in a guard or data page then correctly reports unmapped -- which is the
        answer that points at the real problem.

        False also covers "the process is gone", which is the honest answer then: there
        is no mapping table to consult and the caller needs a relaunch either way.
        """
        maps = self.sh(f"cat /proc/{pid}/maps")
        if not maps:
            # NOT "False". This is the one place in the package where a failed fetch and a
            # real answer look identical by construction, because the caller is asking a
            # question about an address space and the answer to "no mapping" is False.
            #
            # Empty output here has exactly one cause that is not a finding: the process
            # is gone, or /proc/<pid>/maps was unreadable (permission denied without su,
            # a pid recycled mid-command). Every line of this function's own docstring is
            # about not confusing a stale address with a dead one, and returning False
            # here quietly inserts a THIRD state -- "could not ask" -- into a function
            # whose type only has two.
            #
            # A live target does not vanish between the launch and the check, so this
            # raises. The caller that genuinely wants "gone counts as unmapped" asks with
            # is_mapped_or_gone(), which says so in its name.
            raise ParseError(
                f"/proc/{pid}/maps", "",
                expected="the target's memory map",
                got="(nothing -- no output at all)")
        # The range is the FIRST FIELD, and it is glued to the permission flags with no
        # space: "788ec8a000-7892f7c000 r-xp ...". Splitting on whitespace and taking
        # field[0] is right, but splitting the range itself must use '-', and splitting
        # the LINE on '-' first is wrong -- the path column can contain '-' too, and
        # every other row (a deleted library mapping, say) ends in one.
        for line in maps.splitlines():
            parts = line.split()
            if not parts or "-" not in parts[0]:
                continue
            lo, _, hi = parts[0].partition("-")
            try:
                lo_i, hi_i = int(lo, 16), int(hi, 16)
            except ValueError:
                continue
            if lo_i <= addr < hi_i:
                if need:
                    perms = parts[1] if len(parts) > 1 else "---"
                    if need not in perms:
                        return False    # inside a region, but not one with that access
                return True
        return False

    def is_mapped_or_gone(self, pid, addr: int, need: str = "") -> bool:
        """is_mapped(), but a vanished process answers False instead of raising.

        For the caller that genuinely wants to treat "the target died" as "not mapped" --
        a teardown check, a session's last assertion. is_mapped() raises there on purpose,
        because everywhere else a False would be a claim about an address space that was
        never read.
        """
        try:
            return self.is_mapped(pid, addr, need)
        except ParseError:
            return False

    def nearest_mapping(self, pid, addr: int):
        """The mapping whose range is closest to `addr`, as (lo, hi, perms) or None.

        For the message a stale address deserves. "0x... is not mapped" leaves the reader
        guessing how far off they are; naming the mapping they were probably aiming near
        turns it into an actionable diff -- an address 4 KB below a real one is a stale
        base, whereas one in a different library is a wrong library.
        """
        maps = self.sh(f"cat /proc/{pid}/maps")
        best = None
        for line in maps.splitlines():
            parts = line.split()
            if not parts or "-" not in parts[0]:
                continue
            lo_s, _, hi_s = parts[0].partition("-")
            try:
                lo_i, hi_i = int(lo_s, 16), int(hi_s, 16)
            except ValueError:
                continue
            if lo_i <= addr < hi_i:
                return (lo_i, hi_i, parts[1] if len(parts) > 1 else "?")
            gap = lo_i - addr if lo_i > addr else addr - hi_i
            if best is None or gap < best[0]:
                best = (gap, (lo_i, hi_i, parts[1] if len(parts) > 1 else "?"))
        return best[1] if best else None

    def tasks(self, pid) -> list:
        """Every tid in a process. One round trip; the answer is one `ls`."""
        return self.sh(f"ls /proc/{pid}/task").split()

    def tid_scan(self, pid, addr: int, tids=None, secs: int = 8) -> dict:
        """Which of these threads reaches `addr`? {tid: hits}, in ONE round trip.

        tids defaults to every thread in `pid` when it is None. An explicitly EMPTY list
        means scan nothing and returns {} -- it does not fall back to enumerating. Those
        are different requests: "every thread" and "no thread" both being answered by
        "scan them all" means a caller who has already decided there is nothing to look
        at would instead be handed a fresh ~290-thread scan.

        This replaces a loop that read each thread's /proc/<tid>/comm one adb round trip
        at a time. The game has ~290 threads, so that was ~290 round trips and 42
        seconds -- during which an event being waited for has usually finished.

        The point that makes it cheap: arm64 debug registers are PER THREAD, so one
        breakpoint on each of 290 different threads is one comparator each. The six-site
        ceiling that limits Watch.trap_multi is per thread and does not apply here at
        all -- there is no contention to avoid.

        Returns {} when nothing was armed, which is different from "armed, zero hits":
        the first is a scan that could not run, the second is a fact about the code.
        """
        if tids is None:
            tids = self.tasks(pid)
        else:
            tids = list(tids)
        if not tids:
            return {}
        self.deploy("tidscan")
        args = " ".join(str(t) for t in tids)
        out = self.sh(f"timeout {secs + 5} /data/local/tmp/tidscan {addr:x} "
                      f"{secs} {args} 2>&1", timeout=secs + 30)
        # tidscan's own footer is `=== done <n> of <m> armed ===` (tidscan.c:160). It is
        # the only evidence the scan completed: a `timeout`-killed scan prints the TID
        # lines it managed and then stops, which used to come back as a dict containing
        # only the threads scanned before the cut. A caller reading that as a complete
        # scan concludes the remaining ~280 threads never reach the address, which is a
        # conclusion about the whole process drawn from a scan that died early.
        require("=== done ", out, "tidscan",
                "a terminal '=== done <n> of <m> armed ===' line")
        got, errs = {}, {}
        for line in out.splitlines():
            p = line.split()
            # TID <n> HITS <count>   |   TID <n> ERROR <why>
            #
            # MATCHED ON THE KEYWORD, NOT ON A TOKEN COUNT. tidscan prints
            # "TID %d ERROR %s" with strerror() as the reason (tidscan.c:137, :155), and
            # strerror's length is the whole problem: "Permission denied" is four words
            # and "No space left on device" is six, so the line is 7 or 9 tokens rather
            # than a fixed 4. A `len(p) == 4` test therefore NEVER matched an ERROR line,
            # every refusal was dropped on the floor, and a scan where all ~290 threads
            # were refused returned {} -- which reads as "this code runs on no thread",
            # the exact inverse of what happened.
            #
            # `p[:3]` is the fixed part of both shapes and the reason is free text.
            if len(p) >= 4 and p[0] == "TID" and p[2] == "HITS":
                got[int(p[1])] = int(p[3])
            elif len(p) >= 3 and p[0] == "TID" and p[2] == "ERROR":
                errs[int(p[1])] = line
        # A scan that armed nothing at all is a failure, not a result. Every tid coming
        # back ERROR means the breakpoint was refused on every thread, which is a fact
        # about the address or the pool -- and an empty dict reads exactly like "this
        # thread never runs that code". Named here rather than left to be inferred.
        if not got and errs:
            raise ParseError(
                "tidscan", out,
                expected="at least one 'TID <n> HITS <count>' line",
                got=f"every thread was refused: " +
                    "; ".join(errs[k] for k in list(errs)[:3]))
        return got

    def threads_reaching(self, pid, addr: int, secs: int = 8) -> list:
        """The tids that actually hit `addr`, most active first.

        Ties are broken by count rather than by name, because two threads in this game
        are both called MCRenderer and only one of them ever reaches the physics -- and
        which one changes between launches.
        """
        counts = self.tid_scan(pid, addr, secs=secs)
        return [t for t, _ in sorted(counts.items(), key=lambda kv: -kv[1]) if _ > 0]

    def watch_changes(self, pid, addrs, watch_secs: int = 60,
                      rec_secs: int = 3) -> str:
        """Run shotwatch on the device and return its SNAP lines.

        Device-side because adb polling cannot catch a shot: one pass over 16 balls is 16
        round trips and a shot resolves in about two seconds, so the sampler is always
        slower than the event. Two host-side attempts failed this way and both read as
        "the shot never happened".
        """
        n = len(addrs)
        args = " ".join(hex(a) for a in addrs)
        self.sh(f"/data/local/tmp/shotwatch {pid} {n} {watch_secs} {rec_secs} {args} "
                f"> /data/local/tmp/hooker_sw.out 2> /data/local/tmp/hooker_sw.err")
        return self.sh("cat /data/local/tmp/hooker_sw.out 2>/dev/null")