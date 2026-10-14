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

import predict_shot as P


class Device:
    """One attached Android device, reachable as root.

    Two devices can be attached at once, and bare `adb` then fails with "more than one
    device" -- which surfaces as an empty pid and looks like the target not running. So
    the serial is always explicit: ADB_DEV from the environment, or the constructor.
    """

    def __init__(self, serial: str | None = None, sukey: str | None = None):
        self.serial = serial or os.environ.get("ADB_DEV", "")
        self.sukey = sukey or P.SUKEY
        self._adb = ["adb", "-s", self.serial] if self.serial else ["adb"]

    # ---------------------------------------------------------------- shell

    def sh(self, cmd: str, timeout: int = 60) -> str:
        """Run a shell command as root on the device.

        `su -c CMD` with no stdin cannot authenticate over adb: su prompts, gets EOF and
        fails with "Authentication failure". The key goes on stdin, which is the whole
        reason this is a function rather than a subprocess call at each site.
        """
        return subprocess.run(
            self._adb + ["shell", "su -c 'sh -s'"],
            input=f"{self.sukey}\n{cmd}\n",
            capture_output=True, text=True, timeout=timeout).stdout.strip()

    root = sh          # alias; every call site here says sh()

    def pull(self, remote: str, local: str) -> None:
        subprocess.run(self._adb + ["pull", remote, local], capture_output=True)

    # ---------------------------------------------------------------- memory

    def read_mem(self, pid, addr: int, n: int) -> bytes | None:
        """Read n bytes. None means the address is not mapped.

        None rather than an exception, deliberately: every caller here walks pointer
        arrays where one dead slot is normal, and raising turned a dead slot into a lost
        capture.
        """
        tmp = "/data/local/tmp/hooker_read.bin"
        self.sh(f"/data/local/tmp/procread {pid} {addr:x} 0x{n:x} {tmp}")
        subprocess.run(self._adb + ["pull", tmp, "/tmp/hooker_read.bin"],
                       capture_output=True)
        try:
            data = open("/tmp/hooker_read.bin", "rb").read()
        except OSError:
            return None
        return data if len(data) == n else None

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
        self.sh(f"/data/local/tmp/procwrite {pid} {addr:x} {bytes(data).hex()}")

    # ---------------------------------------------------------------- layout

    def pid_of(self, package: str) -> str | None:
        pids = self.sh(f"pidof {package}").split()
        return pids[0] if pids else None

    def engine_base(self, pid) -> int:
        """The engine mapping's start address, from /proc/pid/maps."""
        line = self.sh(f"grep VHx1KJM /proc/{pid}/maps | head -1")
        return int(line.split("-")[0], 16)

    def text_range(self, pid) -> tuple[int, int]:
        """(start, end) of the engine's first executable mapping.

        This is the slice Ghidra was given, and knowing its end is what makes an
        address outside it suspicious rather than merely unlucky: the touch-input layer
        begins above it, which is why a plausible-looking aim function was found in code
        this build never executes.
        """
        best = None
        for line in self.sh(f"grep VHx1KJM /proc/{pid}/maps").splitlines():
            parts = line.split()
            if "r-xp" not in parts[1]:
                continue
            a, b = (int(x, 16) for x in parts[0].split("-"))
            if best is None or (b - a) > (best[1] - best[0]):
                best = (a, b)
        if best is None:
            raise RuntimeError(f"no executable engine mapping in pid {pid}")
        return best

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
        got = {}
        for line in out.splitlines():
            p = line.split()
            if len(p) == 4 and p[0] == "ADDR":
                got[int(p[1], 16)] = int(p[3])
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
            return False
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
        got = {}
        for line in out.splitlines():
            p = line.split()
            # TID <n> HITS <count>   |   TID <n> ERROR <why>
            if len(p) == 4 and p[0] == "TID" and p[2] == "HITS":
                got[int(p[1])] = int(p[3])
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