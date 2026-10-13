"""Hook: the entry point.

    hook = Hook("com.miniclip.eightballpool")
    with hook.physics_gate() as g:
        g.cue()                    # where the cue ball lives, right now

Find a function, watch it, read its registers, follow its pointers -- all composed, with
the parts that were previously duplicated eight times living in one place.
"""
import os
import subprocess

import predict_shot as P
from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs

from .device import Device
from .gate import Gate, PhysicsGate
from .memory import Memory
from .watch import Watch


class Hook:
    """One target process on one device."""

    def __init__(self, package: str, serial: str | None = None):
        self.package = package
        self.device = Device(serial)
        self.memory = Memory(self.device)
        self._watcher = Watch(self.device)
        self._pid = None
        self._base = None
        self.tid = None              # set by physics_gate, or supplied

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
                    f"{self.package} is not running on {self.device.serial or 'the default'}. "
                    "If more than one device is attached, set ADB_DEV or pass serial.")
            self._pid = p
            self._bind_memory(p)
        return self._pid

    def refresh(self) -> None:
        """Forget the cached pid and base -- call after the target restarts.

        Every address in this project is per-process, so a relaunch invalidates all of
        them. A stale pid read as "the code never runs" more than once. Memory's binding
        goes with it: the next `pid` access rebinds to the new process.
        """
        self._pid = None
        self._base = None
        self.memory.pid = None

    @property
    def base(self) -> int:
        if self._base is None:
            self._base = self.device.engine_base(self.pid)
        return self._base

    @property
    def watcher(self) -> Watch:
        return self._watcher

    # ---------------------------------------------------------- finding code

    def find_function(self, pattern, base: int | None = None) -> int:
        """Find a function by prologue bytes, scanning the engine's .text.

        Runtime and Capstone-only, so it works without Ghidra. Ghidra is better for
        call graphs and worse here for two reasons: its analysis wedges on this 70 MB
        blob, and a decode proves code exists but not that the build runs it -- five
        sites it found were dead on arrival.
        """
        want = bytes.fromhex(pattern) if isinstance(pattern, str) else bytes(pattern)
        local = self.device.dump_text(self.pid)
        data = open(local, "rb").read()
        start = self.device.text_range(self.pid)[0]
        idx = data.find(want)
        if idx < 0:
            raise LookupError(
                f"prologue {want.hex()} not found in the engine's .text. If the code is "
                "outside the first executable mapping, widen the scan -- that boundary "
                "is where the touch-input layer begins.")
        addr = start + (idx & ~3)
        if base is not None and addr < base:
            raise LookupError(f"found {addr:#x}, below the engine base {base:#x}")
        return addr

    def find_step_and_fetch(self, pid=None, base: int | None = None):
        """The physics step and its ball-array fetch."""
        return P.find_step_and_fetch(pid or self.pid, base or self.base)

    def thread_reaching(self, func_addr: int, base: int | None = None) -> str:
        """Which thread executes a function.

        Found by hit count, never by name: two threads are called MCRenderer and which
        one reaches the physics changes between launches.

        Costs about two minutes -- it probes ~280 threads. Pass `Hook.tid` when you
        already know it and skip the search; that delay twice let a real shot finish
        before a watcher was armed.
        """
        pid = self.pid
        base = base or self.base
        tid, hits = P.pick_physics_tid(pid, base, func_addr)
        if not tid:
            raise RuntimeError(
                f"no thread reaches {func_addr:#x}. Either the address is stale after a "
                "restart (call hook.refresh()) or the tid is on a thread this build "
                "does not run it on.")
        return str(tid)

    # ------------------------------------------------------------- watching

    def watch(self, func_addr: int, regs=None, secs: int = 20):
        """Watch a function, yielding register dicts. Finds the tid if unset."""
        tid = self.tid or self.thread_reaching(func_addr)
        yield from self._watcher.watch(tid, func_addr, regs, secs)

    def capture_array(self, fetch_addr: int, tid=None) -> int:
        """The ball-pointer array, from a trap at the fetch.

        x8 at the fetch is the array base and x27 is the slot index, which starts at 0
        -- so the array is 8 bytes per slot.
        """
        res = self._watcher.trap(tid or self.tid, fetch_addr, ["x8"],
                                 secs=15, n_want=1)
        arr = (res.first() or {}).get("x8")
        if not arr:
            raise RuntimeError(
                f"the fetch at {fetch_addr:#x} trapped {res.traps} times but no x8 came "
                "back. If traps is 0 the body never ran -- is the gate held?")
        return arr

    # --------------------------------------------------------------- memory

    def snapshot(self, array: int, pid=None):
        """Decode every ball out of the pointer array, validating each."""
        return P.snapshot(pid or self.pid, array)

    def ball(self, addr: int, pid=None) -> dict:
        """Parse one ball struct."""
        b = self.memory.read(pid or self.pid, addr, self.physics_ball_size)
        if b is None:
            raise RuntimeError(f"ball at {addr:#x} is unmapped")
        return P.parse_ball(b)

    physics_ball_size = P.BALL_SIZE

    # ---------------------------------------------------------------- gates

    def gate(self, addr: int, value: int = 1, secs: int = 600) -> Gate:
        """Hold any byte. For a gate whose location you already know."""
        return Gate(self, addr, value, secs)

    def physics_gate(self, secs: int = 600, tid=None) -> PhysicsGate:
        """The physics gate: hold the timestep flag and snapshot the rack."""
        return PhysicsGate(self, secs, tid)