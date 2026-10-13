"""Hook: the entry point for any target.

    hook = Hook("com.example.game")
    step = hook.find_function("fd7bbda9")

General on purpose. Nothing here knows what a ball is. The physics-specific helpers for
one target live in targets/ and are mixed in explicitly by that target's module.
"""
import os

import predict_shot as P
from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs

from .device import Device
from .gate import Gate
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
        """
        self._pid = None
        self._base = None
        self.memory.pid = None

    @property
    def base(self) -> int:
        """Start of the target's first executable mapping."""
        if self._base is None:
            self._base = self.device.engine_base(self.pid)
        return self._base

    @property
    def watcher(self) -> Watch:
        return self._watcher

    # ---------------------------------------------------------- finding code

    def find_function(self, pattern, verify: bool = True) -> int:
        """Find a function by prologue bytes, scanning the target's first .text.

        The match is VERIFIED against the decoder by default. `bytes.find` matches
        anywhere, including inside another instruction, and aligning the result with
        `& ~3` does not make it an instruction boundary -- it only makes it 4-byte
        aligned. After four hand-rolled arm64 attempts in this project produced
        confidently wrong results, a byte finder that quietly returns mid-instruction
        offsets is the same failure wearing a friendlier hat.

        With verify=True, every candidate is decoded with Capstone from a window before
        it, and only one where the pattern begins a decoded instruction is returned. That
        costs one decode per candidate and removes the whole failure class.

        Returns the FIRST verified match. Raises if the pattern is absent or if it only
        ever matched mid-instruction -- which are different problems and deserve
        different errors.
        """
        want = bytes.fromhex(pattern) if isinstance(pattern, str) else bytes(pattern)
        if len(want) % 4:
            raise ValueError(f"pattern {want.hex()} is {len(want)} bytes, "
                             "not a whole number of instructions")

        local = self.device.dump_text(self.pid)
        data = open(local, "rb").read()
        start = self.device.text_range(self.pid)[0]

        if not verify:
            idx = data.find(want)
            if idx < 0:
                raise LookupError(self._not_found(want, start))
            return start + (idx & ~3)

        addr = self._find_verified(data, start, want)
        if addr is not None:
            return addr

        # Distinguish "absent" from "present but never on an instruction boundary" --
        # the second means the pattern or the architecture assumption is wrong.
        if data.find(want) >= 0:
            raise LookupError(
                f"pattern {want.hex()} occurs in .text but never at an instruction "
                "boundary. Either it is not a prologue, or it sits in data or in "
                "another architecture's code. find_function(verify=False) returns the "
                "raw offset if you want to look yourself.")
        raise LookupError(self._not_found(want, start))

    def _not_found(self, want: bytes, start: int) -> str:
        return (f"prologue {want.hex()} not found in the first executable mapping "
                f"(starting {start:#x}). If the code lives above that mapping's end, "
                "widen the scan -- that boundary is where a lot of real code starts.")

    def _find_verified(self, data: bytes, start: int, want: bytes):
        """First offset in `data` where `want` begins a decoded arm64 instruction.

        Decodes a window ending at each candidate so the instruction AT the candidate is
        covered -- decoding forward from the candidate cannot tell whether the candidate
        itself is an instruction boundary.
        """
        md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        pos = 0
        while True:
            idx = data.find(want, pos)
            if idx < 0:
                return None
            if idx % 4 == 0 and self._starts_an_instruction(md, data, idx):
                return start + idx
            pos = idx + 4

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
        physics changed between launches.

        Costs about two minutes -- it probes ~280 threads. Set `hook.tid` when you
        already know it and skip the search; that delay twice let a real event finish
        before a watcher was armed.
        """
        tid, hits = P.pick_physics_tid(self.pid, self.base, func_addr)
        if not tid:
            raise RuntimeError(
                f"no thread reaches {func_addr:#x}. Either the address is stale after a "
                "restart (call hook.refresh()) or the thread running this code changed.")
        return str(tid)

    def watch(self, func_addr: int, regs=None, secs: int = 20):
        """Watch a function, yielding register dicts. Finds the tid if unset."""
        tid = self.tid or self.thread_reaching(func_addr)
        yield from self._watcher.watch(tid, func_addr, regs, secs)

    def watch_here(self, func_addr: int, regs=None, secs: int = 20):
        """Watch, using an already-known tid. Never spends the two-minute search."""
        if not self.tid:
            raise RuntimeError("hook.tid is unset; use watch() to find it first")
        return self._watcher.watch(self.tid, func_addr, regs, secs)

    def capture_at(self, addr: int, regs, secs: int = 15, n_want: int = 1) -> dict:
        """Arm at an address on the known tid and return the first sample.

        The generic form of what PhysicsGate does at the fetch. Returns {} when nothing
        fired, so the caller can tell "no trap" from "no register" -- those are different
        problems and one of them is usually a stale address.
        """
        if not self.tid:
            raise RuntimeError("hook.tid is unset; set it or use watch() to find it")
        res = self._watcher.trap(self.tid, addr, regs, secs, n_want)
        return res.first() or {}

    # ---------------------------------------------------------------- gates

    def gate(self, addr: int, value: int = 1, secs: int = 600) -> Gate:
        """Hold any byte, for the duration of a block."""
        return Gate(self, addr, value, secs)