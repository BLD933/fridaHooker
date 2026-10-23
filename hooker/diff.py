"""Live Struct Mutation Watcher.

ReClass.NET style live memory mutation observer for unknown C/C++ structs.
Detects modified offsets in real time and classifies field types automatically
(float64, float32, uint32, pointers, state enums):

    watcher = hook.watch_struct(addr, size=0x80)
    # ... player drags cue or ball collision occurs ...
    watcher.show()

    # Terminal output:
    # === Live Struct Mutations at 0x7f40000000 (3 fields changed) ===
    #   +0x10 (f64): 12.3456 -> 18.9021 [DELTA: +6.5565]
    #   +0x18 (f64): 0.0000 -> 1.5708 [DELTA: +1.5708]
    #   +0x28 (u32): 0 -> 1 [STATE TRANSITION: IDLE -> CHARGING]
"""
from __future__ import annotations

import math
import struct
from dataclasses import dataclass
from typing import Any


@dataclass
class Mutation:
    """A detected memory field change."""
    offset: int
    type_name: str  # "f64", "f32", "u32", "i32", "u64", "ptr", "raw"
    old_val: Any
    new_val: Any
    delta: Any
    note: str = ""

    def summary(self) -> str:
        delta_str = ""
        if isinstance(self.delta, float):
            delta_str = f" [DELTA: {self.delta:+.4f}]"
        elif isinstance(self.delta, int) and self.delta != 0:
            delta_str = f" [DELTA: {self.delta:+d}]"
        elif self.delta:
            delta_str = f" [DELTA: {self.delta}]"

        note_str = f" ({self.note})" if self.note else ""
        return f"+{self.offset:#04x} ({self.type_name}):  {self.old_val}  ->  {self.new_val}{delta_str}{note_str}"

    def __repr__(self) -> str:
        return f"<Mutation +{self.offset:#04x} {self.type_name} {self.old_val} -> {self.new_val}>"


class StructWatcher:
    """Monitors an unknown memory struct and reports typed live mutations."""

    def __init__(self, mem: Any, addr: int, size: int = 0x80, pid: Any = None):
        self.mem = mem
        self.addr = addr
        self.size = size
        self.pid = pid
        self._baseline: bytes = b""
        self.snapshot()

    def snapshot(self) -> bytes:
        """Capture or refresh the baseline snapshot."""
        data = self._read_bytes()
        if data:
            self._baseline = data
        return self._baseline

    def _read_bytes(self) -> bytes | None:
        p = self.pid
        if p is None and hasattr(self.mem, "_pid"):
            try:
                p = self.mem._pid(None)
            except Exception:
                p = getattr(self.mem, "pid", None)

        if hasattr(self.mem, "read_region"):
            return self.mem.read_region(self.addr, self.size, pid=p)
        if hasattr(self.mem, "read"):
            return self.mem.read(self.addr, self.size, pid=p)
        if hasattr(self.mem, "read_bytes"):
            return self.mem.read_bytes(self.addr, self.size, pid=p)
        if isinstance(self.mem, dict):
            buf = bytearray()
            for off in range(0, self.size, 8):
                chunk = self.mem.get(self.addr + off, b"\x00" * 8)
                buf.extend(chunk[: min(8, self.size - off)])
            return bytes(buf)
        return None

    def _classify_mutation(self, off: int, old_slot: bytes, new_slot: bytes) -> Mutation:
        old_q = struct.unpack("<Q", old_slot)[0]
        new_q = struct.unpack("<Q", new_slot)[0]

        old_d = struct.unpack("<d", old_slot)[0]
        new_d = struct.unpack("<d", new_slot)[0]

        old_lo, old_hi = struct.unpack("<II", old_slot)
        new_lo, new_hi = struct.unpack("<II", new_slot)

        old_f_lo, _ = struct.unpack("<ff", old_slot)
        new_f_lo, _ = struct.unpack("<ff", new_slot)

        # 1. Float64 check: valid IEEE double with non-wild exponent
        if (not math.isnan(old_d) and not math.isinf(old_d) and
            not math.isnan(new_d) and not math.isinf(new_d)):
            old_ok = (1e-6 <= abs(old_d) <= 1e8) or old_d == 0.0
            new_ok = (1e-6 <= abs(new_d) <= 1e8) or new_d == 0.0
            if old_ok and new_ok and (old_d != 0.0 or new_d != 0.0):
                # Also ensure not typical 64-bit pointer range (0x1000000000+)
                if not (0x1000000000 <= old_q <= 0x8000000000 or 0x1000000000 <= new_q <= 0x8000000000):
                    return Mutation(
                        offset=off,
                        type_name="f64",
                        old_val=round(old_d, 6),
                        new_val=round(new_d, 6),
                        delta=round(new_d - old_d, 6),
                    )

        # 2. Float32 check (low 32-bit float, high 32-bit zero or unchanged)
        if (old_hi == new_hi and
            not math.isnan(old_f_lo) and not math.isinf(old_f_lo) and
            not math.isnan(new_f_lo) and not math.isinf(new_f_lo)):
            old_f_ok = (1e-4 <= abs(old_f_lo) <= 1e6) or old_f_lo == 0.0
            new_f_ok = (1e-4 <= abs(new_f_lo) <= 1e6) or new_f_lo == 0.0
            if old_f_ok and new_f_ok and (old_f_lo != 0.0 or new_f_lo != 0.0):
                return Mutation(
                    offset=off,
                    type_name="f32",
                    old_val=round(old_f_lo, 4),
                    new_val=round(new_f_lo, 4),
                    delta=round(new_f_lo - old_f_lo, 4),
                )

        # 3. Pointer check: addresses in standard 48-bit userspace (4-byte aligned)
        if (new_q >= 0x10000 and (old_q == 0 or old_q >= 0x10000) and
            new_q < (1 << 48) and old_q < (1 << 48) and (new_q % 4 == 0)):
            delta_q = new_q - old_q
            return Mutation(
                offset=off,
                type_name="ptr",
                old_val=f"{old_q:#x}",
                new_val=f"{new_q:#x}",
                delta=f"{delta_q:+#x}" if old_q != 0 else "",
                note="pointer modified",
            )

        # 4. UInt32 / State transition check (high 32-bit zero or unchanged)
        if old_hi == new_hi:
            note = ""
            if old_lo in (0, 1) and new_lo in (0, 1):
                note = f"STATE TRANSITION: {old_lo} -> {new_lo}"
            return Mutation(
                offset=off,
                type_name="u32",
                old_val=old_lo,
                new_val=new_lo,
                delta=new_lo - old_lo,
                note=note,
            )

        # 5. Fallback 64-bit integer
        return Mutation(
            offset=off,
            type_name="u64",
            old_val=f"{old_q:#x}",
            new_val=f"{new_q:#x}",
            delta=new_q - old_q,
        )

    def diff(self, current_buf: bytes | None = None) -> list[Mutation]:
        """Detect mutations against baseline snapshot."""
        cur = current_buf if current_buf is not None else self._read_bytes()
        if not cur or not self._baseline:
            return []

        limit = min(len(self._baseline), len(cur), self.size)
        mutations: list[Mutation] = []

        for off in range(0, limit - 7, 8):
            old_slot = self._baseline[off:off+8]
            new_slot = cur[off:off+8]
            if old_slot == new_slot:
                continue

            mutations.append(self._classify_mutation(off, old_slot, new_slot))

        return mutations

    def show(self, mutations: list[Mutation] | None = None) -> str:
        """Render and print a clean terminal diff report."""
        if mutations is None:
            mutations = self.diff()

        header = f"=== Live Struct Mutations at {self.addr:#x} ({len(mutations)} fields changed) ==="
        if not mutations:
            out = f"{header}\n  (no mutations detected)"
            print(out)
            return out

        lines = [header]
        for m in mutations:
            lines.append(f"  {m.summary()}")
        out = "\n".join(lines)
        print(out)
        return out

    def poll_changes(self, iterations: int = 5, interval: float = 0.05) -> list[list[Mutation]]:
        """Collect multiple diff rounds over time."""
        import time
        history = []
        for _ in range(iterations):
            time.sleep(interval)
            diffs = self.diff()
            if diffs:
                history.append(diffs)
                self.snapshot()
        return history
