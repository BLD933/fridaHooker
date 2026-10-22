"""Multi-Pass Differential Memory Search Engine (CheatEngine-Style Snapshot Scanner).

Provides stateful memory scanning across process memory:
- Exact value scanning and unknown initial value snapshots.
- Successive differential filtering: 'increased', 'decreased', 'changed',
  'unchanged', 'exact', 'increased_by', 'decreased_by'.
- Clustered page-batch reading to collapse hundreds of candidate reads into
  bulk page reads (<10ms).
- Live value freezing and bulk overwriting.
"""
from __future__ import annotations

import math
import struct
import threading
import time
from typing import Any, Callable

# Standard binary type definitions: (struct format, byte width, python type constructor)
TYPE_SPECS = {
    "u8": ("<B", 1, int),
    "i8": ("<b", 1, int),
    "u16": ("<H", 2, int),
    "i16": ("<h", 2, int),
    "u32": ("<I", 4, int),
    "i32": ("<i", 4, int),
    "u64": ("<Q", 8, int),
    "i64": ("<q", 8, int),
    "f32": ("<f", 4, float),
    "float": ("<f", 4, float),
    "f64": ("<d", 8, float),
    "double": ("<d", 8, float),
}

COMPARISONS = {
    "exact",
    "increased",
    "decreased",
    "changed",
    "unchanged",
    "increased_by",
    "decreased_by",
}


class MemoryScanner:
    """Stateful multi-pass memory scanner for an Android target process."""

    def __init__(self, memory_or_device, pid: int | str = None,
                 data_type: str = "f32", region: str | tuple[int, int] = "anon"):
        self._mem = memory_or_device
        self._pid = str(pid) if pid is not None else getattr(memory_or_device, "pid", None)
        self.data_type = data_type.lower()
        if self.data_type not in TYPE_SPECS:
            raise ValueError(f"unsupported data_type {data_type!r}; choose from {sorted(TYPE_SPECS.keys())}")

        self._fmt, self._width, self._py_type = TYPE_SPECS[self.data_type]
        self.region = region
        self._candidates: dict[int, Any] = {}
        self._snapshots: list[tuple[int, int, bytes]] = []
        self._is_snapshot = False
        self._freeze_threads: dict[int, threading.Event] = {}
        self._freeze_lock = threading.Lock()

    @property
    def is_float(self) -> bool:
        return self._py_type is float

    def __len__(self) -> int:
        return len(self._candidates) if not self._is_snapshot else sum((hi - lo) // self._width for lo, hi, _ in self._snapshots)

    def _get_target_spans(self, region_spec) -> list[tuple[int, int]]:
        """Resolve regions into a list of (start_addr, end_addr) writable spans."""
        if isinstance(region_spec, (tuple, list)) and len(region_spec) == 2:
            return [(int(region_spec[0]), int(region_spec[1]))]

        device = getattr(self._mem, "device", self._mem)
        maps_text = ""
        pid = self._pid or getattr(device, "pid", None)
        if pid:
            maps_text = device.sh(f"cat /proc/{pid}/maps 2>/dev/null") or ""

        spans = []
        for line in maps_text.splitlines():
            parts = line.split(None, 5)
            if len(parts) < 2:
                continue
            rng, perms = parts[0], parts[1]
            if "w" not in perms:
                continue
            # SKIP SWAP-BACKED MAPPINGS ("rw-s", "r--s"). pread64 on one faults every
            # page in from swap, so scanning them is not a memory read -- it is a
            # swap-in. On this device that is 303 MB of the game's 2214 writable MB,
            # and a whole-process sweep of that kind has driven it into LMK five times
            # (see docs and the mem_scan fix in hookerd.c). The scanner reads in 1 MB
            # chunks across EVERY writable span, so it hits this on the first pass,
            # not at the edges.
            if len(perms) > 3 and perms[3] == "s":
                continue
            path = parts[5].strip() if len(parts) >= 6 else ""

            if region_spec == "heap":
                if path != "[heap]":
                    continue
            elif region_spec == "anon":
                if not (path == "" or path.startswith("[anon")):
                    continue
            # "all" keeps all writable mappings

            try:
                lo_str, hi_str = rng.split("-", 1)
                lo, hi = int(lo_str, 16), int(hi_str, 16)
                if hi > lo:
                    spans.append((lo, hi))
            except ValueError:
                continue

        # If no spans found via maps (e.g. testing with FakeDevice), use text_range or sensible default
        if not spans:
            if hasattr(device, "text_range"):
                try:
                    spans.append(device.text_range(pid))
                except Exception:
                    pass
        return spans

    def _read_memory(self, addr: int, count: int) -> bytes | None:
        """Read count bytes at addr."""
        if hasattr(self._mem, "read_bytes"):
            try:
                return self._mem.read_bytes(addr, count, pid=self._pid)
            except Exception:
                return None
        if hasattr(self._mem, "read_mem"):
            try:
                return self._mem.read_mem(self._pid, addr, count)
            except Exception:
                return None
        return None

    def _write_memory(self, addr: int, data: bytes) -> bool:
        """Write data bytes to addr."""
        if hasattr(self._mem, "write_bytes"):
            try:
                self._mem.write_bytes(addr, data, pid=self._pid)
                return True
            except Exception:
                return False
        if hasattr(self._mem, "write_mem"):
            try:
                self._mem.write_mem(self._pid, addr, data)
                return True
            except Exception:
                return False
        return False

    def pack(self, val: Any) -> bytes:
        """Pack value to bytes according to data_type."""
        return struct.pack(self._fmt, self._py_type(val))

    def unpack(self, buf: bytes) -> Any:
        """Unpack value from bytes."""
        return struct.unpack(self._fmt, buf)[0]

    # ------------------------------------------------------------- Scan Passes

    def first(self, value: Any = None, region: str | tuple[int, int] | None = None,
              limit: int | None = None) -> "MemoryScanner":
        """First scan pass.

        If `value` is given: searches for memory locations currently matching `value`.
        If `value` is None: captures a baseline snapshot for unknown initial value searching.
        """
        self.reset()
        if region is not None:
            self.region = region

        spans = self._get_target_spans(self.region)
        if not spans:
            return self

        if value is None:
            # Unknown initial value: take snapshot of target spans
            self._snapshots = []
            for lo, hi in spans:
                size = hi - lo
                # Read span in chunks (up to 4MB at a time)
                chunk_sz = 1024 * 1024
                blob = bytearray()
                for cur in range(lo, hi, chunk_sz):
                    want = min(chunk_sz, hi - cur)
                    buf = self._read_memory(cur, want)
                    if buf:
                        blob.extend(buf)
                    else:
                        blob.extend(b"\x00" * want)
                self._snapshots.append((lo, hi, bytes(blob)))
            self._is_snapshot = True
            return self

        # Known initial value: search target spans
        pat = self.pack(value)
        candidates = {}
        for lo, hi in spans:
            # Chunk read and scan
            chunk_sz = 64 * 1024
            for cur in range(lo, hi, chunk_sz):
                want = min(chunk_sz + self._width, hi - cur)
                buf = self._read_memory(cur, want)
                if not buf or len(buf) < self._width:
                    continue
                # Align step to data width
                for off in range(0, len(buf) - self._width + 1, self._width):
                    val = struct.unpack_from(self._fmt, buf, off)[0]
                    match = False
                    if self.is_float:
                        match = math.isclose(val, float(value), rel_tol=1e-5, abs_tol=1e-5)
                    else:
                        match = (val == value)
                    if match:
                        candidates[cur + off] = val
                        if limit and len(candidates) >= limit:
                            break
                if limit and len(candidates) >= limit:
                    break
            if limit and len(candidates) >= limit:
                break

        self._candidates = candidates
        self._is_snapshot = False
        return self

    def next(self, comparison: str = "exact", value: Any = None,
             delta: Any = None, tolerance: float = 1e-5) -> "MemoryScanner":
        """Filter surviving candidate addresses using a differential comparison.

        comparison:
          'exact'        : current value == `value`
          'increased'    : current value > previous value
          'decreased'    : current value < previous value
          'changed'      : current value != previous value
          'unchanged'    : current value == previous value
          'increased_by' : current value == previous value + `delta`
          'decreased_by' : current value == previous value - `delta`
        """
        cmp_op = comparison.lower()
        if cmp_op not in COMPARISONS:
            raise ValueError(f"unknown comparison {comparison!r}; choose from {sorted(COMPARISONS)}")

        if cmp_op == "exact" and value is None:
            raise ValueError("comparison='exact' requires a target `value`")
        if cmp_op in ("increased_by", "decreased_by") and delta is None:
            raise ValueError(f"comparison={comparison!r} requires `delta`")

        if self._is_snapshot:
            # First filter after unknown initial value
            new_candidates = {}
            for lo, hi, baseline in self._snapshots:
                size = len(baseline)
                cur_data = self._read_memory(lo, size) or b""
                if len(cur_data) < size:
                    cur_data = cur_data + b"\x00" * (size - len(cur_data))

                for off in range(0, size - self._width + 1, self._width):
                    addr = lo + off
                    prev_val = struct.unpack_from(self._fmt, baseline, off)[0]
                    curr_val = struct.unpack_from(self._fmt, cur_data, off)[0]

                    if self._matches(cmp_op, curr_val, prev_val, value, delta, tolerance):
                        new_candidates[addr] = curr_val

            self._snapshots = []
            self._is_snapshot = False
            self._candidates = new_candidates
            return self

        if not self._candidates:
            return self

        # Clustered page-batch read for candidates
        new_candidates = {}
        # Group candidates by 4096-byte pages to minimize read round-trips
        pages: dict[int, list[int]] = {}
        for addr in self._candidates:
            page = addr & ~0xFFF
            pages.setdefault(page, []).append(addr)

        for page, addrs in pages.items():
            page_data = self._read_memory(page, 4096)
            for addr in addrs:
                prev_val = self._candidates[addr]
                curr_val = None
                off = addr - page
                if page_data and off + self._width <= len(page_data):
                    curr_val = struct.unpack_from(self._fmt, page_data, off)[0]
                else:
                    raw = self._read_memory(addr, self._width)
                    if raw and len(raw) == self._width:
                        curr_val = self.unpack(raw)

                if curr_val is not None:
                    if self._matches(cmp_op, curr_val, prev_val, value, delta, tolerance):
                        new_candidates[addr] = curr_val

        self._candidates = new_candidates
        return self

    def _matches(self, cmp_op: str, curr: Any, prev: Any,
                 target: Any, delta: Any, tol: float) -> bool:
        """Evaluate comparison predicate."""
        if self.is_float:
            # Floating point comparisons
            if math.isnan(curr) or math.isinf(curr):
                return False
            if cmp_op == "exact":
                return math.isclose(curr, float(target), rel_tol=tol, abs_tol=tol)
            if cmp_op == "increased":
                return curr > prev + tol
            if cmp_op == "decreased":
                return curr < prev - tol
            if cmp_op == "changed":
                return not math.isclose(curr, prev, rel_tol=tol, abs_tol=tol)
            if cmp_op == "unchanged":
                return math.isclose(curr, prev, rel_tol=tol, abs_tol=tol)
            if cmp_op == "increased_by":
                return math.isclose(curr - prev, float(delta), rel_tol=tol, abs_tol=tol)
            if cmp_op == "decreased_by":
                return math.isclose(prev - curr, float(delta), rel_tol=tol, abs_tol=tol)
        else:
            # Integer comparisons
            if cmp_op == "exact":
                return curr == target
            if cmp_op == "increased":
                return curr > prev
            if cmp_op == "decreased":
                return curr < prev
            if cmp_op == "changed":
                return curr != prev
            if cmp_op == "unchanged":
                return curr == prev
            if cmp_op == "increased_by":
                return curr - prev == delta
            if cmp_op == "decreased_by":
                return prev - curr == delta
        return False

    # ------------------------------------------------------------- Results & Manipulation

    def results(self, limit: int = 50) -> list[tuple[int, Any]]:
        """Return list of (address, current_value) sorted by address."""
        items = sorted(self._candidates.items(), key=lambda x: x[0])
        return items[:limit]

    def write_all(self, value: Any) -> int:
        """Overwrite every surviving candidate address with value. Returns count written."""
        raw = self.pack(value)
        written = 0
        for addr in self._candidates:
            if self._write_memory(addr, raw):
                self._candidates[addr] = self._py_type(value)
                written += 1
        return written

    def freeze(self, addr: int, value: Any, interval: float = 0.02) -> None:
        """Continuously write value to addr in background thread to hold it constant."""
        with self._freeze_lock:
            if addr in self._freeze_threads:
                self._freeze_threads[addr].set()

            stop_event = threading.Event()
            self._freeze_threads[addr] = stop_event
            raw = self.pack(value)

            def _freeze_loop():
                while not stop_event.is_set():
                    self._write_memory(addr, raw)
                    time.sleep(interval)

            t = threading.Thread(target=_freeze_loop, daemon=True)
            t.start()

    def unfreeze(self, addr: int | None = None) -> None:
        """Stop freezing a specific address, or all addresses if addr is None."""
        with self._freeze_lock:
            if addr is not None:
                stop_event = self._freeze_threads.pop(addr, None)
                if stop_event:
                    stop_event.set()
            else:
                for stop_event in self._freeze_threads.values():
                    stop_event.set()
                self._freeze_threads.clear()

    def reset(self) -> None:
        """Clear candidate matches, snapshots, and active freezes."""
        self.unfreeze()
        self._candidates.clear()
        self._snapshots.clear()
        self._is_snapshot = False

    def __repr__(self) -> str:
        count = len(self)
        status = "snapshot" if self._is_snapshot else f"{count} candidate(s)"
        return f"<MemoryScanner {self.data_type} [{self.region}] {status}>"
