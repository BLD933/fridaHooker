"""Multi-Level Pointer Scanner & Chain Resolver.

Discovers stable pointer paths from static library mappings (.bss / .data of .so files)
to dynamic heap objects across ASLR and heap memory randomization:

    chain = hook.find_pointer_chain(target_addr=0x7b2f4180, max_depth=3)
    # Output: libengine.so+0x3a9480 -> +0x18 -> +0x4d0

    # On future app launch or level restart:
    live_addr = chain[0].resolve(hook.memory)

Works on ANY native ARM64 binary (pure C, C++, Rust, Unreal, Unity) allocating
objects dynamically on the heap.
"""
from __future__ import annotations

import bisect
import struct
from dataclasses import dataclass
from typing import Any, Iterable, Sequence


@dataclass(frozen=True)
class PointerChain:
    """A stable path of pointer dereferences leading to a dynamic memory address.

    Attributes:
        module_name: Basename of the anchor shared library (e.g. "libunity.so"),
                     or None if anchored at a static absolute address.
        base_offset: Offset from module base (or absolute address if module_name is None).
        offsets: Tuple of offsets applied at each dereference level.
                 offsets[:-1] are intermediate dereference offsets;
                 offsets[-1] is the final struct member offset.
    """
    module_name: str | None
    base_offset: int
    offsets: tuple[int, ...] = ()

    @property
    def depth(self) -> int:
        """Indirection depth (number of pointer dereferences)."""
        return max(1, len(self.offsets))

    def resolve(self, mem: Any, modules: Any = None) -> int | None:
        """Resolve the live target address by traversing this chain in memory.

        Returns the resolved integer address, or None if any pointer is null,
        unmapped, or unreadable.
        """
        if self.module_name:
            if modules is None and hasattr(mem, "modules") and mem.modules:
                modules = mem.modules
            if modules is None and hasattr(mem, "hook") and getattr(mem.hook, "modules", None):
                modules = mem.hook.modules
            if modules is None:
                try:
                    from .modules import ModuleMap
                    device = getattr(mem, "device", None)
                    pid = getattr(mem, "pid", None)
                    if pid:
                        modules = ModuleMap.of(pid, device)
                except Exception:
                    modules = None

            if modules is None:
                return None

            mod = modules.by_name(self.module_name)
            if not mod:
                return None
            curr_addr = mod.base + self.base_offset
        else:
            curr_addr = self.base_offset

        # Helper to read uint64 from mem
        def read_u64(addr: int) -> int | None:
            if hasattr(mem, "read_ptr_or_none"):
                val = mem.read_ptr_or_none(addr)
                if val is not None:
                    return val
            if hasattr(mem, "read"):
                b = mem.read(addr, 8)
                if b and len(b) == 8:
                    return struct.unpack("<Q", b)[0]
            if isinstance(mem, dict):
                b = mem.get(addr)
                if b and len(b) >= 8:
                    return struct.unpack("<Q", b[:8])[0]
            return None

        # Level 1: read pointer from base address
        ptr = read_u64(curr_addr)
        if ptr is None or ptr == 0:
            return None

        # Intermediate levels
        for off in self.offsets[:-1]:
            ptr = read_u64(ptr + off)
            if ptr is None or ptr == 0:
                return None

        # Final offset
        if self.offsets:
            return ptr + self.offsets[-1]
        return ptr

    def __str__(self) -> str:
        base_str = f"{self.module_name}+{self.base_offset:#x}" if self.module_name else f"{self.base_offset:#x}"
        if not self.offsets:
            return base_str
        offs_str = " -> ".join(f"+{off:#x}" for off in self.offsets)
        return f"{base_str} -> {offs_str}"

    def __repr__(self) -> str:
        return f"PointerChain({self})"


class PointerScanner:
    """Reverse pointer index scanner.

    Finds multi-level pointer paths connecting static library data segments
    to dynamic heap targets.
    """

    def __init__(self, mem: Any, modules: Any = None):
        self.mem = mem
        self.modules = modules

    def scan(
        self,
        target_addr: int,
        max_depth: int = 3,
        max_offset: int = 0x1000,
        limit: int = 20,
        regions: Sequence[tuple[int, int, str, str]] | None = None,
        maps_text: str | None = None,
    ) -> list[PointerChain]:
        """Scan process memory backwards to find pointer chains leading to target_addr.

        Args:
            target_addr: Target heap address to resolve.
            max_depth: Maximum indirection depth (1 to 5).
            max_offset: Maximum allowed struct offset (default 4KB).
            limit: Maximum number of distinct chains to return.
            regions: Optional explicit list of (start, end, perms, path).
            maps_text: Optional raw /proc/<pid>/maps text for offline tests.

        Returns:
            List of discovered PointerChain instances sorted by depth and offset.
        """
        if max_depth < 1:
            return []

        # 1. Resolve modules if needed
        modules = self.modules
        if modules is None and hasattr(self.mem, "modules") and self.mem.modules:
            modules = self.mem.modules
        if modules is None and hasattr(self.mem, "hook") and getattr(self.mem.hook, "modules", None):
            modules = self.mem.hook.modules

        if modules is None and maps_text is not None:
            from .modules import ModuleMap
            modules = ModuleMap.parse(maps_text)
        elif modules is None and hasattr(self.mem, "pid") and self.mem.pid:
            try:
                from .modules import ModuleMap
                device = getattr(self.mem, "device", None)
                modules = ModuleMap.of(self.mem.pid, device)
            except Exception:
                modules = None

        # 2. Collect searchable memory regions
        scannable_regions: list[tuple[int, int, bool, str]] = []  # (start, end, is_module, path)

        if regions is not None:
            for lo, hi, perms, path in regions:
                if "r" in perms:
                    is_mod = bool(path and path.startswith("/") and not path.startswith("/dev/"))
                    scannable_regions.append((lo, hi, is_mod, path))
        elif maps_text is not None:
            for line in maps_text.splitlines():
                parts = line.split(None, 5)
                if len(parts) < 5:
                    continue
                rng, perms = parts[0], parts[1]
                path = parts[5].strip() if len(parts) >= 6 else ""
                if "r" not in perms:
                    continue
                if path.startswith("/dev/") or path.startswith("[vvar]") or path.startswith("[vdso]"):
                    continue
                try:
                    lo, hi = (int(x, 16) for x in rng.split("-", 1))
                except ValueError:
                    continue
                is_mod = bool(path and path.startswith("/") and (".so" in path or "/bin/" in path))
                scannable_regions.append((lo, hi, is_mod, path))
        elif hasattr(self.mem, "pid") and self.mem.pid:
            device = getattr(self.mem, "device", None)
            text = device.sh(f"cat /proc/{self.mem.pid}/maps") if device else ""
            if text:
                return self.scan(
                    target_addr,
                    max_depth=max_depth,
                    max_offset=max_offset,
                    limit=limit,
                    maps_text=text,
                )

        if not scannable_regions and isinstance(self.mem, dict):
            # Fallback for mock memory dict: inspect all keys
            lo = min(self.mem.keys())
            hi = max(self.mem.keys()) + 8
            scannable_regions.append((lo, hi, False, "mock"))

        # 3. Read memory and extract all 8-byte pointer entries: (ptr_val, loc_addr)
        entries: list[tuple[int, int]] = []
        loc_to_module: dict[int, tuple[str, int]] = {}  # loc_addr -> (mod_name, base_offset)

        def read_chunk(addr: int, size: int) -> bytes | None:
            if hasattr(self.mem, "read_region"):
                res = self.mem.read_region(addr, size)
                if res is not None:
                    return res
            if hasattr(self.mem, "read"):
                return self.mem.read(addr, size)
            if isinstance(self.mem, dict):
                buf = bytearray()
                for a in range(addr, addr + size, 8):
                    b = self.mem.get(a)
                    if b and len(b) >= 8:
                        buf.extend(b[:8])
                    else:
                        break
                return bytes(buf) if len(buf) == size else None
            return None

        # Build pointer index
        for r_lo, r_hi, is_mod, path in scannable_regions:
            size = r_hi - r_lo
            if size <= 0:
                continue
            chunk_size = 1024 * 1024
            for offset in range(0, size, chunk_size):
                curr_base = r_lo + offset
                curr_size = min(chunk_size, size - offset)
                data = read_chunk(curr_base, curr_size)
                
                chunks_to_process: list[tuple[int, bytes]] = []
                if data is not None and len(data) >= 8:
                    chunks_to_process.append((curr_base, data))
                else:
                    # Fallback to page-by-page reads for sparse or mock regions
                    for page_off in range(0, curr_size, 4096):
                        p_size = min(4096, curr_size - page_off)
                        p_data = read_chunk(curr_base + page_off, p_size)
                        if p_data and len(p_data) >= 8:
                            chunks_to_process.append((curr_base + page_off, p_data))

                for c_base, c_data in chunks_to_process:
                    for i in range(0, len(c_data) - 7, 8):
                        loc = c_base + i
                        val = struct.unpack_from("<Q", c_data, i)[0]
                        if val < 4096:
                            continue
                        entries.append((val, loc))

                        if is_mod and modules:
                            m = modules.module(loc)
                            if m:
                                loc_to_module[loc] = (m.name, m.offset(loc))
                        elif is_mod and path:
                            import os
                            mod_name = os.path.basename(path)
                            loc_to_module[loc] = (mod_name, loc - r_lo)

        # Sort entries by pointed-to value for O(log N) bisect lookups
        entries.sort(key=lambda e: e[0])
        val_list = [e[0] for e in entries]

        # 4. Reverse search using BFS
        discovered: list[PointerChain] = []
        seen_chains: set[tuple[str | None, int, tuple[int, ...]]] = set()

        queue: list[tuple[int, tuple[int, ...], frozenset[int]]] = [
            (target_addr, (), frozenset([target_addr]))
        ]

        current_depth = 1
        while queue and current_depth <= max_depth and len(discovered) < limit:
            next_queue = []

            for cur_target, accumulated_offsets, visited in queue:
                min_val = max(4096, cur_target - max_offset)
                max_val = cur_target

                idx_left = bisect.bisect_left(val_list, min_val)
                idx_right = bisect.bisect_right(val_list, max_val)

                for idx in range(idx_left, idx_right):
                    val, loc = entries[idx]
                    offset = cur_target - val
                    new_offsets = (offset,) + accumulated_offsets

                    # Check if loc is an anchor in a static module
                    if loc in loc_to_module:
                        mod_name, base_off = loc_to_module[loc]
                        chain_key = (mod_name, base_off, new_offsets)
                        if chain_key not in seen_chains:
                            seen_chains.add(chain_key)
                            discovered.append(
                                PointerChain(
                                    module_name=mod_name,
                                    base_offset=base_off,
                                    offsets=new_offsets,
                                )
                            )
                            if len(discovered) >= limit:
                                break

                    # If not a static module and we can go deeper, continue BFS
                    if current_depth < max_depth and loc not in visited:
                        next_queue.append((loc, new_offsets, visited | {loc}))

                if len(discovered) >= limit:
                    break

            queue = next_queue
            current_depth += 1

        discovered.sort(key=lambda c: (c.depth, sum(abs(x) for x in c.offsets)))
        return discovered
