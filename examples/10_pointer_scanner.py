"""Example 10: Multi-Level Pointer Scanner & Chain Resolver.

    python3 examples/10_pointer_scanner.py

WHAT THIS IS
------------
In native C/C++ applications, dynamic objects (such as the player character,
cue ball, or level state) are allocated on the heap via `malloc` or `new`.
Their addresses change every game launch due to ASLR and heap allocator randomness.

However, global managers and singleton pointers are stored in the static `.bss`
and `.data` sections of shared libraries (`libgame.so`).

`hooker.pointer` performs reverse pointer indexing:
  1. Searches backwards from a dynamic heap address for pointers pointing into it.
  2. Recursively traces 1 to 4 levels of indirection.
  3. Discovers stable pointer chains anchored in a `.so` module:
     `libgame.so + 0x3a9480 -> +0x18 -> +0x4d0 -> target_addr`.
  4. Resolves the live target address instantly on any future app launch!
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hooker import Device, Hook, PointerScanner, PointerChain
from hooker.modules import Module, ModuleMap


def main():
    print("=== Example 10: Multi-Level Pointer Scanner & Chain Resolver ===\n")

    dev = Device(transport_mode="auto")
    pkg = "com.miniclip.eightballpool"
    pid = dev.pid_of(pkg)

    if pid is not None:
        print(f"[+] Attached to live target {pkg} (PID {pid})")
        hook = Hook(pkg, device=dev)
        # Search pointer chains leading to a known dynamic heap address
        target_addr = hook.base + 0x50000
        print(f"[*] Scanning pointer chains leading to {target_addr:#x}...")
        chains = hook.find_pointer_chain(target_addr, max_depth=3, limit=5)
        for i, c in enumerate(chains, 1):
            print(f"  [Chain #{i}] {c}")
            print(f"    -> Resolves to: {c.resolve(hook.memory):#x}")
    else:
        print("[-] Target process not running; running simulated pointer chain discovery.")
        import struct

        # Simulate a 2-level pointer chain:
        # Module libengine.so at 0x70000000
        # Static pointer at 0x70001000 points to Heap Obj 1 (0x80004000)
        # Heap Obj 1 + offset 0x18 (0x80004018) points to Heap Obj 2 (0x80009000)
        # Dynamic Target is at Heap Obj 2 + offset 0x40 = 0x80009040
        maps_text = (
            "70000000-70010000 rw-p 00000000 00:00 0 /data/app/libengine.so\n"
            "80000000-80020000 rw-p 00000000 00:00 0 [heap]\n"
        )
        mod = Module("/data/app/libengine.so", [(0x70000000, 0x70010000, False)], base=0x70000000)
        modmap = ModuleMap([mod])

        mock_data = {
            0x70001000: struct.pack("<Q", 0x80004000),
            0x80004018: struct.pack("<Q", 0x80009000),
        }

        class MockMem:
            def __init__(self, data, modules):
                self.data = data
                self.pid = "1234"
                self.modules = modules

            def read(self, addr, n, pid=None):
                buf = bytearray()
                for off in range(0, n, 8):
                    chunk = self.data.get(addr + off, b"\x00" * 8)
                    buf.extend(chunk[: min(8, n - off)])
                return bytes(buf)

            def read_ptr_or_none(self, addr, pid=None):
                b = self.read(addr, 8, pid)
                return struct.unpack("<Q", b)[0] if b else None

        mem = MockMem(mock_data, modmap)
        scanner = PointerScanner(mem, modules=modmap)

        target_addr = 0x80009040
        print(f"Target Dynamic Address: {target_addr:#x}")
        print("Scanning backwards for pointer chains (max_depth=3)...")

        chains = scanner.scan(target_addr, max_depth=3, max_offset=0x100, maps_text=maps_text)
        print(f"\n[+] Found {len(chains)} stable pointer chain(s):")
        for i, c in enumerate(chains, 1):
            print(f"  [Chain #{i}] {c}")
            resolved = c.resolve(mem)
            print(f"    -> Resolves to live address: {resolved:#x} (match: {resolved == target_addr})")


if __name__ == "__main__":
    main()
