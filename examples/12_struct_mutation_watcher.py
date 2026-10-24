"""Example 12: Live Struct Mutation Watcher (ReClass.NET Style).

    python3 examples/12_struct_mutation_watcher.py

WHAT THIS IS
------------
When analyzing unknown game structures (like the Cue Ball struct or TableEngine),
you want to know:
  "When I drag the cue stick or hit a ball, which byte offsets change?"

`hooker.diff` provides a real-time struct observer:
  1. Takes a baseline snapshot of an unknown memory buffer.
  2. Samples memory when user interactions or physics ticks occur.
  3. Automatically classifies changed fields by data type:
     - float64 / float32 (e.g. cue angle, velocity, power)
     - pointers (e.g. sub-objects)
     - uint32 state transitions (e.g. 0 -> 1 state change)
  4. Renders a clean terminal diff report with deltas.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hooker import Device, Hook, StructWatcher


def main():
    print("=== Example 12: Live Struct Mutation Watcher ===\n")

    dev = Device(transport_mode="auto")
    pkg = "com.miniclip.eightballpool"
    pid = dev.pid_of(pkg)

    if pid is not None:
        print(f"[+] Attached to live target {pkg} (PID {pid})")
        hook = Hook(pkg, device=dev)
        # Watch unknown struct at base + 0x2000
        watcher = hook.watch_struct(hook.base + 0x2000, size=0x60)
        print("[*] Baseline snapshot captured. Observing mutations...")
        diffs = watcher.diff()
        watcher.show(diffs)
    else:
        print("[-] Target process not running; running simulated struct mutation demo.")
        import struct

        class MockMem:
            def __init__(self):
                self.pid = "1234"
                # Initial struct memory:
                # +0x00: float64 cue_power = 10.0
                # +0x08: float64 cue_angle = 0.0
                # +0x10: uint32 state = 0 (IDLE)
                # +0x18: pointer sub_obj = 0x70001000
                self.data = bytearray(0x80)
                struct.pack_into("<d", self.data, 0x00, 10.0)
                struct.pack_into("<d", self.data, 0x08, 0.0)
                struct.pack_into("<II", self.data, 0x10, 0, 0)
                struct.pack_into("<Q", self.data, 0x18, 0x70001000)

            def read(self, addr, n, pid=None):
                return bytes(self.data[:n])

        mem = MockMem()
        watcher = StructWatcher(mem, addr=0x7f40000000, size=0x40)
        print("[*] Baseline snapshot captured:")
        watcher.show()

        print("\n[*] Simulating in-game action: player pulls cue stick back...")
        # Simulate mutations:
        # +0x00: cue_power increases: 10.0 -> 16.5 (+6.5)
        # +0x08: cue_angle set: 0.0 -> 1.5708 (+1.5708 rad)
        # +0x10: state changes: 0 -> 1 (IDLE -> CHARGING)
        # +0x18: pointer updated: 0x70001000 -> 0x70001080 (+0x80)
        struct.pack_into("<d", mem.data, 0x00, 16.5)
        struct.pack_into("<d", mem.data, 0x08, 1.570796)
        struct.pack_into("<II", mem.data, 0x10, 1, 0)
        struct.pack_into("<Q", mem.data, 0x18, 0x70001080)

        print("\n[*] Comparing live memory against baseline:")
        watcher.show()


if __name__ == "__main__":
    main()
