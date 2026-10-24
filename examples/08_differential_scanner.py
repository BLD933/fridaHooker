"""Example 8: `MemoryScanner` -- Stateful Multi-Pass Differential Memory Search.

    python3 examples/08_differential_scanner.py

WHAT THIS IS
------------
In game reverse engineering, finding dynamic values (cue ball angle, ball speed,
player health, coin balances, timers) is difficult because the initial value is
often unknown or floating-point. One-shot memory scanning cannot find them.

CheatEngine solves this with "Differential Scanning":
  1. Take an initial snapshot of all candidate memory.
  2. Perform an action in-game (take damage, shoot ball, spend coins).
  3. Filter the candidate list by comparing current memory to previous values:
     - "decreased"  : current < previous
     - "increased"  : current > previous
     - "changed"    : current != previous
     - "unchanged"  : current == previous
     - "exact"      : current == exact_value

Backed by `hookerd`, differential memory passes execute at native memory bus speed
(< 15ms per pass).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hooker import Device, Hook, MemoryScanner


def main():
    print("=== Example 8: Multi-Pass Differential Memory Scanner ===\n")

    dev = Device(transport_mode="auto")
    pkg = "com.miniclip.eightballpool"
    pid = dev.pid_of(pkg)

    if pid is not None:
        print(f"[+] Found live target {pkg} (PID {pid})")
        hook = Hook(pkg, device=dev)
        scanner = hook.scanner(data_type="f32", region="anon")
    else:
        print("[-] Target process not running; running simulated differential scan.")
        import struct

        class MockMem:
            def __init__(self):
                self.pid = "1234"
                # Synthetic memory block with 1,000 float32 candidates
                self.data = bytearray(4000)
                for i in range(1000):
                    struct.pack_into("<f", self.data, i * 4, 100.0 + i)

            def read_bytes(self, addr, n, pid=None):
                return bytes(self.data[addr:addr+n])

            def read_mem(self, pid, addr, n):
                return self.read_bytes(addr, n, pid=pid)

            def read_region(self, addr, n, pid=None):
                return self.read_bytes(addr, n, pid=pid)

        mock_mem = MockMem()
        scanner = MemoryScanner(mock_mem, pid="1234", data_type="f32", region=(0, 4000))

    # --- Pass 1: Baseline Snapshot ---
    print("\n[Pass 1] Taking initial memory snapshot (data_type='f32')...")
    scanner.first()
    print(f"  -> Initial snapshot captured: {len(scanner)} candidates.")

    # --- Pass 2: Filter Decreased ---
    print("\n[Pass 2] Filtering by comparison='decreased'...")
    if pid is None:
        # Simulate value decrease for slot 42 (address 168)
        import struct
        struct.pack_into("<f", mock_mem.data, 168, 75.5)  # decreased from 142.0 to 75.5

    scanner.next("decreased")
    print(f"  -> Candidates remaining after 'decreased': {len(scanner)}")

    # --- Pass 3: Inspect Matched Results ---
    print("\n[Pass 3] Inspecting matched candidate addresses...")
    results = scanner.results(limit=5)
    for addr, val in results:
        print(f"  -> Candidate at {addr:#x}: current value = {val}")

    print("\n[+] Differential scanning workflow complete.")


if __name__ == "__main__":
    main()
