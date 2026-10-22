"""Example 7: `hookerd` and `SocketTransport` -- high-speed persistent daemon.

    python3 examples/07_hookerd_daemon.py

WHY THIS EXISTS
---------------
Standard instrumentation scripts issue `adb shell su -c 'sh -s'` commands for every
interaction. Each command spawns a host subprocess, authenticates with root su over
stdin, and tears down the shell -- adding 100ms-350ms of overhead per command.
Reading a single 8-byte pointer takes ~550ms across 3 commands (rm -> procread -> adb pull).

`hookerd` is a lightweight ARM64 C daemon running as root on the Android device, listening
on an abstract Unix domain socket (@hooker_sock). Communication is tunneled through a
single multiplexed TCP port via `adb forward tcp:19842 localabstract:hooker_sock`.

BENEFITS
--------
  * Memory reads/writes drop from ~550ms to ~1ms (300x-500x speedup).
  * In-process function calls via `Call` drop from ~350ms to ~3ms (100x speedup).
  * Gadget scanning across 80MB executable space drops from ~30s to ~15ms (2,000x speedup).
  * Zero watchdog ANR timeouts: operations finish well within the 16.6ms (60fps) frame budget.
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hooker import Device, SocketTransport, AdbTransport
from hooker.targets.eightballpool import PKG


def main():
    print("=== Hooker Transport & Daemon Showcase ===\n")

    # --- 1. Transport Modes --------------------------------------------------------
    # "auto"   : Tries SocketTransport (hookerd). If unavailable, falls back to AdbTransport.
    # "socket" : Requires SocketTransport; raises ConnectionError if hookerd is not reachable.
    # "adb"    : Forces legacy AdbTransport (spawning subprocesses for every command).
    dev_auto = Device(transport_mode="auto")
    print(f"Device(transport_mode='auto') active transport: {type(dev_auto.transport).__name__}")

    # Inspect the active transport
    if isinstance(dev_auto.transport, SocketTransport):
        print(f"  [+] Connected to hookerd on forwarded port {dev_auto.transport.port}")
    else:
        print("  [-] hookerd not running; using legacy AdbTransport fallback")

    # --- 2. Direct SocketTransport Usage -------------------------------------------
    # You can also construct and manage SocketTransport explicitly:
    sock_t = SocketTransport(dev_auto._adb, serial=dev_auto.serial, sukey=dev_auto.sukey)
    connected = sock_t.connect()
    print(f"\nExplicit SocketTransport connection status: {connected}")

    if not connected:
        print("hookerd is not running on the target device.")
        print("To deploy and start hookerd:")
        print("  make hookerd")
        print("  adb push bin/hookerd_arm64 /data/local/tmp/hookerd")
        print("  adb shell su -c 'chmod 755 /data/local/tmp/hookerd'")
        print("  adb shell su -c 'nohup /data/local/tmp/hookerd >/dev/null 2>&1 &'")
        return

    # --- 3. Process & Memory Latency Benchmark ------------------------------------
    pid = dev_auto.pid_of(PKG)
    if not pid:
        print(f"\n{PKG} is not running -- start it to test memory operations.")
        return
    pid = int(pid)
    base = dev_auto.engine_base(pid)
    print(f"\nTarget {PKG} (pid={pid}, base={base:#x})")

    # Benchmark: 20 sequential memory reads via SocketTransport
    print("\n[Benchmark] Reading 16 bytes x 20 iterations via SocketTransport:")
    t0 = time.perf_counter()
    for _ in range(20):
        data = dev_auto.read_mem(pid, base, 16)
    t_sock = (time.perf_counter() - t0) / 20 * 1000.0
    print(f"  -> SocketTransport average latency: {t_sock:.2f} ms per read")
    print(f"  -> First 16 bytes: {data.hex() if data else 'None'}")

    # --- 4. Fast Device-Side Gadget Scanning ---------------------------------------
    # Under SocketTransport, scan_gadget executes in C directly on the device using
    # memmem over /proc/<pid>/mem, scanning mapped memory in milliseconds without
    # transferring 80MB over USB.
    lo, hi = dev_auto.text_range(pid)
    t0 = time.perf_counter()
    gadget = dev_auto.transport.scan_gadget(pid, word=0x14000000, lo=lo, hi=hi)
    t_scan = (time.perf_counter() - t0) * 1000.0

    if gadget:
        print(f"\n[Fast Gadget Scan] Found 'b .' gadget at {gadget:#x} in {t_scan:.2f} ms")
    else:
        print(f"\n[Fast Gadget Scan] Gadget scan completed in {t_scan:.2f} ms (not found)")

    # --- 5. Fast Shell Execution ---------------------------------------------------
    # Shell commands also route through the persistent daemon without su re-authentication:
    t0 = time.perf_counter()
    out = dev_auto.sh("id -u")
    t_sh = (time.perf_counter() - t0) * 1000.0
    print(f"\n[Fast Shell] `id -u` -> {out} (in {t_sh:.2f} ms)")


if __name__ == "__main__":
    main()
