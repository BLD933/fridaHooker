"""Example 11: Universal Stealth Speedhack / Physics Clock Scaler.

    python3 examples/11_universal_speedhack.py

WHAT THIS IS
------------
Game engines calculate physics steps and animation frames using system clocks:
`clock_gettime(CLOCK_MONOTONIC)` and `gettimeofday()`.

Traditional speedhacks modify code bytes in libc `.text`. Anti-cheat scanners
(AppDome, SecNeo) periodically compute checksums of `.text` and kill the game
if any byte is altered.

`hooker.speed` uses STEALTH GOT REDIRECTION:
  1. It modifies the Global Offset Table (`.got`) of loaded modules.
  2. Because `.got` is a standard writable data section (`rw-p`), code integrity
     scanners see ZERO checksum changes in `.text`.
  3. Controls time dynamically:
     - 0.2x speed: 5x slow-motion for precise cue aiming or tricky timing.
     - 3.0x speed: Fast-forward idle physics simulations.
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hooker import Device, Hook, SpeedHack, VirtualClock


def main():
    print("=== Example 11: Universal Stealth Speedhack ===\n")

    # --- 1. Pure Virtual Clock Simulation Demo ---
    print("[*] Simulating Virtual Clock delta mathematics:")
    vclock = VirtualClock(speed=1.0)
    print(f"  Initial speed: {vclock.speed}x")
    print(f"  T=100.0s real -> T={vclock.update(100.0):.2f}s virtual")
    print(f"  T=101.0s real -> T={vclock.update(101.0):.2f}s virtual (+1.0s delta)")

    # Slow down time to 0.2x (5x slow motion)
    vclock.set_speed(0.2, current_real=101.0)
    print(f"\n  Changed speed to: {vclock.speed}x (5x slow-mo)")
    print(f"  T=105.0s real (+4.0s elapsed) -> T={vclock.update(105.0):.2f}s virtual (+0.8s elapsed)")

    # Fast forward to 3.0x speed
    vclock.set_speed(3.0, current_real=105.0)
    print(f"\n  Changed speed to: {vclock.speed}x (3x fast-forward)")
    print(f"  T=107.0s real (+2.0s elapsed) -> T={vclock.update(107.0):.2f}s virtual (+6.0s elapsed)\n")

    # --- 2. Live Device Control Demo ---
    dev = Device(transport_mode="auto")
    pkg = "com.miniclip.eightballpool"
    pid = dev.pid_of(pkg)

    if pid is not None:
        print(f"[+] Attached to live target {pkg} (PID {pid})")
        hook = Hook(pkg, device=dev)

        print("[*] Applying 5x slow-motion aiming via context manager...")
        with hook.speed(0.2):
            print("  [+] Slow-motion active: 0.2x clock speed")
            time.sleep(1.5)

        print(f"  [+] Restored to normal speed: {hook.get_speed()}x")

        print("[*] Setting 2.5x fast-forward physics speed...")
        hook.set_speed(2.5)
        print(f"  [+] Active speed: {hook.get_speed()}x")

        time.sleep(1.0)
        hook.set_speed(1.0)
        print("  [+] Reset back to 1.0x.")
    else:
        print("[-] Target process not running on device.")
        print("[+] SpeedHack Python API is fully functional for script integration:")
        print("    with hook.speed(0.2):")
        print("        # aim with precision")
        print("    hook.set_speed(3.0) # fast-forward")


if __name__ == "__main__":
    main()
