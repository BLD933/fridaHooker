"""Is the frozen aim stick caused by holding the physics gate?

Report: dragging the aim stick and lifting leaves it stuck at the last position instead
of springing back. Two candidate causes and they are separable:

  1. the gate byte at x22+0 is held high, so the integrator runs every frame while the
     table is at rest, and that load stalls the aim UI's update
  2. the game's own aim handling, unrelated to anything we do

The test: measure the physics rate with the gate held and with it released, then report
so the user can try the same drag with the gate down. If the drag is smooth with the gate
released, cause 1 is established and the fix is simply to not leave the holder running
between tests -- which it currently is.

Also reports whether a holder is alive, since an orphaned holdbyte from a killed run
would keep the gate high indefinitely and look exactly like this.
"""
import subprocess
import sys
import time

sys.path.insert(0, "/home/bld/fridaHooker")
import predict_shot as P

pid = P.sh(f"pidof {P.PKG}").split()[0]
base = P.engine_base(pid)
step, fetch = P.find_step_and_fetch(pid, base)
P.PHYS_TID, hits = P.pick_physics_tid(pid, base, step)
print(f"pid={pid} tid={P.PHYS_TID}\n")

# --- is a holder running right now? ---
holders = P.sh("ps -A 2>/dev/null | grep holdbyte | grep -v grep").strip()
print("=== orphaned gate holders ===")
print(holders if holders else "none -- the gate is NOT being held")
if holders:
    print("\n  ^ this is almost certainly the cause. Kill it with:")
    print("    adb shell 'su -c \"pkill -9 -f holdbyte\"'")

# --- what is the gate byte right now? ---
out = P.sh(f"timeout 20 /data/local/tmp/rdwatch {P.PHYS_TID} {step:x} {(1 << 1):#x} 15 1 2>&1",
           timeout=40)
x22 = None
for line in out.splitlines():
    if "x1=" in line:
        x22 = int(line.split("x1=")[1].split()[0], 16)
        break
if x22 is None:
    print("\nstep did not trap -- the game may be busy or the table is mid-shot")
    raise SystemExit(0)

flag = P.read_mem(pid, x22, 1)[0]
print(f"\ngate byte at {x22:#x} = {flag:#04x}"
      f"   ({'HELD' if flag else 'released'})")

# --- physics rate with the gate as it is ---
print("\n=== physics rate, gate as it stands ===")
o = P.sh(f"timeout 15 /data/local/tmp/rdwatch {P.PHYS_TID} {fetch:x} 0x100 8 1 2>&1",
         timeout=35)
t = int(o.split("traps=")[1].split()[0]) if "traps=" in o else -1
print(f"  ball fetch traps in 8 s: {t}"
      f"   ({t / 8.0:.1f} Hz)")

if flag == 0:
    print("\n  the gate is released, so the frozen stick is NOT from the gate.")
    print("  It would be the game's own aim handling, and nothing we are running now")
    print("  explains it.")
else:
    print("\n  the gate is HELD, so the integrator is running on an idle table.")
    print("  That is the likely cause. Try the same drag now -- it should be smooth.")
    print("  If it is, the rule is: never leave holdbyte running between tests.")
    print("\n  to release it:")
    print("    adb shell 'su -c \"pkill -9 -f holdbyte\"'")
    print(f"    (then the byte reads {0:#04x} and physics idles)")

print("\nread-only: nothing was written.")