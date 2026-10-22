"""Deploy and run the watchpoint self-test: does THIS KERNEL deliver data watchpoints?

The game cannot answer that question. Every possible cause of its traps=0 -- gate
dropped, tid wrong, field not written -- is a property of the harness, not of the game.
So test a target that removes the ambiguity: a forked child that busy-writes one buffer
and does nothing else. A hit is unambiguous; a miss is about the kernel.

Also probes the kernel's own account of the debug registers, because a kernel that
exposes no data comparators is a definitive answer rather than a puzzle.

Read-only with respect to any real process: wtest is our own.
"""
import re
import subprocess
import os
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
from hooker import Hook

hook = Hook("com.miniclip.eightballpool", serial="R9YRB07CKZH")
dev = hook.device


def sh(c, t=60):
    return dev.sh(c, timeout=t)


print("=== deploying wtest ===", flush=True)
sh("pkill -9 -f wtest")

# Start the parent detached so it survives this adb round trip.
sh("nohup /data/local/tmp/wtest > /data/local/tmp/wtest.out 2>&1 &")
time.sleep(2)

out = sh("cat /data/local/tmp/wtest.out")
print(out)

buf = tid = None
for line in out.splitlines():
    if line.startswith("BUF"):
        buf = line.split()[1]
    elif line.startswith("TID"):
        tid = line.split()[1]
print(f"child tid={tid}  watched buffer={buf}")
if not buf or not tid:
    raise SystemExit("wtest did not report a buffer and tid")

print("\n=== the kernel's own debug-register capability ===", flush=True)
for path in ("/sys/kernel/debug/debug/0/", "/proc/sys/kernel/perf_event_paranoid"):
    r = sh(f"cat {path} 2>/dev/null | head -20")
    print(f"  {path}:")
    for line in r.splitlines()[:12]:
        print(f"    {line}")
    if not r.strip():
        print("    (empty or unreadable)")

print("\n=== the watchpoint test ===", flush=True)
print("the child busy-writes buf[0] and does nothing else.\n", flush=True)

results = {}
for mode in ("w", "r", "rw"):
    r = sh(f"timeout 12 /data/local/tmp/rdwatchd {tid} {buf} 8 {mode} 0x1 8 3 2>&1", 40)
    n = -1
    for line in r.splitlines():
        if line.startswith("traps="):
            n = int(line.split()[0].split("=")[1])
    samples = [l.strip() for l in r.splitlines() if l.strip().startswith("ip=")]
    results[mode] = n
    verdict = "FIRED" if n > 0 else "SILENT"
    print(f"  mode={mode:<3} {verdict}  traps={n}")
    for s in samples[:3]:
        print(f"      {s}")

print("\n=== is the child actually writing? ===", flush=True)
# If the buffer never changes, a silent watchpoint is the correct answer and the
# problem is wtest, not the kernel.
vals = sh(f"WTEST_BUF={buf} /data/local/tmp/wtest a 2 2>/dev/null")
print(f"  first read:  {vals.strip()[:80]}")
time.sleep(1)
vals2 = sh(f"WTEST_BUF={buf} /data/local/tmp/wtest a 2 2>/dev/null")
print(f"  second read: {vals2.strip()[:80]}")
changed = vals.strip() != vals2.strip()
print(f"  buffer changed between reads: {changed}")

print("\n" + "=" * 60)
if any(v > 0 for v in results.values()):
    fired = [m for m, v in results.items() if v > 0]
    print(f"DATA WATCHPOINTS WORK on this kernel (mode {fired} fired).")
    print("So the game's traps=0 is about the game or the harness -- not the kernel.")
else:
    print("NO mode fired, even on a target that guarantees a write.")
    if changed:
        print("The buffer IS changing, so the kernel is not delivering data watchpoints")
        print("to userspace. Every data-watchpoint result on this device is void.")
    else:
        print("The buffer did not change either -- wtest is broken, not the kernel.")

sh("pkill -9 -f wtest")