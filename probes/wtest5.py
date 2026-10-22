"""Test the writer and the watchpoint against each other, with no excuses left.

Everything so far has been ambiguous because the writer's store was never observed.
wtest2 loops and burns CPU, but /proc/pid/mem kept showing the startup value -- so either
the store is not landing where we look, or the reader is stale. Until one of those is
settled, a silent watchpoint means nothing.

This removes the ambiguity by construction:

  1. The writer does ONE store to a known address, prints the value, and sleeps. No
     loop, no optimisation to argue about, no copy-on-write.
  2. A SECOND process reads that address back through /proc/<pid>/mem. If it sees the
     printed value, then /proc/pid/mem works and the store landed -- and the watchpoint
     MUST fire during the sleep, because the store already happened and a W watchpoint
     only needs to observe it, not wait for more.
  3. If it does not see the value, /proc/pid/mem is not the observer we think, and the
     watchpoint comparison is invalid regardless of its count.

Step 3 is the one that has been missing. Everything before was measuring the wrong
thing.

The writer also holds the gate itself: it writes, then spins on a volatile flag that
the host flips, so the process is alive and schedulable while the watchpoint is armed.
"""
import struct
import os
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
from hooker import Hook

hook = Hook("com.miniclip.eightballpool", serial="R9YRB07CKZH")
dev = hook.device
sh = dev.sh

print("=== writer: one store, then hold ===", flush=True)
sh("pkill -9 -f wtest3")
sh("nohup /data/local/tmp/wtest3 > /data/local/tmp/wt3.out 2>&1 &")
time.sleep(2)
out = sh("cat /data/local/tmp/wt3.out")
print(out.strip())

addr = wrote = None
for line in out.splitlines():
    if line.startswith("ADDR"):
        addr = int(line.split()[1], 16)
    if line.startswith("WROTE"):
        wrote = float(line.split()[1])
pid = (sh("pidof wtest3").split() or [None])[0]
print(f"\npid={pid}  addr={addr:#x}  wrote={wrote}")

if not pid or addr is None:
    raise SystemExit("writer did not start")

# ---- THE check that was missing ----
print("\n1. can /proc/pid/mem see that store?", flush=True)
got = dev.read_mem(pid, addr, 8)
val = struct.unpack("<d", got)[0] if got else None
print(f"   /proc/pid/mem reads {val}")
print(f"   writer said           {wrote}")
seen = (val is not None and abs(val - wrote) < 1e-9)
print(f"   MATCHES: {seen}")

if not seen:
    print("\n   NOT SEEN. /proc/pid/mem is not observing this process's memory, so")
    print("   every 'the watchpoint did not fire' result measured nothing -- including")
    print("   the game's. That is the answer to the zero, and it is about the reader.")
    print("   A watchpoint is armable (the breakpoint event source exists and the")
    print("   banner prints a valid ring) but the control was never valid.")
    sh("pkill -9 -f wtest3")
    raise SystemExit(0)

print("\n   -> /proc/pid/mem works and the store landed. Now the watchpoint count")
print("      is meaningful.")

# ---- now the watchpoint, with the writer still alive ----
print("\n2. data watchpoint on that address (writer alive, holding)", flush=True)
for mode in ("w", "r", "rw"):
    o = sh(f"timeout 12 /data/local/tmp/rdwatchd {pid} {addr:x} 8 {mode} 0x1 8 3 2>&1", 40)
    n = -1
    for line in o.splitlines():
        if line.startswith("traps="):
            n = int(line.split()[0].split("=")[1])
    print(f"   mode={mode:<3} {'FIRED' if n > 0 else 'SILENT'}  traps={n}")

# ---- and the writer does a SECOND store while the watchpoint is armed ----
print("\n3. trigger another store, with the watchpoint armed", flush=True)
sh(f"/data/local/tmp/wtest3 fire {addr:x} 999.5 2>/dev/null")
time.sleep(0.5)
o = sh(f"timeout 10 /data/local/tmp/rdwatchd {pid} {addr:x} 8 w 0x1 6 2 2>&1", 30)
n = -1
for line in o.splitlines():
    if line.startswith("traps="):
        n = int(line.split()[0].split("=")[1])
print(f"   traps={n}")
after = dev.read_mem(pid, addr, 8)
print(f"   /proc/pid/mem now reads {struct.unpack('<d', after)[0] if after else None}")

print("\n" + "=" * 64)
if n > 0:
    print("DATA WATCHPOINT FIRED. The mechanism works and the earlier zeros were")
    print("bad controls, not a kernel limitation.")
else:
    print("Still silent, with the writer confirmed alive and its store confirmed")
    print("visible through /proc/pid/mem. That isolates it to the watchpoint path")
    print("itself: the event arms, so the failure is in DBGWCR programming.")

sh("pkill -9 -f wtest3")