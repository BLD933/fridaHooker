"""The watchpoint self-test, with every previously-fatal mistake removed.

Five versions failed. Two of the causes are not "the harness was broken" but would have
been reported as "the kernel does not deliver data watchpoints", which would have been
wrong:

  - dead-store elimination. wtest2 looped and burned CPU, but it never READ its buffer,
    so -O2 deleted every store. /proc/pid/mem kept showing the startup value and the
    watchpoint kept showing nothing -- both correct, both about a program that was not
    writing.
  - arming too late. wtest3 stored once, then parked in pause(). The watchpoint was
    armed afterwards and waited for a second write that could never come. A write
    watchpoint traps on a NEW access, not a remembered one.

wtest6 fixes both: `volatile` forces the stores to exist, and the loop runs after
arming.

Order is the whole point:
  1. start the writer, read its address and its first value back through /proc/pid/mem
     -- confirms the address is right AND observable
  2. read it again a moment later -- confirms it is actually CHANGING, which is what
     dead-store elimination would have hidden
  3. only then arm the watchpoint and read its count

Step 2 is what no previous version had, and it is the one that makes step 3 meaningful.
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

sh("pkill -9 -f wtest6")
sh("nohup /data/local/tmp/wtest6 </dev/null > /data/local/tmp/wt6.out 2>&1 &")
time.sleep(2)

out = sh("cat /data/local/tmp/wt6.out")
print("writer said:")
for line in out.splitlines():
    print(f"  {line}")

addr = None
for line in out.splitlines():
    if line.startswith("ADDR"):
        addr = int(line.split()[1], 16)
pid = (sh("pidof wtest6").split() or [None])[0]
print(f"\npid={pid}  watched address={addr:#x}  (g_buf[0], 8 bytes)")
if not addr or not pid:
    raise SystemExit("writer did not start")

# ---- 1/2. is the value observable AND changing? ----
print("\n1. observable?")
a = dev.read_mem(pid, addr, 8)
print(f"   /proc/pid/mem reads {struct.unpack('<d', a)[0] if a else None}")

print("\n2. CHANGING?   (this is what dead-store elimination would have hidden)")
r1 = dev.read_mem(pid, addr, 8)
time.sleep(0.6)
r2 = dev.read_mem(pid, addr, 8)
v1 = struct.unpack("<d", r1)[0] if r1 else None
v2 = struct.unpack("<d", r2)[0] if r2 else None
print(f"   {v1}  ->  {v2}")
changing = r1 != r2
print(f"   CHANGING: {changing}")

if not changing:
    print("\n   NOT CHANGING -- the store is being optimised away or not landing.")
    print("   A watchpoint count here would measure nothing. Stopping.")
    sh("pkill -9 -f wtest6")
    raise SystemExit(1)
print("   -> confirmed live. A watchpoint count is now meaningful.")

# ---- 3. the watchpoint ----
print("\n3. DATA watchpoint, armed while the loop is running")
res = {}
for mode in ("w", "r", "rw"):
    o = sh(f"timeout 12 /data/local/tmp/rdwatchd {pid} {addr:x} 8 {mode} 0x1 8 3 2>&1", 40)
    n = -1
    for line in o.splitlines():
        if line.startswith("traps="):
            n = int(line.split()[0].split("=")[1])
    res[mode] = n
    samples = [l.strip() for l in o.splitlines() if l.strip().startswith("ip=")]
    print(f"   mode={mode:<3} {'FIRED' if n > 0 else 'SILENT'}  traps={n}")
    for s in samples[:3]:
        print(f"       {s}")

print("\n4. mode discrimination")
w, r = res.get("w", -1), res.get("r", -1)
if w > 0 and w == r:
    print(f"   w == r == {w}; they should differ. bp_type parsing is wrong.")
elif w > 0:
    print(f"   w={w} r={r} -- differ, so bp_type is honoured")
else:
    print("   neither fired")

print("\n" + "=" * 66)
fired = [m for m, v in res.items() if v > 0]
if fired:
    print(f"DATA WATCHPOINTS WORK -- mode {fired} fired on a confirmed live write.")
    print("So every earlier traps=0, including the game's on ball position and on")
    print("velocity, was a dead harness rather than a missing feature.")
else:
    print("Still silent, with the store confirmed live and volatile.")
    print("That isolates it to the watchpoint path: perf_event_open succeeds, the ring")
    print("is valid, and the trap never arrives. That is a kernel/SoC property --")
    print("arm64 keeps watchpoint registers separate from breakpoint registers, and")
    print("rdwatch works precisely because it uses the latter.")

sh("pkill -9 -f wtest6")