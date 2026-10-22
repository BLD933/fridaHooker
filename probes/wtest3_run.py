"""Does this kernel deliver data watchpoints at all?

Two earlier versions of this test were broken, both in the same way -- they could not
confirm the writer was writing, so a silent watchpoint proved nothing:

  v1  forked a writer child and read the buffer from the PARENT, where copy-on-write
      guarantees the value never changes.
  v2  read the buffer by mapping MAP_ANONYMOUS|MAP_FIXED at the same address, which
      gives the reader fresh zero pages and can never observe another process.

The fix is the obvious one that neither had: read through /proc/<pid>/mem, the same
device this project already uses for every memory access (hooker.Device.read_mem).
Then the writer is confirmed from outside, and the watchpoint result is real either way.

Order matters:
  1. the writer exists and reports its address and a value it wrote
  2. /proc/<pid>/mem shows that address CHANGING between two reads   <- the gate
  3. mode=w and mode=r counts, compared
Step 2 is what makes step 3 mean anything. Without it a silent watchpoint and a broken
watchpoint are indistinguishable, which is precisely how the game test misled us.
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

sh("pkill -9 -f wtest2")
sh("nohup /data/local/tmp/wtest2 > /data/local/tmp/wtest2.out 2>&1 &")
time.sleep(2)

out = sh("cat /data/local/tmp/wtest2.out")
print("writer said:")
for line in out.splitlines():
    print(f"  {line}")

buf = None
for line in out.splitlines():
    if line.startswith("BUF"):
        buf = int(line.split()[1], 16)
pid = sh("pidof wtest2").split()
if not buf or not pid:
    raise SystemExit("writer did not start")
pid = pid[0]
print(f"\nwriter pid={pid}  watched address={buf:#x} (buf[0], 8 bytes)")

# ---- 2. THE GATE: read the writer's memory through /proc/pid/mem ----
print("\n1. is the writer really writing? (via /proc/pid/mem)")
r1 = dev.read_mem(pid, buf, 16)
time.sleep(1.0)
r2 = dev.read_mem(pid, buf, 16)
if r1 is None or r2 is None:
    print("   could not read the writer's memory")
    sh("pkill -9 -f wtest2")
    raise SystemExit(1)
v1 = struct.unpack("<dd", r1)
v2 = struct.unpack("<dd", r2)
print(f"   read 1: {v1[0]:.6f} {v1[1]:.6f}")
print(f"   read 2: {v2[0]:.6f} {v2[1]:.6f}")
writing = v1 != v2
print(f"   CHANGING: {writing}")
if not writing:
    print("\n   the buffer is NOT changing, so a silent watchpoint would prove nothing.")
    sh("pkill -9 -f wtest2")
    raise SystemExit(1)
print("   -> confirmed. The writer is writing this address continuously.")

# ---- 3. the watchpoint ----
print("\n2. DATA watchpoint on that address")
res = {}
for mode in ("w", "r", "rw"):
    o = sh(f"timeout 12 /data/local/tmp/rdwatchd {pid} {buf:x} 8 {mode} 0x1 8 3 2>&1", 40)
    cnt = -1
    for line in o.splitlines():
        if line.startswith("traps="):
            cnt = int(line.split()[0].split("=")[1])
    res[mode] = cnt
    samples = [l.strip() for l in o.splitlines() if l.strip().startswith("ip=")]
    print(f"   mode={mode:<3} {'FIRED' if cnt > 0 else 'SILENT'}  traps={cnt}")
    for s in samples[:3]:
        print(f"       {s}")

# ---- 4. mode discrimination ----
print("\n3. mode discrimination")
w, r = res.get("w", -1), res.get("r", -1)
if w > 0 and w == r:
    print(f"   mode=w and mode=r both returned {w}. They should differ; bp_type")
    print("   parsing or S_ADDR handling is wrong and these numbers are void.")
elif w > 0:
    print(f"   w={w} r={r} -- they differ, so bp_type is being honoured")
else:
    print("   neither fired, so there is nothing to discriminate")

print("\n" + "=" * 64)
if any(v > 0 for v in res.values()):
    fired = [m for m, v in res.items() if v > 0]
    print(f"DATA WATCHPOINTS WORK -- mode {fired} fired on a confirmed write.")
    print("The game's traps=0 is therefore about the game or the harness, not the")
    print("kernel, and the watchpoint is usable for the question it was built for.")
else:
    print("NO mode fired, on an address confirmed to be changing continuously.")
    print("This kernel does not deliver data watchpoints to userspace.")
    print("Data watchpoints are unusable on this device, and every result from one")
    print("is void -- including the game's, whose control could not be trusted.")

sh("pkill -9 -f wtest2")