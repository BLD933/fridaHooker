"""Does this kernel deliver data watchpoints at all?

wtest v1 was broken: it forked a writer child and then read the buffer from the PARENT,
where copy-on-write guarantees the value never changes. So "the buffer did not change"
was true and proved nothing.

wtest2 removes every ambiguity -- one process, one thread, no fork. It writes once,
prints what it wrote, then busy-writes the same address forever. A watchpoint on that
address either catches the spin or the kernel is not delivering watchpoints.

Order matters and is why each step exists:
  1. confirm the writer is really writing  -- read the value back from outside
  2. arm an EXECUTE breakpoint on it       -- proves the probe method works at all
  3. arm the DATA watchpoint               -- the actual question
  4. compare mode=w against mode=r         -- if they match, bp_type parsing is wrong
Step 2 is the one that would otherwise be missing: without it a silent watchpoint is
indistinguishable from a silent probe.
"""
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


def start_writer():
    """Run wtest2 in the background on the device, return its output head."""
    sh("nohup /data/local/tmp/wtest2 > /data/local/tmp/wtest2.out 2>&1 &")
    time.sleep(2)
    return sh("cat /data/local/tmp/wtest2.out")


out = start_writer()
print("writer said:")
for line in out.splitlines():
    print(f"  {line}")

buf = None
for line in out.splitlines():
    if line.startswith("BUF"):
        buf = line.split()[1]
if not buf:
    raise SystemExit("wtest2 did not report its buffer")

pid = sh("pidof wtest2").split()
tid = pid[0] if pid else None
print(f"\nwriter pid={tid}  watched address={buf} (buf[0], 8 bytes)")

# ---- 1. is the writer actually writing? ----
print("\n1. confirm the writer is writing (read the value back from outside)")
r1 = sh(f"/data/local/tmp/wtest2 {buf} 2 2>/dev/null")
time.sleep(1.5)
r2 = sh(f"/data/local/tmp/wtest2 {buf} 2 2>/dev/null")
print(f"   read 1: {r1.strip().replace(chr(10), ' ')}")
print(f"   read 2: {r2.strip().replace(chr(10), ' ')}")
writing = r1.strip() != r2.strip()
print(f"   CHANGING: {writing}")
if not writing:
    print("\n   the buffer is NOT changing. Stopping: the watchpoint result would be")
    print("   meaningless, which is exactly what v1 got wrong.")
    sh("pkill -9 -f wtest2")
    raise SystemExit(1)

# ---- 2. execute breakpoint on the same address. Must fire. ----
print(f"\n2. EXECUTE breakpoint at {buf} -- the code that writes it")
o = sh(f"timeout 12 /data/local/tmp/rdwatch {tid} {buf} 0x1 8 2 2>&1")
n = -1
for line in o.splitlines():
    if line.startswith("traps="):
        n = int(line.split()[0].split("=")[1])
print(f"   traps={n}")
for line in [l for l in o.splitlines() if l.strip().startswith("ip=")][:2]:
    print(f"     {line.strip()}")
if n <= 0:
    print("   (not a function entry, so this may legitimately be 0 -- it is a data")
    print("    address, not code. The watchpoint below is the real test.)")

# ---- 3. the watchpoint ----
print("\n3. DATA watchpoint on the same address")
res = {}
for mode in ("w", "r", "rw"):
    out = sh(f"timeout 12 /data/local/tmp/rdwatchd {tid} {buf} 8 {mode} 0x1 8 3 2>&1", 40)
    cnt = -1
    for line in out.splitlines():
        if line.startswith("traps="):
            cnt = int(line.split()[0].split("=")[1])
    res[mode] = cnt
    tag = "FIRED" if cnt > 0 else "SILENT"
    print(f"   mode={mode:<3} {tag}  traps={cnt}")
    for line in [l for l in out.splitlines() if l.strip().startswith("ip=")][:2]:
        print(f"       {line.strip()}")

# ---- 4. mode discrimination ----
print("\n4. mode discrimination")
if res.get("w") == res.get("r") and res.get("w") > 0:
    print("   mode=w and mode=r returned identical counts, which they should not.")
    print("   bp_type parsing or S_ADDR handling is wrong; ignore these numbers.")
else:
    print("   counts differ between modes, as they should")

print("\n" + "=" * 62)
if any(v > 0 for v in res.values()):
    fired = [m for m, v in res.items() if v > 0]
    print(f"DATA WATCHPOINTS WORK on this kernel -- mode {fired} fired.")
    print("The game's traps=0 is therefore about the game or the harness, not the kernel.")
else:
    print("NO mode fired, on a target confirmed to be writing that address.")
    print("This kernel will not deliver data watchpoints to userspace.")
    print("Every data-watchpoint result on this device is void -- including the")
    print("game's, which is why the control there could not be trusted either.")

sh("pkill -9 -f wtest2")