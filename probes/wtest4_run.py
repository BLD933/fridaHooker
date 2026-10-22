"""Is the writer running, is the buffer changing, and do watchpoints fire?

wtest3 established two things that look contradictory and are not:

  * /proc/<pid>/stat shows the writer in state R, wchan 0, and its CPU counters
    climbing -- it is running, and the only thing it does is write buf[0].
  * two /proc/<pid>/mem reads one second apart returned identical values, the very
    values the writer printed at startup.

Both can be true if the buffer is never actually re-read after first touch: the write
loop is optimising the store away, or the value being written is not landing where the
reader looks. The cheapest way to tell them apart is to read the OTHER half of the
buffer, which the loop does not touch, and to watch the writer's own CPU time.

So four independent checks, because any one of them alone is weak:
  A. does the writer's utime/stime climb?          -> it is really looping
  B. does /proc/pid/mem show buf[0] changing?      -> the store lands where we look
  C. does an EXECUTE probe of any kind work here?  -> the probe mechanism is alive
  D. do w / r / rw watchpoints fire?               -> the actual question

Then the conclusion follows from which of these fails, not from a single number.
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
sh("nohup /data/local/tmp/wtest2 > /data/local/tmp/wt.out 2>&1 &")
time.sleep(2)

out = sh("cat /data/local/tmp/wt.out")
buf = None
for line in out.splitlines():
    if line.startswith("BUF"):
        buf = int(line.split()[1], 16)
pid = (sh("pidof wtest2").split() or [None])[0]
print(f"writer pid={pid}  buffer={buf:#x}")
for line in out.splitlines():
    print(f"  {line}")
if not buf or not pid:
    raise SystemExit("writer did not start")


def cpu_ticks(p):
    """utime+stime in clock ticks, from field 14 and 15 of /proc/pid/stat."""
    stat = sh(f"cat /proc/{p}/stat")
    f = stat[stat.rfind(")") + 2:].split()
    return int(f[11]) + int(f[12])


# ---- A. is it looping? ----
print("\nA. is the writer looping? (CPU time must climb)")
c1 = cpu_ticks(pid)
time.sleep(2.0)
c2 = cpu_ticks(pid)
print(f"   cpu ticks {c1} -> {c2}   delta={c2 - c1}")
looping = (c2 - c1) > 0
print(f"   LOOPING: {looping}")

# ---- B. is the buffer changing where we look? ----
print("\nB. is buf[0] changing in /proc/pid/mem?")
b1 = dev.read_mem(pid, buf, 16)
time.sleep(0.5)
b2 = dev.read_mem(pid, buf, 16)
v1 = struct.unpack("<dd", b1) if b1 else None
v2 = struct.unpack("<dd", b2) if b2 else None
print(f"   {v1}  ->  {v2}")
changing = (b1 != b2)
print(f"   CHANGING: {changing}")

# also read a byte far past what the loop writes
far = dev.read_mem(pid, buf + 2048, 16)
print(f"   buf+2048 (never written): {far.hex() if far else None}")

# ---- C. is the probe mechanism alive on this tid at all? ----
print("\nC. does an EXECUTE probe work on this tid? (any address)")
# probe the writer's own text entry -- find it in maps
maps = sh(f"cat /proc/{pid}/maps")
text = None
for line in maps.splitlines():
    if "r-xp" in line and "wtest2" in line:
        text = int(line.split("-")[0], 16)
        break
print(f"   wtest2 text base = {text:#x}" if text else "   text base not found")
if text:
    o = sh(f"timeout 10 /data/local/tmp/rdwatch {pid} {text:x} 0x1 6 1 2>&1", 30)
    n = -1
    for line in o.splitlines():
        if line.startswith("traps="):
            n = int(line.split()[0].split("=")[1])
    print(f"   execute traps at text base: {n}   (0 is plausible: it may not be an")
    print("    instruction boundary entry, so it is not a useful control)")

# ---- D. the watchpoints ----
print("\nD. DATA watchpoints")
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

print("\n" + "=" * 66)
print(f"A looping        : {looping}")
print(f"B buffer changing: {changing}")
print(f"D watchpoints    : {res}")
print()
if not looping:
    print("The writer is not looping, so nothing about watchpoints can be concluded.")
elif looping and changing and not any(v > 0 for v in res.values()):
    print("The writer loops, /proc/pid/mem shows the store landing, and no watchpoint")
    print("fires. That is the kernel: this device does not deliver data watchpoints")
    print("to userspace, and every such result on it is void.")
elif looping and not changing:
    print("The writer loops but /proc/pid/mem does not show the store landing.")
    print("So the reader is seeing a stale page and B is not a valid control.")
    print("Watchpoints still silent, but this test cannot prove the kernel's part.")
elif any(v > 0 for v in res.values()):
    print("DATA WATCHPOINTS WORK.")

sh("pkill -9 -f wtest2")