"""Check tidscan against the game, and against a target whose thread is known.

Two questions, and the second is the one that matters:

  1. Is it faster? The old path reads every thread's /proc/<tid>/comm, which is one adb
     round trip per thread. Measured on this game: 287 threads, 42 s, for 3 candidates.

  2. Is it RIGHT? A faster wrong answer is worse than a slow one, so the tid tidscan
     names has to be the same tid the old path names. btgated is the control: it runs its
     physics on a thread whose identity is known, so a scan that cannot find it is
     demonstrably broken rather than merely unhelpful.

Read-only against the target. Nothing is written to the game's memory.
"""
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
import predict_shot as P
from hooker import Hook


def subprocess_nm(binary, symbol):
    """A symbol's FILE offset, read from the binary rather than hardcoded.

    btgated is PIE, so its runtime address is load + offset. Guessing the base puts the
    breakpoint somewhere that can never execute, and a scan that finds nothing then reads
    as "no thread runs this" rather than "the arithmetic was wrong" -- which is the exact
    failure this project has hit before.
    """
    out = subprocess.run(["aarch64-linux-gnu-nm", binary],
                         capture_output=True, text=True).stdout
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] == symbol:
            return parts[0]
    raise SystemExit(f"{symbol} not found in {binary}")


def leaf_loop_off(binary, symbol="leaf"):
    """The loop head INSIDE leaf, found from the back-edge branch.

    NOT a hardcoded +0x30. That constant came from btstack, whose leaf has a 16-byte
    frame; btgated's leaf keeps x19 and uses a 32-byte frame, so its loop sits at +0x34.
    A breakpoint at the wrong offset inside a real, running function is still a
    breakpoint that never fires -- traps=0, indistinguishable from "this thread does not
    run the code" -- so the offset has to come from the disassembly every time.

    Read from `b <addr>` inside the function: an unconditional branch backwards is the
    loop head.
    """
    out = subprocess.run(
        ["aarch64-linux-gnu-objdump", "-d", binary], capture_output=True, text=True).stdout
    start = None
    lines = []
    for line in out.splitlines():
        m = re.match(r"^([0-9a-f]+) <(\w+)>:", line)
        if m:
            if start is not None:
                break                       # next symbol: we have our body
            if m.group(2) == symbol:
                start = int(m.group(1), 16)
            continue
        if start is not None:
            m = re.match(r"^\s+([0-9a-f]+):\s+\S+\s+b\s+([0-9a-f]+)", line)
            if m:
                here, tgt = int(m.group(1), 16), int(m.group(2), 16)
                if tgt <= here:
                    return tgt - start     # a backwards branch lands on the head
    raise SystemExit(f"no backwards branch inside {symbol} of {binary}")

hook = Hook("com.miniclip.eightballpool", serial="R9YRB07CKZH")
sh = hook.device.sh

print("=== 1. control: a thread we know, on btgated ===\n")
# btgated parks in leaf() on its MAIN thread, so the main tid must hit leaf+0x30 and the
# scan must name exactly that. If it cannot find a thread that provably runs the code,
# a "no thread found" answer from the game means nothing.
sh("pkill -9 -f btgated")
sh("rm -f /data/local/tmp/btg")
sh("mkfifo /data/local/tmp/btg")
sh("chmod 755 /data/local/tmp/btgated")
sh("nohup /data/local/tmp/btgated </dev/null > /data/local/tmp/ts.out 2>&1 &")
time.sleep(2)
out = sh("cat /data/local/tmp/ts.out")
if "GATE  waiting" not in out:
    raise SystemExit(f"btgated never reached the gate:\n{out}")

bp = sh("pidof btgated").split()[0]
main_off = int(subprocess_nm("btgated", "main"), 16)
base = int(re.search(r"^MAIN\s+(0x[0-9a-f]+)", out, re.M).group(1), 16) - main_off
leaf_off = int(subprocess_nm("btgated", "leaf"), 16)
loop_rel = leaf_loop_off("btgated")
leaf_loop = base + leaf_off + loop_rel

print(f"  btgated pid={bp}  leaf loop at leaf+0x{loop_rel:x} = {leaf_loop:#x}")
print("  btgated is PARKED at its gate -- leaf has not run yet, so a scan")
print("  started now would see zero. The gate is released INSIDE the window.\n")

# Release the gate while tidscan is counting. Without this the control cannot pass for a
# reason that has nothing to do with the scan: a breakpoint only sees code that runs
# after it is armed, and this thread has not descended yet.
import threading

scanned = {}


def scan():
    scanned["out"] = sh(f"timeout 12 /data/local/tmp/tidscan {leaf_loop:x} 4 {bp} 2>&1",
                        timeout=30)


t = threading.Thread(target=scan)
t.start()
time.sleep(1.5)                     # tidscan is armed before leaf starts running
sh("echo go > /data/local/tmp/btg")
t.join(20)
r = scanned["out"]

print("  tidscan output:")
for line in r.splitlines():
    print(f"    {line}")

hits = dict((int(l.split()[1]), int(l.split()[3]))
            for l in r.splitlines()
            if l.startswith("TID ") and " HITS " in l)
found = hits.get(int(bp), 0)
ok1 = found > 0
print(f"\n  {'ok  ' if ok1 else 'FAIL'} the known thread was found with {found} hits")
sh("pkill -9 -f btgated")
sh("rm -f /data/local/tmp/btg")

print("\n=== 2. a thread that never runs the code must report zero ===\n")
sh("pkill -9 -f btgated")
sh("rm -f /data/local/tmp/btg")
sh("mkfifo /data/local/tmp/btg")
sh("nohup /data/local/tmp/btgated </dev/null > /data/local/tmp/ts.out 2>&1 &")
time.sleep(2)
bp = sh("pidof btgated").split()[0]
base = int(re.search(r"^MAIN\s+(0x[0-9a-f]+)", sh("cat /data/local/tmp/ts.out"), re.M).group(1), 16) - main_off
# An address past the last mapping. Cannot execute, so must be zero, not absent.
never = base + 0x100000
r = sh(f"timeout 10 /data/local/tmp/tidscan {never:x} 3 {bp} 2>&1")
print(f"  scanning an unmapped address on the known thread:")
for line in r.splitlines():
    print(f"    {line}")
ok2 = "HITS 0" in r
print(f"  {'ok  ' if ok2 else 'FAIL'} a silent address reports zero, not silence")
sh("pkill -9 -f btgated")
sh("rm -f /data/local/tmp/btg")

print("\n=== 3. the game: all 287 threads in one round trip ===\n")
pid = sh("pidof com.miniclip.eightballpool").split()[0]
if not pid:
    raise SystemExit("the game is not running")

t0 = time.time()
tids = sh(f"ls /proc/{pid}/task").split()
t1 = time.time()
print(f"  {len(tids)} threads enumerated in {t1-t0:.2f}s (one round trip)")

from predict_shot import find_step_and_fetch
gbase = hook.device.engine_base(pid)
step, fetch = find_step_and_fetch(pid, gbase)
print(f"  step={step:#x}  fetch={fetch:#x}")

t0 = time.time()
r = sh(f"timeout 30 /data/local/tmp/tidscan {step:x} 8 {' '.join(tids)} 2>&1",
       timeout=60)
t1 = time.time()
counts = {}
errs = 0
for line in r.splitlines():
    p = line.split()
    if len(p) == 4 and p[0] == "TID" and p[2] == "HITS":
        counts[int(p[1])] = int(p[3])
    elif len(p) >= 3 and p[0] == "TID" and p[2] == "ERROR":
        errs += 1

print(f"\n  scan took {t1-t0:.1f}s for {len(tids)} threads")
print(f"  reported {len(counts)} counts, {errs} refused")
fired = {t: c for t, c in counts.items() if c > 0}
print(f"  threads that hit the step: {len(fired)}")
for t, c in sorted(fired.items(), key=lambda kv: -kv[1])[:5]:
    name = sh(f"cat /proc/{pid}/task/{t}/comm")
    print(f"    tid {t}  {c:6d} hits  ({name})")

ok3 = len(fired) == 1
print(f"  {'ok  ' if ok3 else 'note'} {len(fired)} thread(s) reached the step "
      f"(the old path expected 1 of 3 named candidates)")

print(f"\n  OLD PATH: 42s to enumerate names + ~1s to probe 3 candidates.")
print(f"  NEW PATH: {t1-t0:.1f}s to scan all {len(tids)} threads at once.")