"""Can a silent probe now say WHICH of the two reasons it was silent?

Before this, traps=0 meant both "this address was never in the process" and "this code
did not run", and they are opposite findings. Reading the first as the second is what
produced four confident wrong conclusions in this project.

Three cases have to come apart, and the middle one is the trap: a stale address does not
necessarily land in nothing. Measured on this game, an address 512 MB below the engine
base lands inside a `---p` guard region, so a plain "is it in any mapping" check answers
"mapped" and sends the caller off chasing dead code with full confidence.

  1. a live, executing address     -> fires, and no mapping check is even needed
  2. a stale address               -> traps=0, mapped=False  (never live here)
  3. a mapped address that is dead -> traps=0, mapped=True   (real finding about code)

Read-only against the target.
"""
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
from hooker import Hook

hook = Hook("com.miniclip.eightballpool", serial="R9YRB07CKZH")
sh = hook.device.sh


def nm(binary, symbol):
    out = subprocess.run(["aarch64-linux-gnu-nm", binary],
                         capture_output=True, text=True).stdout
    for line in out.splitlines():
        p = line.split()
        if len(p) == 3 and p[2] == symbol:
            return int(p[0], 16)
    raise SystemExit(f"{symbol} not in {binary}")


print("=== setup: btgated, a target whose thread is known ===\n")
sh("pkill -9 -f btgated")
sh("rm -f /data/local/tmp/btg")
sh("mkfifo /data/local/tmp/btg")
sh("chmod 755 /data/local/tmp/btgated")
sh("nohup /data/local/tmp/btgated </dev/null > /data/local/tmp/sa.out 2>&1 &")
time.sleep(2)
out = sh("cat /data/local/tmp/sa.out")
if "GATE  waiting" not in out:
    raise SystemExit(f"btgated never reached the gate:\n{out}")

pid = sh("pidof btgated").split()[0]
base = int(re.search(r"^MAIN\s+(0x[0-9a-f]+)", out, re.M).group(1), 16) - nm("btgated", "main")
# The leaf loop head, derived from the backwards branch -- btgated's leaf keeps x19 and
# uses a 32-byte frame, so its loop is at +0x34 where btstack's is +0x30.
dis = subprocess.run(["aarch64-linux-gnu-objdump", "-d", "btgated"],
                     capture_output=True, text=True).stdout
loop_rel = None
start = None
for line in dis.splitlines():
    m = re.match(r"^([0-9a-f]+) <(\w+)>:", line)
    if m:
        if start is not None:
            break
        if m.group(2) == "leaf":
            start = int(m.group(1), 16)
        continue
    if start is not None:
        m = re.match(r"^\s+([0-9a-f]+):\s+\S+\s+b\s+([0-9a-f]+)", line)
        if m:
            here, tgt = int(m.group(1), 16), int(m.group(2), 16)
            if tgt <= here:
                loop_rel = tgt - start
                break
if loop_rel is None:
    raise SystemExit("could not find leaf's loop")
live = base + nm("btgated", "leaf") + loop_rel

# A stale address: this launch's base minus a big shift, exactly what a previous launch's
# base looks like. Not guaranteed unmapped -- that is the point of case 3.
stale = live - 0x20000000
# A mapped address that is not code we run: past the end of btgated's own mapping but
# still inside the process's next mapping. text_range() is game-specific -- it looks for
# the engine library by name and btgated has no engine -- so the bound comes from the
# binary's size instead.
size = os.path.getsize("btgated")
dead = base + ((size + 0xFFF) & ~0xFFF) + 0x40

print(f"  pid={pid} base={base:#x}")
print(f"    live   {live:#x}")
print(f"    stale  {stale:#x}")
print(f"    dead   {dead:#x}   (mapped={hook.device.is_mapped(pid, dead)}, "
      f"executable={hook.device.is_mapped(pid, dead, need='x')})")
if not hook.device.is_mapped(pid, dead):
    # Pick a mapped-but-not-executable address rather than a made-up one. The point of
    # this case is the PERMISSION difference, and an address in no mapping at all would
    # test nothing: it would look exactly like the stale case.
    maps = sh(f"cat /proc/{pid}/maps")
    for line in maps.splitlines():
        parts = line.split()
        if len(parts) > 1 and "x" not in parts[1]:
            lo_s, _, hi_s = parts[0].partition("-")
            try:
                a, b = int(lo_s, 16), int(hi_s, 16)
            except ValueError:
                continue
            if b - a > 0x1000:
                dead = a + 0x10
                print(f"    (dead -> {dead:#x} inside {lo_s}-{hi_s} {parts[1]})")
                break
print()

# Release the gate so leaf actually runs, then wait for it to be in the loop.
sh("echo go > /data/local/tmp/btg")
time.sleep(2)

print("=== 1. a live address: fires, so no mapping check is paid ===\n")
res = hook.watcher.trap(pid, live, regs=["x0"], secs=8, n_want=1)
print(f"  traps={res.traps}  mapped={res.mapped}   (None = not checked, correctly)")
ok1 = res.fired and res.mapped is None
print(f"  {'ok  ' if ok1 else 'FAIL'} a firing probe needs no mapping check")

print("\n=== 2. a stale address: traps=0 and mapped=False ===\n")
res = hook.watcher.trap(pid, stale, regs=["x0"], secs=5, n_want=1)
print(f"  traps={res.traps}  mapped={res.mapped}")
print(f"    nearest mapping: {hook.device.nearest_mapping(pid, stale)}")
ok2 = not res.fired and res.mapped is False
print(f"  {'ok  ' if ok2 else 'FAIL'} the two failure modes are now distinguishable")
print("       traps=0 mapped=False  -> you are pointing at a previous launch's base")
print("       traps=0 mapped=True   -> the code is there and did not run")

print("\n=== 3. a mapped address that cannot execute ===\n")
mapped_any = hook.device.is_mapped(pid, dead)
mapped_exec = hook.device.is_mapped(pid, dead, need="x")
print(f"  mapped at all: {mapped_any}   executable: {mapped_exec}")
ok3 = mapped_any and not mapped_exec
print(f"  {'ok  ' if ok3 else 'FAIL'} need='x' is required: this address IS in a mapping, "
      f"so a permissive check would call it live")

print("\n=== 4. a stale address that lands INSIDE some mapping ===\n")
# Whether a stale address happens to land in a mapping is luck -- it depends on what else
# the allocator placed nearby. Measured earlier on the game, an address 512 MB below the
# engine base landed in a `---p` guard region, where a permissive check answers "mapped"
# and the caller goes off chasing dead code with full confidence.
#
# So this case is CONSTRUCTED rather than hoped for: find a mapped, non-executable region
# and treat it as the stale address. That is exactly the situation the permission check
# exists to catch, and it is reproducible on every run.
maps = sh(f"cat /proc/{pid}/maps")
guard = None
for line in maps.splitlines():
    parts = line.split()
    if len(parts) > 1 and "x" not in parts[1] and "-" in parts[0]:
        lo_s, _, hi_s = parts[0].partition("-")
        try:
            a, b = int(lo_s, 16), int(hi_s, 16)
        except ValueError:
            continue
        if b - a > 0x1000:
            guard = (a + 0x100, parts[1])
            break
if guard is None:
    print("  (no non-executable mapping large enough; skipped)")
else:
    g_addr, g_perms = guard
    permissive = hook.device.is_mapped(pid, g_addr)
    strict = hook.device.is_mapped(pid, g_addr, need="x")
    print(f"  {g_addr:#x} in a {g_perms} region")
    print(f"    permissive check says mapped : {permissive}   <- the false positive")
    print(f"    with need='x' says mapped    : {strict}   <- the correct answer")
    ok4 = permissive and not strict
    print(f"  {'ok  ' if ok4 else 'FAIL'} need='x' turns a confident wrong 'it's live' "
          f"into the right answer")
    res = hook.watcher.trap(pid, g_addr, regs=["x0"], secs=4, n_want=1)
    print(f"    a probe there: traps={res.traps} mapped={res.mapped}")

sh("pkill -9 -f btgated")
sh("rm -f /data/local/tmp/btg")
print(f"\n  {'ok  ' if (ok1 and ok2) else 'FAIL'} the ambiguity is resolved")