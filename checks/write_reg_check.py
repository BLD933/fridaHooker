"""Does the x0 write land? Arm oneshot, write a sentinel, see if it is observed.

btshape's oneshot() returns &g_shape and prints ONESHOT at its entry. If the write
lands before the function runs, the returned pointer is the sentinel instead and the
program's own RETADDR line says so.

The gate matters: oneshot is behind a FIFO, so the hook can be armed while main is
parked and the call happens after -- otherwise the call has already returned by the
time anything is armed, and a breakpoint that fires zero times is
indistinguishable from a broken one.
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

FIFO = "/data/local/tmp/btg"
SENTINEL = 0x1337CAFE0000BEEF
# The KPM's k_parse_num clamps DECIMAL at 18 digits (kfrida.c:201), so a 64-bit
# value has to go in as hex or the low half is lost. Sent as decimal, this came back
# 0x1ebfab300001317 -- the top 34 bits gone, and the low 32 intact, which is what an
# 18-digit clamp looks like. 0x1337cafe0000beef is 18 decimal digits: exactly the
# boundary. Hex is not clamped, so the wire format here matters.
SENTINEL_ARG = "0x1337cafe0000beef"

hook = Hook("btshape", serial="R9YRB07CKZH")
sh = hook.device.sh


def nm_addr(sym):
    out = subprocess.run(["aarch64-linux-gnu-nm", "btshape"],
                         capture_output=True, text=True).stdout
    return int(next(l.split()[0] for l in out.splitlines()
                    if l.split()[-1] == sym), 16)


sh("pkill -9 -f btshape")
time.sleep(1)
sh(f"rm -f {FIFO}")
sh(f"mkfifo {FIFO}")
sh("nohup /data/local/tmp/btshape exit </dev/null > /data/local/tmp/bte.out 2>&1 &")
out = ""
for _ in range(40):
    out = sh("cat /data/local/tmp/bte.out")
    if "GATE" in out and "ONESHOT" not in out:
        break
    time.sleep(0.5)
pid = sh("pidof btshape").split()[0]
shape = int(re.search(r"SHAPE\s+(0x[0-9a-f]+)", out).group(1), 16)
base = shape - nm_addr("g_shape")
entry = base + nm_addr("oneshot")
print(f"pid={pid}  oneshot at {entry:#x}  &g_shape = {shape:#x}")

print("\n=== 1. attach ===")
print(hook.kpm().attach(int(pid)))

print("\n=== 2. arm oneshot ===")
r = hook.arm_kpm(entry)
print(f"  {r}")
if not hook.kpm().ok(r):
    raise SystemExit(f"arm refused: {r}")

print("\n=== 3. write x0 = sentinel ===")
# skip_func, not spoof_func. The KPM's spoof path RECORDS the value and leaves
# regs untouched (kfrida.c:3165: "Spoof-only: record intended retval now; regs
# untouched"); only skip_origin actually does `regs->regs[0] = r->spoof_retval`.
# The write and the skip are therefore the SAME act, not two.
#
# Which means the function body does not run. oneshot never returns, so it cannot
# print RETADDR, and the sentinel is observed by the CALLER instead: run_exit does
# `got = fn()` and then `printf("RETADDR %p", got)`. Skipping oneshot hands run_exit
# the sentinel, and run_exit -- which is NOT hooked -- prints it. That is the
# observable.
r = hook.write_reg(entry, SENTINEL)
print(f"  {r}")
if not hook.kpm().ok(r):
    raise SystemExit(f"write refused: {r}")

print("\n=== 4. release the gate, so oneshot is entered under the rule ===")
sh(f"echo go > {FIFO}")
time.sleep(3)
got = sh("grep RETADDR /data/local/tmp/bte.out")
print(f"  run_exit says: {got or '(nothing)'}")
print(f"  ONESHOT line  : {sh('grep ONESHOT /data/local/tmp/bte.out') or '(absent -- the body was skipped, as expected)'}")

print("\n=== 5. control: the unhooked value, for comparison ===")
print(f"  without a write, oneshot returns &g_shape = {shape:#x}")
print(f"  we wrote                   SENTINEL = {SENTINEL:#x}")

m = re.search(r"RETADDR\s+(0x[0-9a-f]+)", got or "")
seen = int(m.group(1), 16) if m else None
print()
if seen == SENTINEL:
    print("  ok   the function returned the value we wrote")
elif seen == shape:
    print("  FAIL the function returned &g_shape; the write did not land")
else:
    print(f"  FAIL unexpected RETADDR {seen:#x}" if seen else
          "  FAIL oneshot never ran")

print("\n=== 6. hook list, from the module ===")
print(hook.kpm().list_hooks())

print("\n=== 7. unhook ===")
print(hook.kpm().unarm(entry))
raise SystemExit(0 if seen == SENTINEL else 1)
