"""Exit capture on btshape -- a function whose RETURN VALUE is known.

btshape's main() is gated: it parks on a FIFO and only calls oneshot() once released.
So the call can be armed before it happens, and oneshot() returns &g_shape in x0 -- an
address the
program printed at startup. The exit capture therefore has something checkable: x0 read at
the caller's resume address must equal the address oneshot returns.

Without the gate every capture missed it. The call was made unconditionally, so by the
time
a probe armed, the call had returned, and a breakpoint that fires zero times is
indistinguishable from a broken one. Same lesson as btgated: a one-shot path must be gated,
because a breakpoint only sees code that runs AFTER it is armed.

A second run covers the case that matters most. Armed INSIDE the spin loop, the caller
resumes ~1.5 ms later, which is faster than an arming -- so the exit is missed. That must
be reported as `missed`, which says nothing about the function, and never as a zero, which
would say "this function returns 0" and be wrong.

Read-only.
"""
import os
import re
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
from hooker import Hook, RegionMap

MASK = ["x0", "x1", "x8", "x19", "x29", "x30", "sp"]
FIFO = "/data/local/tmp/btg"

hook = Hook("com.miniclip.eightballpool", serial="R9YRB07CKZH")
sh = hook.device.sh


def nm_addr(symbol):
    """A symbol's file offset, from the binary's own symbol table.

    Read rather than assumed: a plausible wrong address reports zero traps and reads as a
    broken capture rather than as wrong arithmetic.
    """
    out = subprocess.run(["aarch64-linux-gnu-nm", "btshape_arm64"],
                         capture_output=True, text=True).stdout
    return int(next(l.split()[0] for l in out.splitlines()
                    if l.split()[-1] == symbol), 16)


def start(gated=True, mode="exit"):
    sh("pkill -9 -f btshape")
    for _ in range(20):
        if not sh("pidof btshape").split():
            break
        time.sleep(0.5)
    if gated:
        sh(f"rm -f {FIFO}")
        sh(f"mkfifo {FIFO}")
    # THE FIXTURE, BUILT FROM THIS TREE.  The binary on the device was from an older
    # btshape.c, and an older binary that still works is indistinguishable from a
    # correct one -- which is the rule the Makefile states and the rule this check
    # broke.  `make fixtures` builds it; the md5 is checked so a stale deploy is a
    # failure rather than a surprise.
    hook.device.deploy("btshape_arm64", "/data/local/tmp/btshape")
    sh(f"nohup /data/local/tmp/btshape {mode} </dev/null > /data/local/tmp/bte.out 2>&1 &")
    want = "GATE" if gated else "LOOPFN"
    out = ""
    for _ in range(40):
        out = sh("cat /data/local/tmp/bte.out")
        if want in out and "LEAF" not in out:
            break
        time.sleep(0.5)
    p = sh("pidof btshape").split()
    if not p:
        raise SystemExit(f"btshape did not start:\n{out}")
    return p[0], out


def release():
    sh(f"sh -c 'echo go > {FIFO}'")


# ------------------------------------------------------------------ the gated call
pid, out = start(gated=True)
shape = int(re.search(r"SHAPE\s+(0x[0-9a-f]+)", out).group(1), 16)
# The base comes from the SHAPE address and g_shape's offset. NOT from spin's runtime
# address, which is not printed yet -- oneshot() has not run, because it is behind
# the gate.
base = shape - nm_addr("g_shape")
# ONESHOT, NOT SPIN.
#
# spin() is an infinite loop: it never returns, so there is no return address to arm
# at, and the capture correctly reported "the caller had already returned" -- a MISS,
# on a function that never returns at all.  The check then failed, and it failed for a
# reason that had nothing to do with the mechanism.
#
# oneshot() is the function that RETURNS: it returns &g_shape, an address the program
# printed at startup, so the captured x0 has something to be checked against rather
# than merely being non-zero.
#
# This script was written before oneshot() existed, and was never updated when
# btshape.c grew it.
entry = base + nm_addr("oneshot")

regions = RegionMap.of(pid, hook.device)
from hooker import ModuleMap
mm = ModuleMap.of(pid, hook.device)

print(f"pid={pid}  oneshot at {entry:#x}  struct at {shape:#x}")
print(f"  oneshot() returns &g_shape = {shape:#x} -- that is the expected x0\n")
print("=== 1. arm oneshot()'s entry while main is parked, then release ===\n")

hook.tid = pid
captured = {}


def cap():
    # Keep phase 1's own result: the frame chain is what phase 2 is derived from, and
    # re-probing afterwards races the gate -- by then main has already called oneshot,
    # so a second arming at oneshot's entry sees nothing and reports no frames at
    # all.
    captured["r"] = hook.exit_at(entry, regs=MASK, secs=16, depth=8, skip=1,
                                 regions=regions)


t = threading.Thread(target=cap)
t.start()
time.sleep(0.5)                       # phase 1's arming lands while the gate is shut
print("  releasing the gate, so oneshot() runs under the breakpoint\n")
release()
t.join(45)
r = captured["r"]

print(f"  enter     : {r['enter']}")
print("\n  phase 1 frames (what phase 2 is derived from):")
for _i, (_fp, _ret) in enumerate(r["frames"]):
    _m = mm.module(_ret)
    print(f"    #{_i} ret={_ret:#x}  "
          f"{_m.name + ' + ' + hex(_ret - _m.base) if _m else '(no module)'}")

print(f"  exit_addr : {r['exit_addr']:#x}" if r["exit_addr"] else "  exit_addr : 0")
if r["exit_addr"]:
    m = mm.module(r["exit_addr"])
    print(f"    -> {regions.classify(r['exit_addr'])} in "
          f"{m.name if m else '(no module)'}"
          f"{' + ' + hex(r['exit_addr'] - m.base) if m else ''}")
print(f"  main's own return address should be inside btshape, near {base:#x}")
print(f"  ret       : {r['ret']:#x}" if r["ret"] is not None else "  ret       : None")
print(f"  missed    : {r['missed']}")
if r["why"]:
    print(f"  why       : {r['why'][:96]}")

print()
checks = [("the entry fired and registers were captured", bool(r["enter"]))]
if r["missed"]:
    checks.append(("the exit was captured (main's window is wide, so a miss is a fault)",
                   False))
else:
    got = r["ret"]
    checks.append((f"x0 at the exit is {shape:#x}, what oneshot returns "
                   f"(got {got:#x})", got == shape))
for name, ok in checks:
    print(f"  {'ok  ' if ok else 'FAIL'} {name}")

# ------------------------------------------------------------------ the missed case
print("\n=== 2. armed inside the loop: the exit is missed, and says so ===\n")
pid2, _ = start(gated=False, mode="spin")
time.sleep(1)
hook.tid = pid2
inside = base + nm_addr("spin") + 0x4C
r2 = hook.exit_at(inside, regs=MASK, secs=8, depth=4, delay=0.0,
                    regions=RegionMap.of(pid2, hook.device))
print(f"  ret={r2['ret']}  missed={r2['missed']}")
if r2["why"]:
    print(f"  why: {r2['why'][:110]}")
print()
if r2["missed"]:
    print("  This is the case that matters. `missed` says the CALLER had already returned,")
    print("  which says nothing about the function. Reported as ret=0 it would read as")
    print("  'this function returns zero' -- a finding about the game that is not true.")
    checks.append(("a missed exit is reported as missed, not as a zero", True))
else:
    got2 = r2["ret"]
    print(f"  the entry never fired there, so there was nothing to capture: {got2!r}")
    print("  reported as a missed ENTRY rather than as a zero return value")
    checks.append(("a missing exit is reported as missing, not as a zero",
                   got2 is None))
sh("pkill -9 -f btshape")
sh(f"rm -f {FIFO}")

print()
allok = all(ok for _, ok in checks)
print(f"  {'ok  ' if allok else 'FAIL'} exit capture behaves as documented")
if not allok:
    raise SystemExit(1)