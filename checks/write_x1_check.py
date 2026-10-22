"""Write x1, and check the FUNCTION observes it.

This is the test that matters for generalising. The x0 write was proven against
skip_func, which skips the body -- so it proved x0 reaches the CALLER. It says
nothing about a write the function is meant to SEE, which is what write_mask is
for: the handler applies the mask before the instruction at vaddr executes.

btshape's second_arg(ignored, want) returns its SECOND argument. Called as
f2(NULL, &g_shape) with no rule, it returns &g_shape. Arm it and write x1 =
SENTINEL: the function must then return SENTINEL, because want is now the sentinel.
If it still returns &g_shape, the mask did not reach it.

A control run first, with the same arm and no write, so the two outcomes cannot be
confused: both return an address, and only the sentinel says the write landed.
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
from hooker.devcheck import start_target, shape_from, DeviceNotReady

FIFO = "/data/local/tmp/btg"
SENTINEL = 0x0000BEEF0000CAFE
CLI = "/data/local/tmp/kfrida_cli"

hook = Hook("btshape", serial="R9YRB07CKZH")
sh = hook.device.sh
kpm = hook.kpm()


def nm_addr(sym):
    out = subprocess.run(["aarch64-linux-gnu-nm", "btshape"],
                         capture_output=True, text=True).stdout
    return int(next(l.split()[0] for l in out.splitlines()
                    if l.split()[-1] == sym), 16)


def start(tag):
    # Named reasons, not `pidof ...split()[0]` -> IndexError. See
    # hooker/devcheck.py: an unreachable phone, an unrooted phone and a target that
    # did not start all produced the same subscript error. The one that actually bit
    # was a phone swap, which reads as "the target is not running" and is not.
    try:
        pid, out = start_target(sh, "/data/local/tmp/btshape", ["exit"], FIFO,
                                "/data/local/tmp/bte.out",
                                wait_lines=("GATE",), present_absent=("RETADDR",),
                                env="SHAPE_ARG=1 ")
    except DeviceNotReady as e:
        raise SystemExit(f"\n{e}\n")
    return pid, shape_from(out), base_of(shape_from(out))


def base_of(shape):
    return shape - nm_addr("g_shape")


def run_case(name, write_x1):
    pid, shape, base = start(name)
    entry = base + nm_addr("second_arg")
    print(f"\n=== {name} ===")
    print(f"  pid={pid}  second_arg at {entry:#x}  &g_shape = {shape:#x}")

    print(f"  attach: {kpm.attach(int(pid))}")
    r = kpm.arm(int(pid), f"0x{entry:x}")
    print(f"  arm   : {r}")
    if not kpm.ok(r):
        return None

    if write_x1:
        r = hook.write_reg(entry, SENTINEL, reg=1)
        print(f"  x1    : {r}")
        if not kpm.ok(r):
            return None

    print(f"  hooks : {kpm.list_hooks().strip()}")
    sh(f"echo go > {FIFO}")
    time.sleep(3)
    got = sh("grep RETADDR /data/local/tmp/bte.out")
    m = re.search(r"RETADDR\s+(0x[0-9a-f]+)", got or "")
    seen = int(m.group(1), 16) if m else None
    print(f"  program says: {got or '(nothing)'}")
    kpm.unarm(entry)
    return seen, shape


print("### control: armed, no write. second_arg must return &g_shape ###")
c = run_case("control", write_x1=False)
if not c:
    raise SystemExit("control run failed")
seen, shape = c
if seen != shape:
    print(f"  FAIL control returned {seen:#x}, expected &g_shape {shape:#x}")
    raise SystemExit(1)
print(f"  ok   control returned &g_shape")

print("\n### test: arm, write x1 = sentinel, release ###")
t = run_case("x1 write", write_x1=True)
if not t:
    raise SystemExit("write run failed")
seen, shape = t
print()
if seen == SENTINEL:
    print(f"  ok   the FUNCTION returned x1 = {SENTINEL:#x} -- the write reached it")
elif seen == shape:
    print(f"  FAIL the function returned &g_shape; the x1 write did not reach it")
else:
    print(f"  FAIL unexpected {seen:#x}")
raise SystemExit(0 if seen == SENTINEL else 1)
