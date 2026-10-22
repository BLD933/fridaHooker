"""Does write_reg still alias an out-of-range register index onto a valid one?

The bug: `int reg = (int)k_parse_num(p);` narrowed a long to an int BEFORE the range
check, so 4294967296 (2^32) became reg 0 and the module wrote x0 -- the register a
caller writing reg=4 was trying not to touch -- and answered OK.

The fix parses into a long and range-checks first. This asks the LOADED module, so it
tests the real k_parse_num and not a model of it.
"""
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
os.chdir(HERE)
from hooker import Hook
import re
import subprocess
import threading
import time

FIFO = "/data/local/tmp/btg"
hook = Hook("btshape", serial="R9YRB07CKZH")
sh = hook.device.sh
kpm = hook.kpm()
CLI = "/data/local/tmp/kfrida_cli"


def nm_addr(sym):
    out = subprocess.run(["aarch64-linux-gnu-nm", "btshape"],
                         capture_output=True, text=True).stdout
    return int(next(l.split()[0] for l in out.splitlines()
                    if l.split()[-1] == sym), 16)


sh("pkill -9 -f btshape")
time.sleep(1)
sh(f"rm -f {FIFO}")
sh(f"mkfifo {FIFO}")
sh("SHAPE_ARG=1 nohup /data/local/tmp/btshape exit </dev/null > "
   "/data/local/tmp/bte.out 2>&1 &")
for _ in range(40):
    out = sh("cat /data/local/tmp/bte.out")
    if "GATE" in out and "RETADDR" not in out:
        break
    time.sleep(0.5)
pid = sh("pidof btshape").split()[0]
shape = int(re.search(r"SHAPE\s+(0x[0-9a-f]+)", out).group(1), 16)
entry = shape - nm_addr("g_shape") + nm_addr("second_arg")
print(f"pid={pid}  second_arg at {entry:#x}  &g_shape = {shape:#x}\n")

kpm.attach(int(pid))
print("arm:", kpm.arm(int(pid), f"0x{entry:x}"))

fails = 0
cases = [
    ("0", "x0", "must be ACCEPTED"),
    ("3", "x3", "must be ACCEPTED"),
    ("4", None, "must be REFUSED"),
    ("-1", None, "must be REFUSED"),
    ("4294967296", None, "must be REFUSED (aliased onto x0)"),
    ("4294967297", None, "must be REFUSED (aliased onto x1)"),
    ("4294967299", None, "must be REFUSED (aliased onto x3)"),
]
for arg, expect_ok, why in cases:
    r = sh(f"KFRIDA_SUPERKEY=bouloud2006 {CLI} raw 'write_reg {entry:#x} {arg} 0x99' 2>&1")
    got_ok = "OK:" in r
    ok = got_ok if expect_ok else not got_ok
    fails += 0 if ok else 1
    verdict = "accepted" if got_ok else "refused"
    print(f"  {'ok  ' if ok else 'FAIL'} reg={arg:<12} {verdict:9} {why}")

print(f"\n{'all pass' if not fails else str(fails) + ' FAILED'}")
kpm.unarm(entry)
sh("pkill -9 -f btshape")
sys.exit(1 if fails else 0)
