import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
os.chdir(HERE)
from hooker import Hook


FIFO = "/data/local/tmp/btg"
hook = Hook("btshape", serial="R9YRB07CKZH")
sh = hook.device.sh
kpm = hook.kpm()
K = "KFRIDA_SUPERKEY=bouloud2006 /data/local/tmp/kfrida_cli"

# Fresh build, pushed, loaded. The previous .kpm had a stale md5, which is the whole
# reason the fix appeared not to work.
print("md5 on device:", sh("md5sum /data/local/tmp/kfrida.kpm"))
print("unload:", sh(f"{K} unload 2>&1").replace("\n", " | "))
print("load  :", sh(f"{K} load /data/local/tmp/kfrida.kpm 2>&1").replace("\n", " | "))


def nm(s):
    o = subprocess.run(["aarch64-linux-gnu-nm", "btshape"],
                       capture_output=True, text=True).stdout
    return int(next(l.split()[0] for l in o.splitlines() if l.split()[-1] == s), 16)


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
entry = shape - nm("g_shape") + nm("second_arg")
kpm.attach(int(pid))
kpm.arm(int(pid), f"0x{entry:x}")
print(f"\nhooked {entry:#x}\n")

fails = 0
for reg, val, want in (("0", "0xAAAA", "accept"), ("3", "0xBBBB", "accept"),
                       ("4", "0xCCCC", "refuse"), ("-1", "0xDDDD", "refuse"),
                       ("4294967296", "0xF00D", "refuse"),
                       ("4294967297", "0xF00E", "refuse"),
                       ("4294967299", "0xF00F", "refuse")):
    r = kpm.send(f"write_reg {entry:#x} {reg} {val}")
    got = "accept" if r.startswith("OK") else "refuse"
    ok = got == want
    fails += 0 if ok else 1
    print(f"  {'ok  ' if ok else 'FAIL'} reg={reg:<11} want={want:7} got={got:7} {r}")
print(f"\n{'all pass' if not fails else str(fails) + ' FAILED'}")
kpm.unarm(entry)
sh("pkill -9 -f btshape")
sys.exit(1 if fails else 0)
