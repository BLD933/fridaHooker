"""Check rdbt's frame walk against a call chain whose return addresses are known.

btstack prints MAIN/TOP/MID/LEAF addresses by name, then sits in leaf(). rdbt armed at
LEAF must therefore walk back to MID's return address and then TOP's -- addresses this
script knows in advance, so the walk is checked rather than admired.

If the walk produced plausible-looking but wrong addresses, that would be the same
failure as everything else in this project: a harness that looks right. So the
comparison is explicit, per frame, and a mismatch says which frame broke.

Read-only.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
from hooker import Hook

hook = Hook("com.miniclip.eightballpool", serial="R9YRB07CKZH")
sh = hook.device.sh

sh("pkill -9 -f btstack")
sh("chmod 755 /data/local/tmp/btstack")
sh("nohup /data/local/tmp/btstack </dev/null > /data/local/tmp/bt.out 2>&1 &")

import time
time.sleep(2)

out = sh("cat /data/local/tmp/bt.out")
print("btstack said:")
for line in out.splitlines():
    print(f"  {line}")

known = {}
for line in out.splitlines():
    m = re.match(r"(MAIN|TOP|MID|LEAF)\s+(0x[0-9a-f]+)", line)
    if m:
        known[m.group(1)] = int(m.group(2), 16)

if "LEAF" not in known:
    raise SystemExit("btstack did not report; cannot verify anything")

pid = sh("pidof btstack").split()[0]
tid = pid                                  # main thread: tid == pid here

# Arm INSIDE leaf's loop, not at its entry. leaf+0x30 is the loop head and runs every
# ~200 ms; the entry address is hit exactly once, and a single-shot arm there is a race
# against a process that is already past it -- which read as "the breakpoint never
# fired" and, without a control, as "the frame walk does not work".
#
# Discovered from the disassembly: leaf+0x00 stp x29,x30,[sp,#-16]! / mov x29,sp, so by
# the time the loop runs, the frame chain is fully built. The prologue pattern
# (a9bf7bfd) is also direct evidence the target emits frame pointers at all.
BASE = 0x5B6105C000      # recomputed below from the printed MAIN address
LOOP_OFF = 0x30

main_addr = known["MAIN"]
# btstack is PIE, so runtime address = load_base + file offset. Derive the base from
# `main`, whose file offset nm gives and whose runtime address the program printed.
# Guessing the base instead put the breakpoint at 0x32e0, which is in the ELF headers --
# an address that can never execute, so traps=0 and the frame walk looks broken when
# only the arithmetic was wrong. The same shape as every other wrong answer here: a
# plausible-looking failure caused by the harness.
import subprocess
lo_out = subprocess.run(
    ["aarch64-linux-gnu-nm", "btstack"], capture_output=True, text=True).stdout
main_off = None
for line in lo_out.splitlines():
    parts = line.split()
    if len(parts) == 3 and parts[2] == "main":
        main_off = int(parts[0], 16)
        break
if main_off is None:
    raise SystemExit("could not find main's offset in btstack")

LOAD = main_addr - main_off
LEAF_OFF = 0x18F8
LOOP_OFF = 0x30
loop_addr = LOAD + LEAF_OFF + LOOP_OFF

print(f"\npid={pid}")
print(f"  load base = {LOAD:#x}   (main at file {main_off:#x} -> runtime {main_addr:#x})")
print(f"  arming at leaf+0x30 = {loop_addr:#x}, the loop head, hit ~5/s\n")

mask = (1 << 0) | (1 << 29) | (1 << 30) | (1 << 31)     # x0, x29, x30, sp
res = sh(f"timeout 20 /data/local/tmp/rdbt {tid} {loop_addr:x} {mask:#x} 15 1 16 2>&1")
print("=== rdbt output ===")
for line in res.splitlines():
    if line.strip():
        print(f"  {line}")

frames = [int(m, 16) for m in re.findall(r"ret=(0x[0-9a-f]+)", res)]
traps = re.search(r"traps=(\d+)", res)

print("\n=== frames recovered ===")
for i, f in enumerate(frames):
    print(f"  frame {i}: ret={f:#x}")

print("\n=== expected ===")
print(f"  frame 0 should be inside MID   (~{known['MID']:#x})")
print(f"  frame 1 should be inside TOP   (~{known['TOP']:#x})")
print(f"  frame 2 should be inside MAIN  ({known['MAIN']:#x})")

if not frames:
    print("\nNO FRAMES. Either the walk did not run or the chain is broken.")
elif traps and int(traps.group(1)) == 0:
    print("\ntraps=0 -- the breakpoint never fired, so no frames were expected.")
else:
    def near(a, b, tol=0x200):
        return abs(a - b) < tol

    ok0 = near(frames[0], known["MID"])
    ok1 = len(frames) > 1 and near(frames[1], known["TOP"])
    print(f"\n  frame 0 in MID?  {ok0}   (got {frames[0]:#x}, MID at {known['MID']:#x})")
    print(f"  frame 1 in TOP?  {ok1}" +
          (f"   (got {frames[1]:#x}, TOP at {known['TOP']:#x})" if len(frames) > 1 else ""))
    if ok0 and ok1:
        print("\nVERIFIED: the frame chain names the callers we planted, in order.")
    else:
        print("\nMISMATCH -- the walk returned addresses, but not the right ones.")

sh("pkill -9 -f btstack")