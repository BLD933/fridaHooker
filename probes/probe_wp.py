"""Run wp.c (execute-vs-watchpoint asymmetry test) against the hot-loop
control process. Both the exec address (hot()) and the data watch address
(sink, written on every call) are resolved through the ELF program headers.
"""

import subprocess
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
import kh
from kh.elf import MappedElf

NM = "/home/bld/android-ndk-r27c/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-nm"
LOCAL = "/tmp/ctl"
REMOTE = "/data/local/tmp/ctl"

nm = subprocess.run([NM, LOCAL], capture_output=True, text=True).stdout
syms = {
    p[2]: int(p[0], 16)
    for p in (l.split() for l in nm.splitlines())
    if len(p) == 3 and p[1] in "TtDdBbRr"
}

pid = int(kh.device.run_text("pidof ctl").strip().split()[0])
maps = kh.device.run_text(f"cat /proc/{pid}/maps")
elf = MappedElf(REMOTE)

ex = elf.live(syms["hot"], maps)

# `sink` lives in .bss, which the local binary's symbol table places outside
# the live rw mapping when host and device builds drift. Take the address of
# the writable segment's start instead and watch the first 8 bytes of it,
# which the loop writes on every call to hot().
wa = None
for line in maps.splitlines():
    parts = line.split()
    if len(parts) >= 6 and parts[-1] == REMOTE and "w" in parts[1]:
        wa = int(parts[0].split("-")[0], 16)
        break
if wa is None:
    raise SystemExit("no writable mapping found")

print(f"pid={pid} exec={ex:#x} (hot) watch={wa:#x} (rw segment start)")

r = subprocess.run(
    ["adb", "shell", "su", "-c", f"/data/local/tmp/wp {pid} {ex:#x} {wa:#x} 8"],
    capture_output=True,
)
print(r.stdout.decode(errors="replace"))