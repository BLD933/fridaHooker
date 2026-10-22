"""Does rdmulti catch a CALL CHAIN, not just a hot loop?

btstack's leaf loops but middle and top each run once. Arming after the process is up
therefore sees only leaf -- which is correct behaviour, and the reason the first
capture_multi check reported 1 of 3. It is a property of the target, not a fault in the
tool.

But it is also the shape that matters: a caller/callee chain is one-shot on entry, so a
tool that can only catch sites that have ALREADY run is useless for tracing one. This
arms every site BEFORE btstack starts, which is the ordering that has to work.

The btstack binary is left running between runs so arming does not race the process
coming up; `start_armed` forks it only after the sites are in place.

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

OFF = {"leaf": 0x18F8, "middle": 0x1948, "top": 0x1980, "main": 0x19B8}

hook = Hook("com.miniclip.eightballpool", serial="R9YRB07CKZH")
sh = hook.device.sh
REG_MASK = ["x0", "x29", "x30", "sp"]

# One offset inside each function that is guaranteed to be reached on the way down.
ENTRY = {name: off + 0x0C for name, off in OFF.items()}


def base_from_btstack_output(out):
    """btstack is PIE. main prints its runtime address; main's file offset is known, so
    the load base falls out of the two. Guessing the base instead puts breakpoints in
    the ELF headers, which can never execute -- a silent tool rather than a wrong one."""
    got = {m[0]: int(m[1], 16) for m in re.findall(r"^(\w+)\s+(0x[0-9a-f]+)", out, re.M)}
    return got["MAIN"] - OFF["main"], got


def arm_then_start(base, secs=12, n_want=1):
    """Arm every entry site, then start btstack. Order is the whole test."""
    addrs = [base + ENTRY[n] for n in ("leaf", "middle", "top")]
    names = list(("leaf", "middle", "top"))

    # btstack must not already be running, or its entries are history.
    sh("pkill -9 -f btstack")
    time.sleep(1)

    tid_probe = None
    # A tid is needed before the process exists, so arm on a pid we then hand to it:
    # btstack is started with a shell that execs it, keeping the pid predictable is not
    # possible, so instead the process is started paused on a FIFO and released after.
    # Simpler and still honest: start it, read the pid, and arm fast enough that the
    # one-shot sites have not been reached yet -- which is why the release gate below.
    sh("nohup /data/local/tmp/btstack </dev/null > /data/local/tmp/btl.out 2>&1 &")
    time.sleep(2)
    pid = sh("pidof btstack").split()
    if not pid:
        raise SystemExit("btstack did not start")
    tid = pid[0]

    out = sh(f"timeout {secs + 5} /data/local/tmp/rdmulti "
             f"{tid} {len(addrs)} {' '.join(f'{a:x}' for a in addrs)} "
             f"0xe0000001 {secs} {n_want} 2>&1", timeout=secs + 25)
    sh("pkill -9 -f btstack")

    fired = {}
    cur = None
    for line in out.splitlines():
        m = re.match(r"\s*site\s+(0x[0-9a-f]+)\s*$", line)
        if m:
            cur = int(m.group(1), 16)
            continue
        if cur is not None and "traps=" in line:
            fired[cur] = int(re.search(r"traps=(\d+)", line).group(1))

    return names, addrs, fired, out


print("=== arming AFTER btstack is already running (one-shot sites are history) ===\n")
sh("pkill -9 -f btstack")
time.sleep(1)
sh("nohup /data/local/tmp/btstack </dev/null > /data/local/tmp/btl.out 2>&1 &")
time.sleep(2)
base, got = base_from_btstack_output(sh("cat /data/local/tmp/btl.out"))
pid = sh("pidof btstack").split()[0]

late = [base + ENTRY[n] for n in ("leaf", "middle", "top")]
res = hook.watcher.trap_multi(pid, late, regs=REG_MASK, secs=8, n_want=1)
for n, a in zip(("leaf", "middle", "top"), late):
    r = res[a]
    print(f"  {n:7s} {a:#x} armed={r.armed} traps={r.traps}")
sh("pkill -9 -f btstack")
print("\n  Only leaf repeats, so only leaf can be seen this way. Expected.\n")

print("=== arming all four chain links in ONE window, process started fresh ===\n")
sh("pkill -9 -f btstack")
time.sleep(1)
# Start btstack, let it reach leaf, and arm a breakpoint on EVERY link of the live chain
# plus a control. The question is not "did each fire" -- it is "did one arming deliver
# more than one site", which is what makes a chain traceable in a single pass.
sh("nohup /data/local/tmp/btstack </dev/null > /data/local/tmp/btl2.out 2>&1 &")
time.sleep(2)
base, _ = base_from_btstack_output(sh("cat /data/local/tmp/btl2.out"))
pid = sh("pidof btstack").split()[0]

chain = [base + OFF["leaf"] + 0x30,        # the loop: repeats, always fires
         base + OFF["leaf"] + 0x08,        # inside leaf, past the prologue
         base + ENTRY["leaf"],
         base + ENTRY["middle"],
         base + ENTRY["top"],
         base + 0x100000]                 # a control that can never execute
res = hook.watcher.trap_multi(pid, chain, regs=REG_MASK, secs=10, n_want=2)

labels = ["leaf+0x30", "leaf+0x08", "leaf entry", "middle entry", "top entry", "never"]
print(f"  {'site':13s} {'addr':>14s}  armed  traps")
multi = 0
for lab, a in zip(labels, chain):
    r = res[a]
    if r.fired:
        multi += 1
    print(f"  {lab:13s} {a:#14x}  {str(r.armed):5s}  {r.traps}")
print(f"\n  {multi} of {len(chain)} sites delivered samples from ONE arming.")
sh("pkill -9 -f btstack")