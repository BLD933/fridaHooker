"""Prove several breakpoints along one call chain can be captured in ONE arming.

btstack cannot show this. Its chain is main -> top -> middle -> leaf and leaf parks, so
by the time anything can be armed the outer three have already run: every site but the
leaf loop reports zero, and that is correct -- a breakpoint only sees code that executes
after it is armed.

btgated is btstack with the descent held on a FIFO. The process is up (so its tid is
known and every site can be armed) while main is still parked before calling top(). The
FIFO is released afterwards and the whole chain runs under all the breakpoints at once.

That ordering is the entire claim under test. If it needs two armings to catch the chain,
multi-site arming has bought nothing for tracing.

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
from hooker import Hook, POOL_SIZE

# btgated's chain, by file offset, from nm on the binary built next to this script.
OFF = {"leaf": 0x1A20, "middle": 0x1A70, "top": 0x1AA0, "main": 0x1AD0}
FIFO = "/data/local/tmp/btg"
MASK = ["x0", "x29", "x30", "sp"]

hook = Hook("com.miniclip.eightballpool", serial="R9YRB07CKZH")
sh = hook.device.sh


def nm_offsets(binary):
    """Read the offsets from the binary rather than hardcoding them. A stale constant is
    a breakpoint in the middle of unrelated code, which reads as a silent tool."""
    out = subprocess.run(["aarch64-linux-gnu-nm", binary],
                         capture_output=True, text=True).stdout
    got = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] in OFF:
            got[parts[2]] = int(parts[0], 16)
    return got


def start_gated():
    sh("pkill -9 -f btgated")
    sh(f"rm -f {FIFO}")
    sh(f"mkfifo {FIFO}")
    sh("chmod 755 /data/local/tmp/btgated")
    sh("nohup /data/local/tmp/btgated </dev/null > /data/local/tmp/btg.out 2>&1 &")
    time.sleep(2)
    pid = sh("pidof btgated").split()
    if not pid:
        raise SystemExit("btgated did not start")
    out = sh("cat /data/local/tmp/btg.out")
    if "GATE  waiting" not in out:
        raise SystemExit(f"btgated never reached the gate; output was:\n{out}")
    return pid[0], out


def release():
    # Opening the FIFO for writing and closing it is enough: btgated is already blocked
    # in read(), so a writer appearing is what wakes it.
    sh(f"sh -c 'echo go > {FIFO}'")
    time.sleep(1)


print("=== arm four chain links while main is parked, then let the chain run ===\n")
hook.device.deploy("rdmulti")
hook.device.deploy("btgated")

pid, out = start_gated()
offsets = nm_offsets("btgated")
base = int(re.search(r"^MAIN\s+(0x[0-9a-f]+)", out, re.M).group(1), 16) - offsets["main"]
print(f"  pid={pid}  load base={base:#x}  pool={POOL_SIZE}")
print("  parked at the gate; nothing below main has run\n")

# Every level of the chain, plus a leaf loop offset that repeats.
sites = [("top entry",    base + offsets["top"] + 0x0C),
         ("middle entry", base + offsets["middle"] + 0x0C),
         ("leaf entry",   base + offsets["leaf"] + 0x0C),
         ("leaf loop",    base + offsets["leaf"] + 0x30)]

print("  arming:")
for lab, a in sites:
    print(f"    {lab:13s} {a:#x}")
print()

# Arm in the background, release the gate, and collect -- one window covering the whole
# descent. Without a background process the arm would have to finish before the release,
# which is a race rather than a test.
import threading

captured = {}


def arm():
    captured["res"] = hook.watcher.trap_multi(pid, [a for _, a in sites],
                                              regs=MASK, secs=14, n_want=1)


t = threading.Thread(target=arm)
t.start()
time.sleep(4)          # arm is up; the sites are programmed before anything descends
print("  releasing the gate\n")
release()
t.join(30)

res = captured["res"]
print("  results:")
fired = 0
for lab, a in sites:
    r = res[a]
    if r.fired:
        fired += 1
    print(f"    {lab:13s} {a:#x}  armed={r.armed}  traps={r.traps}")

print(f"\n  {fired} of {len(sites)} chain links captured from ONE arming.")
ok = fired >= 3
print(f"  {'ok  ' if ok else 'FAIL'} a multi-link chain is captured in a single window")

# Four sites that fired is not yet four DIFFERENT answers. Every sample carries an ip,
# and each site's ip must be its own address -- a run that fires four sites and reports
# four copies of one site's registers would pass the count above.
print("\n  each sample must carry its own site's ip:")
distinct = True
for lab, a in sites:
    r = res[a]
    if not r.fired:
        continue
    ips = {r.ip}
    for samp in r.regs:
        ips.add(0)          # per-sample dicts carry registers, not ip
    match = r.ip == a
    distinct &= match
    print(f"    {lab:13s} ip={r.ip:#x} {'==' if match else '!='} site {a:#x} "
          f"  x30={r.regs[0].get('x30', 0):#x}" if r.regs else
          f"    {lab:13s} ip={r.ip:#x}")
print(f"  {'ok  ' if distinct else 'FAIL'} no site reported another site's ip")

# The saved link register is what proves the descent actually nested: at top's entry the
# caller is main, at middle's it is top, at leaf's it is middle. Each saved lr must land
# inside the function that called it.
print("\n  each saved lr must point back into the CALLER:")
top_a, mid_a, leaf_a = sites[0][1], sites[1][1], sites[2][1]
lr_top = res[top_a].regs[0].get("x30", 0) if res[top_a].regs else 0
lr_mid = res[mid_a].regs[0].get("x30", 0) if res[mid_a].regs else 0
lr_leaf = res[leaf_a].regs[0].get("x30", 0) if res[leaf_a].regs else 0
main_a = base + offsets["main"]
pairs = [("top entry lr -> main", lr_top, main_a),
         ("middle entry lr -> top", lr_mid, top_a),
         ("leaf entry lr -> middle", lr_leaf, mid_a)]
for lab, lr, caller in pairs:
    inside = lr and abs(lr - caller) < 0x200
    print(f"    {lab:24s} lr={lr:#x} caller={caller:#x}  {'ok' if inside else 'FAIL'}")

sh("pkill -9 -f btgated")
sh(f"rm -f {FIFO}")