"""Do several chain links AND their callers come back from ONE arming?

This is the question that needed two passes before: rdmulti could arm six links but not
walk frames, rdbt could walk frames but only at one address. "Who calls the shot driver"
needs both at the same moment, because a second pass is a second moment.

btgated is the target, because its chain is planted and its thread is known:
main -> top -> middle -> leaf, with the descent held on a FIFO so every site can be armed
before anything runs. That ordering is not a convenience here -- a breakpoint only sees
code that executes after it is armed, so a chain that has already descended cannot be
observed at all, and the frames would come back empty for a reason that has nothing to do
with the walk.

The check that makes this a check rather than an impression: every recovered frame's
return address must land inside the function that actually called the trapped one. A
walk that returned plausible addresses would otherwise pass.

Read-only against the target.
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
from hooker import Hook

FIFO = "/data/local/tmp/btg"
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


def loop_head_off(binary, symbol):
    """The loop head, from the backwards branch. Never a hardcoded offset: btgated's leaf
    keeps x19 and uses a 32-byte frame, so its loop sits at +0x34 where btstack's is
    +0x30. The wrong offset inside a running function still never fires."""
    out = subprocess.run(["aarch64-linux-gnu-objdump", "-d", binary],
                         capture_output=True, text=True).stdout
    start = None
    for line in out.splitlines():
        m = re.match(r"^([0-9a-f]+) <(\w+)>:", line)
        if m:
            if start is not None:
                break
            if m.group(2) == symbol:
                start = int(m.group(1), 16)
            continue
        if start is not None:
            m = re.match(r"^\s+([0-9a-f]+):\s+\S+\s+b\s+([0-9a-f]+)", line)
            if m:
                here, tgt = int(m.group(1), 16), int(m.group(2), 16)
                if tgt <= here:
                    return tgt - start
    raise SystemExit(f"no backwards branch in {symbol}")


print("=== arm 3 chain links with depth, while main is parked ===\n")
hook.device.deploy("rdmulti")
sh("pkill -9 -f btgated")
sh(f"rm -f {FIFO}")
sh(f"mkfifo {FIFO}")
sh("chmod 755 /data/local/tmp/btgated")
sh(f"nohup /data/local/tmp/btgated </dev/null > /data/local/tmp/rmb.out 2>&1 &")
time.sleep(2)
out = sh("cat /data/local/tmp/rmb.out")
if "GATE  waiting" not in out:
    raise SystemExit(f"btgated never reached the gate:\n{out}")

pid = sh("pidof btgated").split()[0]
base = int(re.search(r"^MAIN\s+(0x[0-9a-f]+)", out, re.M).group(1), 16) - nm("btgated", "main")
offs = {f: nm("btgated", f) for f in ("leaf", "middle", "top", "main")}
leaf_loop = offs["leaf"] + loop_head_off("btgated", "leaf")

# An entry offset inside each: past the prologue, so the frame chain is fully built by
# the time we read it. leaf+0x08 is inside leaf's body; the loop head also qualifies.
sites = [("leaf loop", base + leaf_loop),
         ("leaf entry", base + offs["leaf"] + 0x08),
         ("middle",     base + offs["middle"] + 0x08),
         ("top",        base + offs["top"] + 0x08)]

print(f"  pid={pid}  base={base:#x}")
for lab, a in sites:
    print(f"    {lab:11s} {a:#x}")
print()

got = {}


def capture():
    got["res"] = hook.watcher.backtrace_multi(
        pid, [a for _, a in sites], depth=12, secs=14, n_want=1)


t = threading.Thread(target=capture)
t.start()
time.sleep(4)                 # armed before anything descends
print("  releasing the gate\n")
sh(f"echo go > {FIFO}")
t.join(40)

res = got["res"]
print("  per-site frame chains:")
for lab, a in sites:
    frames = res.get(a, [])
    chain = " -> ".join(hex(r) for _, r in frames) or "(none)"
    print(f"    {lab:11s} {len(frames)} frames: {chain}")

print()
# Every link's innermost frame must name the function that called it. That is the whole
# claim: frames recovered per site, and the right ones.
callers = {
    "top":    offs["main"],
    "middle": offs["top"],
    "leaf entry": offs["middle"],
}
ok = True
for lab, a in sites:
    if lab not in callers:
        continue
    frames = res.get(a, [])
    if not frames:
        print(f"  FAIL {lab}: no frames recovered")
        ok = False
        continue
    ret = frames[0][1]
    caller = base + callers[lab]
    inside = abs(ret - caller) < 0x200
    ok &= inside
    print(f"  {'ok  ' if inside else 'FAIL'} {lab:11s} frame0 ret={ret:#x} "
          f"expected in {lab}'s caller at {caller:#x}")

# And the deepest frame of the innermost site should reach main or beyond: the chain has
# to be a CHAIN, not a single frame. One frame everywhere would mean the walk stopped
# early and every check above would still have passed.
deep = res.get(sites[0][1], [])
print(f"\n  {'ok  ' if len(deep) >= 3 else 'FAIL'} the leaf loop's chain has "
      f"{len(deep)} frames (a single frame would mean the walk stopped early)")

sh("pkill -9 -f btgated")
sh(f"rm -f {FIFO}")
print(f"\n  {'ok  ' if ok else 'FAIL'} every chain link reported its own caller, "
      f"from one arming")