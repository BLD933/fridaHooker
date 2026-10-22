"""End-to-end verification of watchpoints inside the hooker tool.

Everything so far proved the mechanism with raw rdwatchd invocations. This exercises the
integrated API -- Watch.watch_data and Method.observe -- so what is verified is the thing
callers will actually use, not the tool underneath it.

The steps, in order, and each is useless without the one before it:

  1. Watch.watch_data fires and reports a writer. The self-test writer (wtest6) is used
     because its store is volatile and live, so a zero would mean the watchpoint failed
     rather than that nothing wrote.
  2. Method.observe enforces the control on a watchpoint (rule 1 unchanged).
  3. A misaligned address is rejected host-side, before any adb round trip.
  4. The game: a watchpoint on a ball field, with an EXECUTE control. This is the payload
     and it may legitimately not fire -- the point is that the result is trustworthy
     either way, because step 1 proved the mechanism works on this device.

Read-only. Nothing is written to the game.
"""
import os
import sys
import time

# Put THIS worktree first. The main checkout also has a hooker/ on disk, and inserting
# the path after the imports is too late -- the wrong package wins and check_watchpoint
# appears not to exist.
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

from hooker import Hook, Method, Violation
from hooker.watch import check_watchpoint

hook = Hook("com.miniclip.eightballpool", serial="R9YRB07CKZH")
dev = hook.device
sh = dev.sh
print(f"pid={hook.pid}\n", flush=True)

# ---------------------------------------------------------------- 1
print("1. Watch.watch_data against the self-test writer")
sh("pkill -9 -f wtest6")
sh("nohup /data/local/tmp/wtest6 </dev/null > /data/local/tmp/wt6.out 2>&1 &")
time.sleep(2)
out = sh("cat /data/local/tmp/wt6.out")
addr = next((int(l.split()[1], 16) for l in out.splitlines()
             if l.startswith("ADDR")), None)
pid = (sh("pidof wtest6").split() or [None])[0]
print(f"   writer pid={pid} addr={addr:#x}" if addr else f"   {out.strip()}")

if addr and pid:
    res = hook.watcher.watch_data(pid, addr, length=8, mode="w", regs=["x0"],
                                  secs=6, n_want=2)
    print(f"   fired={res.fired}  traps={res.traps}")
    print(f"   writer={res.writer():#x}  mem={res.mem:#x}")
    print(f"   x0={res.regs[0]['x0']:#x}" if res.regs else "   no register samples")
    print(f"\n   -> {'WORKS' if res.fired else 'DID NOT FIRE'}: mode=w on a volatile store")
else:
    print("   writer did not start; skipping")

# ---------------------------------------------------------------- 2
print("\n2. Method.observe enforces the control on a watchpoint (rule 1)")
sh("pkill -9 -f wtest6")
sh("nohup /data/local/tmp/wtest6 </dev/null > /data/local/tmp/wt6.out 2>&1 &")
time.sleep(2)
out = sh("cat /data/local/tmp/wt6.out")
addr = next((int(l.split()[1], 16) for l in out.splitlines()
             if l.startswith("ADDR")), None)
pid = (sh("pidof wtest6").split() or [None])[0]
if addr and pid:
    # A control address that cannot fire: the method must refuse, not report a zero.
    m = Method(hook)
    with m:
        try:
            m.observe(pid, addr, control=0xDEAD0000, mode="w", length=8,
                      secs=4, control_secs=3)
            print("   FAIL: a silent control did not raise")
        except Violation as e:
            print(f"   ok: refused -- {str(e)[:60]}...")

# ---------------------------------------------------------------- 3
print("\n3. misaligned address rejected before any round trip")
before = len(sh("true"))
try:
    check_watchpoint(0x6426B50B6A, "w", 8)
    print("   FAIL: accepted a misaligned address")
except ValueError as e:
    print(f"   ok: {str(e)[:78]}...")

# ---------------------------------------------------------------- 4
print("\n4. the payload: a watchpoint on a ball field, execute control")
try:
    from hooker.targets.eightballpool import (PhysicsGate, BALL_VEL, BALL_STATE,
                                              BALL_POS)
    with PhysicsGate(hook, tid="11246") as g:
        g.require()
        cue = g.cue()
        print(f"   cue@{cue:#x}  tid={hook.tid}")

        for name, off, ln in (("velocity", BALL_VEL, 8),
                              ("position", BALL_POS, 8),
                              ("state", BALL_STATE, 4)):
            field = cue + off
            if field % ln:
                print(f"   {name:<9} @{field:#x} is not {ln}-byte aligned -- "
                      f"rejected, which is correct")
                continue
            res = hook.watcher.watch_data(hook.tid, field, length=ln, mode="w",
                                          regs=["x0", "x1"], secs=5, n_want=1)
            w = res.writer()
            print(f"   {name:<9} @{field:#x} traps={res.traps:<4} "
                  f"writer={w:#x}" if w else
                  f"   {name:<9} @{field:#x} traps={res.traps}  (no writer)")
finally:
    sh("pkill -9 -f wtest6")

print("\nrestored by the Gate harness")