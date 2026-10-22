"""Verify the Python backtrace API against the real device.

The unit tests use scripted rdbt output. That proves the parser; it does not prove the
command line is accepted by the device or that the walk happens inside the trap window.
This exercises the integrated path end to end, against btstack -- the planted chain whose
return addresses are known -- and against the game.

Two controls, because "frames came back" is not the same as "the right frames came back":
  * btstack's chain is compared against the addresses it printed by name
  * a deliberately wrong address must produce NO frames, proving the check can fail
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

hook = Hook("com.miniclip.eightballpool", serial="R9YRB07CKZH")
sh = hook.device.sh

# ---------------------------------------------------------------- btstack
print("=== 1. against a planted chain (btstack) ===\n")
sh("pkill -9 -f btstack")
sh("chmod 755 /data/local/tmp/btstack")
sh("nohup /data/local/tmp/btstack </dev/null > /data/local/tmp/bt.out 2>&1 &")
time.sleep(2)

out = sh("cat /data/local/tmp/bt.out")
known = {}
for line in out.splitlines():
    m = re.match(r"(MAIN|TOP|MID|LEAF)\s+(0x[0-9a-f]+)", line)
    if m:
        known[m.group(1)] = int(m.group(2), 16)
print("planted:", {k: hex(v) for k, v in known.items()})

nm = subprocess.run(["aarch64-linux-gnu-nm", "btstack"],
                    capture_output=True, text=True).stdout
main_off = next(int(l.split()[0], 16) for l in nm.splitlines()
                if l.split()[-1] == "main")
load = known["MAIN"] - main_off
loop_addr = load + 0x18F8 + 0x30

pid = sh("pidof btstack").split()[0]
frames = hook.watcher.backtrace(pid, loop_addr, secs=8, depth=16)
print(f"\narming at leaf+0x30 = {loop_addr:#x}")
print(f"frames recovered: {[hex(f) for f in frames]}")

def inside(addr, fn, tol=0x200):
    return abs(addr - known[fn]) < tol

checks = [
    ("frame 0 in MIDDLE", inside(frames[0], "MID") if len(frames) > 0 else False),
    ("frame 1 in TOP", inside(frames[1], "TOP") if len(frames) > 1 else False),
    ("frame 2 in MAIN", inside(frames[2], "MAIN") if len(frames) > 2 else False),
]
print()
for name, ok in checks:
    print(f"  {'ok ' if ok else 'FAIL'} {name}")
sh("pkill -9 -f btstack")

# ---------------------------------------------------------------- control
print("\n=== 2. control: a wrong address must yield NO frames ===\n")
sh("nohup /data/local/tmp/btstack </dev/null > /data/local/tmp/bt.out 2>&1 &")
time.sleep(2)
pid = sh("pidof btstack").split()[0]
bad = hook.watcher.backtrace(pid, 0xDEADBEEF00, secs=5, depth=16)
print(f"  frames at an address that never executes: {len(bad)}")
print(f"  {'ok -- the check can fail' if not bad else 'FAIL -- a bogus chain came back'}")
sh("pkill -9 -f btstack")

# ---------------------------------------------------------------- the game
print("\n=== 3. the game: who calls the physics step ===\n")
PKG = "com.miniclip.eightballpool"
# sh() returns stdout stripped; a single-line "pidof" answer is "<pid>", and a
# multi-line or empty one must not be coerced into a pid. Splitting and taking the
# first token is the only thing that survives both.
_pids = sh(f"pidof {PKG}").split()
gpid = _pids[0] if _pids else None
if not gpid or not gpid.isdigit() or gpid == "1":
    print(f"  the game is not running (pidof returned {sh(f'pidof {PKG}')!r}); skipped")
else:
    lo, hi = hook.device.text_range(gpid)
    print(f"  game pid={gpid}  engine text {lo:#x}..{hi:#x}")

    base = hook.device.engine_base(gpid)
    from predict_shot import find_step_and_fetch
    step, fetch = find_step_and_fetch(gpid, base)
    print(f"  step={step:#x}  fetch={fetch:#x}")

    # Picking the physics tid costs ~2 minutes (it probes ~280 threads). Not worth it
    # inside a smoke test, and guessing a tid produces a chain that is silent for a
    # reason that has nothing to do with the backtrace -- so it is left to the caller
    # rather than faked here.
    print(f"  arming needs a thread id: hook.tid = hook.thread_reaching(step)")
    print(f"  then: hook.watcher.backtrace(hook.tid, step, depth=16)")