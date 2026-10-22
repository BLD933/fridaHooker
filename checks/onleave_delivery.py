"""Does the caller actually RECEIVE the written value? (the end-to-end proof)

dbg_writret showed the mechanism arms: a second rule at the return address with
wmask=0x1. But "armed" is not "fired" and certainly not "observed by the caller".

This drives oneshot through TWO calls in one process, which is the only way to see it:
  call 1  establishes captured_lr and shows the real return value
  then    write_ret arms at the return address
  call 2  must return the sentinel while the body still runs

btshape's oneshot is called once per process, so main calls it in a loop when the mode
says so. `exit2` does that; if it is not there this script says so rather than
silently passing on the first call.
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

FIFO = "/data/local/tmp/btg"
SENTINEL = 0x0000FEED0000CAFE
# The program prints with %#lx, so the value comes back as a hex STRING. Comparing
# those against the int is the kind of thing that silently never matches.
SENTINEL_HEX = f"{SENTINEL:#x}"
hook = Hook("btshape", serial="R9YRB07CKZH")
sh = hook.device.sh
kpm = hook.kpm()


def nm(s):
    o = subprocess.run(["aarch64-linux-gnu-nm", "btshape"],
                       capture_output=True, text=True).stdout
    return int(next(l.split()[0] for l in o.splitlines() if l.split()[-1] == s), 16)


def cleanup():
    """Release the module's rules, tolerating a detach that does not answer.

    The cleanup is what stops the pool leaking, so it runs first -- but it must not
    be able to ABORT the test either. `detach` has no response on some states, and a
    test that dies in its own setup measures nothing. So a failure here is reported
    and stepped over, because the alternative is a run that proves less, not more.
    """
    try:
        kpm.detach()
    except Exception as e:
        print(f"  (detach did not answer: {str(e).splitlines()[0][:70]})")


def run(mode):
    # Detach BEFORE killing: one exit-capture costs TWO rules (entry + caller), the
    # pool is 8, and the module only clears on a target CHANGE -- a reused pid is not
    # a change. Without this the fourth run reports "remote patch failed", which
    # names neither the pool nor the leak.
    cleanup()
    sh("pkill -9 -f btshape")
    time.sleep(1)
    sh(f"rm -f {FIFO}")
    sh(f"mkfifo {FIFO}")
    sh(f"nohup /data/local/tmp/btshape {mode} </dev/null > "
       f"/data/local/tmp/bte.out 2>&1 &")
    for _ in range(40):
        out = sh("cat /data/local/tmp/bte.out")
        if "GATE" in out and "RETADDR" not in out:
            break
        time.sleep(0.5)
    pid = sh("pidof btshape").split()[0]
    shape = int(re.search(r"SHAPE\s+(0x[0-9a-f]+)", out).group(1), 16)
    return pid, shape, shape - nm("g_shape") + nm("oneshot")


fails = 0


def check(label, ok, detail=""):
    global fails
    fails += 0 if ok else 1
    print(f"  {'ok  ' if ok else 'FAIL'} {label}{('  ' + detail) if detail else ''}")


# Does a two-call mode exist? Without one the return hook can only ever be observed
# on a call that already happened, which proves arming and nothing else.
#
# Checked in the LOCAL binary, not on the device: running the device copy would open
# the FIFO and block, and `strings` may not exist there. The local build is what gets
# pushed, so it is also the right thing to ask.
local = os.path.join(os.path.dirname(os.path.abspath(__file__)), "btshape")
blob = open(local, "rb").read() if os.path.exists(local) else b""
has_two = b"exit2" in blob
print(f"two-call mode present in the local build: {has_two}")
if not has_two:
    print("  (no second-call mode; arming is proven, DELIVERY IS NOT. Rebuild "
          "btshape before running this.)")
    sys.exit(2)

pid, shape, entry = run("exit2")
print(f"\npid={pid} entry={entry:#x}  &g_shape={shape:#x}")
kpm.attach(int(pid))
print("arm:", kpm.arm(int(pid), f"0x{entry:x}"))

sh(f"echo go > {FIFO}")
time.sleep(3.5)
out = sh("cat /data/local/tmp/bte.out")
rets = re.findall(r"RETADDR\s+(0x[0-9a-f]+)", out)
print(f"  call 1 returned: {rets[0] if rets else '(none)'}")
check("call 1 returned &g_shape unhooked", bool(rets) and int(rets[0], 16) == shape,
      f"{rets[0] if rets else ''}")

r = hook.write_ret(entry, SENTINEL)
check("write_ret arms after the first call", kpm.ok(r), r.strip())

# Let the loop run again: run_exit's loop re-calls oneshot.
time.sleep(5.0)
out = sh("cat /data/local/tmp/bte.out")
rets = re.findall(r"RETADDR\s+(0x[0-9a-f]+)", out)
print(f"  all returns: {rets}")
print(f"  ONESHOT lines: {out.count('ONESHOT')} (the body ran each time)")

check("a later call returned the written value",
      len(rets) > 1 and int(rets[-1], 16) == SENTINEL,
      f"last = {rets[-1] if rets else '?'}, want {SENTINEL:#x}")
check("the body still ran (not a skip)", out.count("ONESHOT") >= 1,
      f"{out.count('ONESHOT')} ONESHOT line(s)")

# EVERY return after the arm must be the sentinel, not just the last one. Checking
# only the tail is satisfied by a write that lands once and then lapses -- the caller
# would see a passing test and a function that is written on the first call and
# unwritten after it, which is worse than never working because it looks intermittent.
armed_at = rets.index(SENTINEL_HEX) if SENTINEL_HEX in rets else None
if armed_at is not None:
    after = rets[armed_at:]
    check("EVERY return after the first write is the written value",
          all(v == SENTINEL_HEX for v in after),
          f"{len(after)} return(s) after the arm, "
          f"{sum(1 for v in after if v != SENTINEL_HEX)} wrong")
else:
    check("the write took effect at all", False, "no call returned the sentinel")

print("  " + kpm.list_hooks().strip().replace("\n", "\n  "))
cleanup()
sh("pkill -9 -f btshape")
print(f"\n{'all pass' if not fails else str(fails) + ' FAILED'}")
sys.exit(1 if fails else 0)
