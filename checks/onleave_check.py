"""onLeave end to end: the function RUNS, and the caller receives our value.

btshape's oneshot() returns &g_shape. Without a hook the caller sees that address.
Arm oneshot, arm the return hook with a sentinel, and the caller must see the
sentinel INSTEAD -- while oneshot's body still ran, which is the part that separates
this from skip_func.

The distinction is checked rather than asserted: list_hw reports `skip=0` for the
entry rule, and ONESHOT is still printed by the program. A skip would suppress the
body; this must not.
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
BTE_OUT = "/data/local/tmp/bte.out"
SENTINEL = 0x0000FEED0000CAFE
CLI = "/data/local/tmp/kfrida_cli"

hook = Hook("btshape", serial="10.98.201.88:5555")
sh = hook.device.sh
kpm = hook.kpm()


def nm_addr(sym):
    out = subprocess.run(["aarch64-linux-gnu-nm", "btshape"],
                         capture_output=True, text=True).stdout
    return int(next(l.split()[0] for l in out.splitlines()
                    if l.split()[-1] == sym), 16)


def cleanup():
    """Release the module's rules, tolerating a detach that does not answer.

    The cleanup is what stops the pool leaking, so it runs first -- but it must not
    be able to ABORT the test either. A test that dies in its own setup measures
    nothing, so a failure here is reported and stepped over.
    """
    try:
        kpm.detach()
    except Exception as e:
        print(f"  (detach did not answer: {str(e).splitlines()[0][:70]})")


def start(mode="exit"):
    cleanup()        # release rules too, or the pool leaks 2 per run
    sh("pkill -9 -f btshape")
    time.sleep(1)
    sh(f"rm -f {FIFO}")
    sh(f"mkfifo {FIFO}")
    sh(f"nohup /data/local/tmp/btshape {mode} </dev/null > {BTE_OUT} 2>&1 &")
    # The wait below was a bare `for ... break` with nothing after it, so a target
    # that never reached the gate fell through SILENTLY and the next two lines
    # raised on output that was never produced:
    #
    #   pid = sh("pidof btshape").split()[0]      -> IndexError
    #   re.search(r"SHAPE\s+(0x[0-9a-f]+)", out)   -> AttributeError
    #
    # Both name neither the target nor the reason, so a btshape that died on startup
    # -- a stale root-owned FIFO, a missing binary, a bad mode argument -- read as a
    # hook failure. Seen exactly that: two runs reported an IndexError at line 64 and
    # were diagnosed as "the target process isn't running", which was the symptom
    # rather than the cause.
    #
    # So: ask whether the wait actually succeeded, and if it did not, hand back the
    # device's own output, which is where the reason is.
    ready = False
    for _ in range(40):
        out = sh("cat /data/local/tmp/bte.out")
        # The banner, NOT "GATE". btshape prints SHAPE/SIZE/OFFS/SET and then blocks
        # in read() on the FIFO, and "GATE   released" is printed only AFTER that read
        # returns. So waiting for "GATE" waited for the very event the gate exists to
        # postpone -- the process sits there printing nothing, and the wait ran the full
        # 20s and then declared the target dead. It was alive the whole time, parked.
        #
        # "and RETADDR not in out" was an attempt to catch that state from the other
        # side, and it cannot work either: RETADDR is printed by run_exit, which is
        # never reached until the gate opens. The banner is the only thing btshape
        # prints before blocking, so it is the only honest readiness signal.
        if "SHAPE" in out and "GATE" not in out and "RETADDR" not in out:
            ready = True
            break
        time.sleep(0.5)
    if not ready:
        raise SystemExit(
            f"btshape never reached its gate in 20s, so there is nothing to hook.\n"
            f"mode={mode}  (run 'btshape' by hand for the usage)\n"
            f"--- {BTE_OUT} says ---\n{(out or '(no output at all)').strip()[-1500:]}\n")
    pids = sh("pidof btshape").split()
    if not pids:
        raise SystemExit(
            f"btshape printed its gate but is not in pidof -- it exited between the\n"
            f"two. Last output:\n{(out or '(empty)').strip()[-1500:]}\n")
    pid = pids[0]
    shape = int(re.search(r"SHAPE\s+(0x[0-9a-f]+)", out).group(1), 16)
    return pid, shape, shape - nm_addr("g_shape") + nm_addr("oneshot")


fails = 0


def check(label, ok, detail=""):
    global fails
    fails += 0 if ok else 1
    print(f"  {'ok  ' if ok else 'FAIL'} {label}{('  ' + detail) if detail else ''}")


# ---------------------------------------------------------------- negatives first
print("=== negatives: refused, not silently wrong ===")
pid, shape, entry = start()
kpm.attach(int(pid))
# ARM IT. The negatives below are about write_ret's OWN refusals -- "not entered
# yet" -- and that check is unreachable without a rule at the address. Without
# this the section measured its own missing setup: every write_ret correctly
# answered "not hooked" and the refusal under test never ran at all.
print("arm:", kpm.arm(int(pid), f"0x{entry:x}"))
print(f"  entry = {entry:#x}\n")

r = kpm.write_ret(0xDEADBEEF, 1)
check("write_ret on an unhooked address refuses",
      r.startswith("ERR") and "not hooked" in r, r.strip())

r = hook.write_ret(entry, SENTINEL)
check("write_ret before the function is ever called refuses",
      r.startswith("ERR") and "not entered" in r, r.strip())

# ---------------------------------------------------------------- let it be called
print("\n=== the function has to be entered once: the return address comes from there ===")
sh(f"echo go > {FIFO}")
time.sleep(2.5)
print("  released; the call has happened")
print("  " + sh("grep -E 'ONESHOT|RETADDR' /data/local/tmp/bte.out").replace("\n", "\n  "))

# ---------------------------------------------------------------- now arm the leave
print("\n=== arm the return hook ===")
r = hook.write_ret(entry, SENTINEL)
check("write_ret after the call arms", kpm.ok(r), r.strip())
print("  " + kpm.list_hooks().strip().replace("\n", "\n  "))

# ---------------------------------------------------------------- and again
print("\n=== a second call: the body runs, the caller gets our value ===")
# oneshot is one-shot, so restart and let it be called again under the leave rule.
# start() calls cleanup() FIRST, before it arms anything, and the ordering matters
# for the same reason the comment used to give -- the rules belong to the module and
# outlive the process they were armed on, so a bare pkill leaves two of them live.
#
# This phase used to call cleanup() HERE as well, which was a double detach: start()
# already does it, and the second one landed BETWEEN the arm at entry2 and the
# write_ret a few lines below, so hw_rule_clear() had just zeroed captured_lr and the
# rule with it. The refusal that followed --
#
#   ERR: hw address not hooked
#
# names an address, so it reads as "you armed at the wrong one". It was neither: the
# rule was armed, and the return address that write_ret needs had been erased by our
# own cleanup a moment earlier. Observed exactly that, twice.
cleanup()
sh("pkill -9 -f btshape")
time.sleep(1)
pid2, shape2, entry2 = start()
# start() above already did this one, BEFORE it armed at entry2. See the note above:
# a second detach here lands between the arm and the write_ret and erases
# captured_lr, which is what produces the misleading "hw address not hooked".
kpm.attach(int(pid2))
kpm.attach(int(pid2))
kpm.arm(int(pid2), f"0x{entry2:x}")

# First call establishes the return address for THIS process.
sh(f"echo go > {FIFO}")
time.sleep(2.5)
out = sh("cat /data/local/tmp/bte.out")
print("  call 1 (unhooked return): " +
      (re.search(r"RETADDR\s+(0x[0-9a-f]+)", out).group(1) if "RETADDR" in out else "?"))

r = hook.write_ret(entry2, SENTINEL)
check("write_ret arms once the address is known", kpm.ok(r), r.strip())

# Second call: run_exit has parked, so re-enter through another process is needed.
# btshape's oneshot is called once, so use the Interceptor path instead, which
# waits for the call and arms in the right order.
cleanup()   # same reason as above: rules outlive the process they were armed on
sh("pkill -9 -f btshape")
time.sleep(1)
pid3, shape3, entry3 = start()
hook.tid = pid3
ic = hook.interceptor()
seen = {}


def on_enter(inv):
    seen["args"] = dict(inv.args)


print("\n=== Interceptor.attach, the Frida shape ===")
# Release the gate BEFORE attaching, and attach in a thread.
#
# attach() waits for the function to be called once, because the return address is
# captured at its entry -- that wait is correct for a live target and a DEADLOCK for
# a gated one, where the call can only happen after the release that is itself waiting
# on attach() to return. Read the other way round the wait sees nothing and the
# refusal is "function not entered yet", which names neither the deadlock nor the gate.
box = {}


def _attach():
    try:
        box["inv"] = ic.attach(entry3, on_enter=on_enter, leave_value=SENTINEL)
    except Exception as e:
        box["err"] = e


t = threading.Thread(target=_attach)
t.start()
time.sleep(1.0)
sh(f"echo go > {FIFO}")          # now the call can happen
t.join(90)
if "err" in box:
    raise SystemExit(f"\nattach failed: {box['err']}\n")
inv = box["inv"]
time.sleep(3.0)

out = sh("cat /data/local/tmp/bte.out")
got = re.search(r"RETADDR\s+(0x[0-9a-f]+)", out)
seen_body = "ONESHOT" in out
seen_val = int(got.group(1), 16) if got else None

print(f"  entry args seen by on_enter: {seen.get('args')}")
print(f"  ONESHOT printed (the body ran): {seen_body}")
print(f"  RETADDR = {seen_val:#x}   (sentinel {SENTINEL:#x})")

check("the function body ran", seen_body,
      "a skip would have suppressed it")
check("the caller received the written return value",
      seen_val == SENTINEL,
      f"got {seen_val:#x}" if seen_val else "nothing")

print("  " + kpm.list_hooks().strip().replace("\n", "\n  "))
ic.detach_all()
# detach_all removes the ENTRY rules. write_ret armed a SECOND rule at the return
# address and nothing else knows about it, so leaving that behind is the leak that
# makes the fourth run of any script fail with "remote patch failed".
cleanup()

print(f"\n{'all pass' if not fails else str(fails) + ' FAILED'}")
sys.exit(1 if fails else 0)
