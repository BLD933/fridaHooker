"""A POSITIVE CONTROL that a write watchpoint is alive -- from the SAME thread.

    python3 watch_live.py

WHY THIS EXISTS, and why the obvious control does not work.  `vel_watch.py` reported
"NOTHING wrote the cue's velocity" for 150 s, which is only a finding if the
watchpoint is alive.  The obvious control -- write the byte from the host -- is
INVALID: a write through /proc/<pid>/mem happens in the HOST's context, and a
hardware watchpoint is a per-thread debug register.  It fires only when the thread
that owns it performs the access.  So the host write is invisible to it, and a
control built that way fails for a reason that has nothing to do with the probe.

THE CONTROL HERE WRITES FROM THE PHYSICS THREAD, which is the only way to test it.
The payload calls the engine's OWN `setVelocity:` on the cue ball, on the physics
thread -- the same thread the watchpoint is armed on.  If the watchpoint is alive it
MUST fire, and the writer it reports is the setter's own implementation.

That makes this script three things at once:
  * a control on the watchpoint,
  * a control on the payload/call machinery,
  * a demonstration that the engine's own setter writes exactly where the engine
    reads it.

READ-ONLY apart from the deliberate control write.
"""
import os
import struct
import sys
import threading
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

import predict_shot as P                       # noqa: E402
from hooker import Call, Hook                  # noqa: E402

PKG = "com.miniclip.eightballpool"
F_VEL = 0x30
SET_VELOCITY = 0x2C49968


def log(m):
    print(m, flush=True)


def main():
    pid = int(P.sh(f"pidof {PKG}").split()[0])
    base = P.engine_base(pid)
    step, fetch = P.find_step_and_fetch(pid, base)
    log(f"pid={pid}  base={base:#x}  step={step:#x}")

    tids = P.renderer_tids(pid)
    hit = P.sh(f"/data/local/tmp/tidscan {step:x} 4 {' '.join(tids)} 2>&1")
    import re
    rows = [(int(t), int(h)) for t, h in re.findall(r"^TID (\d+) HITS (\d+)$", hit, re.M)]
    fired = sorted((r for r in rows if r[1] > 0), key=lambda x: -x[1])
    if not fired:
        raise SystemExit("no thread reaches the step -- not on a table")
    tid = fired[0][0]
    log(f"physics tid = {tid} ({fired[0][1]} hits)")

    hook = Hook(PKG, serial="R9YRB07CKZH")
    cue = int(sys.argv[1], 16) if len(sys.argv) > 1 else None
    if cue is None:
        raise SystemExit("usage: watch_live.py <cue_ball_address_hex>")
    target = cue + F_VEL
    log(f"watching {target:#x}  (cue + 0x{F_VEL:x})")

    # The watchpoint goes up FIRST, in a thread, and the control write happens while
    # it is up.  The call machinery freezes the physics thread, so the ordering has to
    # be: arm, wait for the arm to take, then call.
    result = {}

    def watcher():
        result["res"] = hook.watcher.watch_data(tid, target, length=8, mode="w",
                                                secs=25, n_want=8)

    th = threading.Thread(target=watcher)
    th.start()
    time.sleep(4)
    log("  the watchpoint should be up now; calling setVelocity: on the physics thread")

    c = Call(device=hook.device, pid=pid, tid=tid)
    try:
        g = c.gadget_in(region=(base, base + 0x4302000))
        log(f"  gadget {g:#x}")
        scratch = c._map_rwx(0x1000)
        P.write_mem(pid, scratch, struct.pack("<2d", 1234.5, -678.25))
        log(f"  calling setVelocity: (cue, 0, &vec) with vec=(1234.5,-678.25)")
        c.call(base + SET_VELOCITY, [cue, 0, scratch])
        log("  the call returned")
    except Exception as e:                          # noqa: BLE001
        log(f"  the call failed: {e}")
    finally:
        c.free()

    th.join(timeout=40)
    res = result.get("res")
    if res is None:
        raise SystemExit("the watchpoint produced no result")
    log(f"\ntraps={res.traps}")
    for line in res.raw.splitlines()[:20]:
        log("    " + line)

    if res.traps:
        log("\nTHE WATCHPOINT IS ALIVE: it caught a write from its OWN thread.")
        log("So a run of vel_watch.py that reports no write is a fact about the "
            "ENGINE, not the probe.")
    else:
        log("\nTHE WATCHPOINT IS DEAD even for its own thread's writes.")
        log("Every 'nothing wrote it' from this tool is worthless until this passes.")

    log(f"\n  the velocity now: "
        f"{struct.unpack('<2d', P.read_mem(pid, target, 16))}")


if __name__ == "__main__":
    main()
