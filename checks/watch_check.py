"""Does the watchpoint still work?  A positive control.

    python3 watch_check.py

WHY THIS EXISTS.  `vel_watch.py` reported "NOTHING wrote the cue's velocity" for
150 seconds.  That is only a finding if the watchpoint is alive -- and this project
has been burned five times by a probe that reports nothing and gets read as "the
engine does not do that".

So: arm a watchpoint on a byte, WRITE that byte from the host while it is armed, and
see whether it traps.  A host write is the simplest possible thing that must be seen:
it goes through the same store the engine's write would.

The same control, on the CUE BALL's velocity, so the address is the one the real
probe uses and the control proves the whole path -- the address, the alignment, the
thread, and the ring.

READ-ONLY apart from the deliberate control write, which writes a value the engine
overwrites on the next step.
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
from hooker import Hook                        # noqa: E402

PKG = "com.miniclip.eightballpool"
F_VEL = 0x30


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
        raise SystemExit("usage: watch_check.py <cue_ball_address_hex>")
    target = cue + F_VEL
    log(f"control write target = {target:#x}  (cue + 0x{F_VEL:x})")

    # The control write, 3 s after the watchpoint goes up.
    def poke():
        time.sleep(3)
        try:
            P.write_mem(pid, target, struct.pack("<d", 1234.5))
            log("  >>> the host wrote 1234.5 to the watched address")
        except Exception as e:                       # noqa: BLE001
            log(f"  >>> the host write failed: {e}")

    threading.Thread(target=poke, daemon=True).start()

    res = hook.watcher.watch_data(tid, target, length=8, mode="w", secs=12, n_want=8)
    log(f"\ntraps={res.traps}")
    for line in res.raw.splitlines()[:20]:
        log("    " + line)

    if res.traps:
        log("\nTHE WATCHPOINT WORKS: it caught the host's own write.")
        log("So a run that reports no write is a fact about the ENGINE, not the probe.")
    else:
        log("\nTHE WATCHPOINT IS DEAD: it did not catch a write it must have seen.")
        log("Every 'nothing wrote it' result from this tool is worthless until this "
            "passes.")


if __name__ == "__main__":
    main()
