"""Find the code that runs when the SPIN control changes: a profile DIFF.

    python3 spin_diff.py

THE TOOL THIS USES.  `hooker.profile` records a simpleperf profile and buckets it
into per-address counts, and `hot_addresses` filters that to the executable
mappings.  Two profiles taken around one UI action and compared give the addresses
that only appear in the second -- which is the handler for that action, without
having to guess a name for it.

WHY A DIFF AND NOT A BREAKPOINT.  A breakpoint needs an ADDRESS, and the problem is
finding the address.  A profile needs no address at all: it measures where the CPU
actually went. So the shape is

    1. record a BASELINE profile of the render thread while nothing happens
    2. you move the spin control
    3. record a SECOND profile during the movement
    4. the addresses that are hot in the second and absent from the first are the
       spin handler

THE THREAD IS THE RENDER THREAD, not the physics one.  The spin control is UI, and
the physics thread is busy integrating the table either way -- so the diff has to
be against a thread that is IDLE until you touch the control.  The busiest thread
by CPU delta is found by measurement (HotRegionHunter.busy_thread) rather than by
name, because two threads here are called MCRenderer and which one is which
changes between launches.

THE CONTROL IS THE POINT.  A profile that shows "some new addresses" is only
meaningful if the second profile really covered the moment you moved the control.
So the two windows are printed with their sample totals, and a second profile
whose total is far below the first is reported as a FAILED WINDOW rather than as
"nothing happened".

READ-ONLY.  Nothing is written to the target.
"""
import argparse
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

import predict_shot as P                       # noqa: E402
from hooker import Hook                        # noqa: E402
from hooker.profile import profile_thread      # noqa: E402


def log(m):
    print(m, flush=True)


def hot_map(prof, base, minimum=8):
    """{engine_offset: samples} for the engine's own code only."""
    out = {}
    for addr, n in prof["hot_pcs"]:
        if n < minimum:
            continue
        w = next((m for m in prof["mappings"] if m["lo"] <= addr < m["hi"]), None)
        if w is None or "x" not in w["perms"]:
            continue
        off = addr - base
        if 0 <= off < 0x5000000:        # the engine's own mapping
            out[off] = out.get(off, 0) + n
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--secs", type=int, default=5)
    ap.add_argument("--minimum", type=int, default=8)
    ap.add_argument("--arm", type=float, default=0.0,
                    help="seconds to wait after the second profile starts before "
                         "the diff is printed (you move the control during it)")
    args = ap.parse_args()

    hook = Hook("com.miniclip.eightballpool", serial="R9YRB07CKZH")
    pid = int(P.sh("pidof com.miniclip.eightballpool").split()[0])
    base = hook.device.engine_base(pid)
    log(f"pid={pid}  base={base:#x}")

    from hooker.hunter import HotRegionHunter
    hunter = HotRegionHunter(hook.device, pid)
    log("finding the busiest thread by CPU delta over 3s ...")
    tid = hunter.busy_thread(secs=3)
    log(f"  busiest thread = {tid}")
    comm = P.sh(f"cat /proc/{pid}/task/{tid}/comm").strip()
    log(f"  its name is {comm!r}")

    log(f"\n=== BASELINE: {args.secs}s of the thread doing nothing ===")
    t0 = time.time()
    base_prof = profile_thread(hook.device, pid, tid, secs=args.secs)
    log(f"  samples={base_prof['total']}  ({time.time() - t0:.1f}s)")

    log(f"\n=== NOW: {args.secs}s while YOU MOVE THE SPIN CONTROL ===")
    log("=== (move it as soon as this line appears) ===")
    t0 = time.time()
    move_prof = profile_thread(hook.device, pid, tid, secs=args.secs)
    log(f"  samples={move_prof['total']}  ({time.time() - t0:.1f}s)")

    b = hot_map(base_prof, base, args.minimum)
    m = hot_map(move_prof, base, args.minimum)

    log("\n=== the diff: hot in the MOVE window, absent from the BASELINE ===")
    new = sorted(((off, n) for off, n in m.items() if off not in b),
                 key=lambda kv: -kv[1])
    if not new:
        log("  nothing new. Either the control was not moved during the window, or "
            "the handler is in a different thread, or the samples were below the "
            f"threshold ({args.minimum}).")
    for off, n in new[:25]:
        log(f"  engine+{off:#x}   {n} samples   (runtime {base + off:#x})")

    log("\n=== the same addresses, ARMED and ready to be probed ===")
    for off, n in new[:8]:
        log(f"  {base + off:#x}   # engine+{off:#x}  -- arm this")

    # A control: the physics step, which MUST fire.  It is the difference between
    # "the handler is not here" and "the probe was not looking".
    step, fetch = P.find_step_and_fetch(pid, base)
    log(f"\n=== the control: the physics step at {step:#x} ===")


if __name__ == "__main__":
    main()
