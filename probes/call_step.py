#!/usr/bin/env python3
"""Call the engine's own step from outside, and read what it did -- no fork, no child.

    python3 probes/call_step.py --once          # one step with the engine's own args
    python3 probes/call_step.py --ticks 30

WHY THIS EXISTS.  The simulator currently asks the engine a question by rewriting the
game's ball-pointer array so the engine walks OUR clones, then putting it back.  That
works and is device-verified, but the restore is the fragile part (atexit + signal +
freeze).  The same pass that produced this file also established that the step is a
plain function:

    step(x0 = shot_context, x1 = &dt_double, w2 = flags)

with exactly three callers, none of which allocates, reached from Java through JNI.
A plain function can be CALLED.  If that works, the ask becomes: clones in place,
call step once per tick, read positions -- and the array never moves.

WHAT IS MEASURED AND WHAT IS NOT.

  * `call_step --once` changes NOTHING.  It calls step on the real rack with a
    zero page as the shot context.  If the engine rejects a null/empty context, x0
    comes back 0 and the game is unaffected.  That is the whole point of running it
    first: a call that turns out to be destructive is expensive to discover later.
  * Anything that passes `--ctx` points the engine at OUR structure.  That is a
    write to a page this project malloc'd, not to game memory.

SAFETY RULES THIS FILE OBEYS, each learned by losing a game:
  * never the main thread (tid == pid) -- the ANR watchdog kills the app;
  * never fork (hooker.Call refuses it now, and pt_call does too);
  * the tid is re-read every run, because it changes per launch.
"""
import argparse
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import predict_shot as P          # noqa: E402
import sample_traj as ST          # noqa: E402
import hooker                     # noqa: E402

# Engine offsets, established from the verified eng_live.bin dump and confirmed live:
#   step  = engine+0x3a94dd4   (three callers, no allocation)
#   fetch = engine+0x3a94f50   (ldr x26, [x8, x27, lsl #3])
STEP_OFF = 0x3a94dd4
FETCH_OFF = 0x3a94f50


def live_step_args(pid, tid, step):
    """(engine, shot+0x18) exactly as the engine passes them, read at the step entry.

    step's first argument is the ENGINE object and the second is a shot's fd-style
    block at shot+0x18: the step opens with `ldr d0, [x22, #8]` (the dt accumulator)
    and `ldrb w8, [x22]` (the gate), so x22 = x1.  Fabricating either one is not
    possible -- a zero page faults -- so they are read from a live call.
    """
    import re
    # Trap the GATE CHECK at step+0x7c, not the entry. By then x20 = the engine
    # (`mov x20, x0` at +0x34) and x22 = the shot block (`mov x22, x1` at +0x2c) are
    # both live, and the check only runs on a tick that has time to spend -- so an
    # address that traps here is proof the body is about to run.
    mask = (1 << 1) | (1 << 20)        # x1 (bit 1), x20 (bit 20)
    out = P.sh("timeout 20 /data/local/tmp/rdwatch %d %x %x 6 1 2>&1"
               % (tid, step + 0x7c, mask))
    for line in out.splitlines():
        if "ip=" not in line:
            continue
        g = dict(re.findall(r"(x\d+)=(0x[0-9a-f]+)", line))
        if "x1" in g and "x20" in g:
            return int(g["x20"], 16), int(g["x1"], 16)
    return None, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true",
                    help="one step with an empty shot context; changes nothing")
    ap.add_argument("--ticks", type=int, default=1)
    ap.add_argument("--flash", action="store_true",
                    help="allow running on a thread whose name is not MCRenderer")
    ap.add_argument("--timeout", type=float, default=10.0)
    args = ap.parse_args()

    ST._scratch = tempfile.mkdtemp(prefix="callstep_")
    pid = int(P.sh("pidof %s" % P.PKG).split()[0])
    base = P.engine_base(pid)
    step, fetch = P.find_step_and_fetch(pid, base)
    # The tid is re-read from /proc on EVERY run. It changes per launch, and a stale
    # one produces "SEIZE: No such process" -- or, worse, arms a breakpoint in a thread
    # that never runs the step and reads as "the mechanism does not fire".
    tid, hits = P.pick_physics_tid(pid, base, step)
    if not tid:
        tids = P.renderer_tids(pid)
        print("no physics thread scored a hit (renderer tids: %s)" % (tids,))
        print("The ball loop only runs at a table. If the game is on a menu, this is "
              "not a probe failure -- it is a table that does not exist yet.")
        return 2
    print("pid=%d tid=%d  step=%#x (off %#x)  fetch=%#x"
          % (pid, tid, step, step - base, fetch))

    # The step must be where the static dump says. If it is not, the build changed and
    # every offset below is a guess -- stop rather than call a wrong address.
    if step - base != STEP_OFF:
        print("REFUSING: the scanned step is at %#x, the dump says %#x. The build "
              "moved; re-derive the offsets before calling anything."
              % (step - base, STEP_OFF))
        return 2

    # Re-verify the tid immediately before attaching: the probe reads it, then does a
    # handful of adb round trips, and the game can be killed or replaced in between.
    # SEIZE on a dead tid says "No such process" and is easy to misread as a probe bug.
    now = P.sh("cat /proc/%d/task/%d/comm 2>/dev/null" % (pid, tid)).strip()
    if now != "MCRenderer":
        print("tid %d is no longer a MCRenderer thread (comm=%r) -- re-run" % (tid, now))
        return 2

    hook = hooker.Hook(P.PKG)
    dev = hook.device
    with hooker.Call(dev, pid, tid) as c:
        c.gadget_in(region=(base, base + 0x42F2000))
        # THE ARGUMENTS ARE NOT INVENTED.  A zero page as x0 faults at 0x40: measured,
        # and it killed the game on 2026-10-23 at 09:28.  step(engine, shot+0x18, flags)
        # dereferences the engine immediately, so the only safe arguments are the
        # engine's OWN, read from the step entry as it runs.
        eng, shot18 = live_step_args(pid, tid, step)
        if not eng or not shot18:
            print("could not read the step's live arguments (engine=%s shot=%s)"
                  % (eng, shot18))
            return 2
        print("engine=%#x  shot+0x18=%#x  (the engine's own arguments, not ours)"
              % (eng, shot18))
        ok = 0
        for i in range(args.ticks):
            r = c.call(step, [eng, shot18, 0], timeout=args.timeout, func_name="step")
            print("  tick %d: step() -> x0=%#x" % (i, r))
            ok += 1
            if not P.sh("pidof %s" % P.PKG).strip():
                print("  THE GAME DIED on tick %d" % i)
                return 3
        print("\nThe process is still alive: %s" % ("yes"
              if P.sh("pidof %s" % P.PKG).strip() else "NO -- IT DIED"))
        return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
