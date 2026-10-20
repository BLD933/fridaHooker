"""Example 3: `Watch` and `Method` -- breakpoints, and observation with a control.

    python3 examples/03_watch_and_method.py

Watch is the perf_event_open layer: hardware breakpoints on the arm64 debug registers.
Nothing is written to the target's code, so this is the stealthy read path.

Method is Watch plus RULE 1: a control that must fire. Any conclusion of the form
"this did not fire" needs an address that MUST fire, because a zero is otherwise
ambiguous between "this code is cold", "the probe is broken", "the thread is wrong" and
"the process is gone" -- and those need four different responses.

`count()` therefore REQUIRES a control. The bare number lives at `count_unchecked()`,
so choosing the unverified option is a decision rather than a default.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hooker import Device, Hook, Method, Watch
from hooker.targets.eightballpool import PKG, CONTROL_LIB, CONTROL_SYM


def main():
    dev = Device()
    hook = Hook(PKG, serial=dev._adb[1] if len(dev._adb) > 1 else None)
    watch = Watch(dev)

    # The thread matters. On this game the physics runs on MCRenderer, and the tid
    # changes per launch -- so it is FOUND, not remembered.
    step = hook.base + 0x3A94DD4
    tid = hook.thread_reaching(step)
    print(f"pid={hook.pid} thread reaching the step: {tid}")

    # The FETCH is the ball array read, and it only runs when the gate is held -- the
    # physics body is skipped by one byte. So a control at the fetch is silent on an
    # idle table, and holding the gate is what makes it fire.
    fetch = hook.base + 0x3A94F50
    step = hook.base + 0x3A94DD4

    # --- a control that must fire ----------------------------------------------------
    # The STEP is entered even at rest (3 traps in 4s), so it is a control that works
    # without the gate. The FETCH needs the gate.
    raw = watch.count_unchecked(tid, step, secs=4)
    print(f"\ncount_unchecked(step) = {raw}   (the bare number, under a name that says so)")

    # count() REQUIRES a control. The control is an ADDRESS -- an address known to fire
    # -- and count() refuses to return a number it cannot trust.
    n = watch.count(tid, step, secs=4, control=step)
    print(f"count(step, control=step) = {n}   (a number with a control behind it)")

    # --- trap with registers ---------------------------------------------------------
    res = watch.trap(tid, step, ["x0", "x1"], secs=6, n_want=2)
    print(f"\ntraps={res.traps}  fired={res.fired}  slots={res.slot_order}")
    first = res.first()
    if first:
        print(f"  first hit registers: { {k: hex(v) for k, v in first.items()} }")

    # `.valid()` says WHY NOT TO BELIEVE IT, as a list of strings.
    problems = res.valid()
    print(f"  valid(): {problems if problems else 'no problems found'}")

    # --- Method: observation with a control --------------------------------------------
    # Method.observe() arms the control FIRST and refuses to report when the control is
    # silent. That check is what separates "this code does not run" from "this probe was
    # broken".
    #
    # The control here is the STEP, which fires on its own. Using the FETCH would be
    # silent without the gate, and a silent control makes the whole measurement void --
    # which is the point, demonstrated.
    #
    # The FETCH only runs while the gate is held -- the physics body is skipped by one
    # byte, so on an idle table the fetch is silent. That is not a broken probe; it is the
    # designed idle state. Hold the gate and it fires.
    with hook.gate(fetch, 1) as g:
        g.require()
        try:
            with Method(hook) as m:
                obs = m.observe(tid, fetch, regs=["x8"],
                                control=step, control_secs=3)
                # observe() returns None -- not a zero-trap Observation -- when the target
                # never fired, so `if obs:` reads correctly and a zero cannot be mistaken
                # for data.
                if obs is None:
                    print("\nobservation: None -- the target did not fire")
                else:
                    print(f"\nobservation: fired={obs.fired} traps={obs.traps} "
                          f"control_traps={obs.control_traps}")
                    if obs.first():
                        print(f"  { {k: hex(v) for k, v in obs.first().items()} }")
        except Exception as e:
            # Violation is the expected outcome when the control is silent, and it is a
            # FEATURE: a void measurement is better than a confident wrong one.
            print(f"\nMethod refused the measurement: {type(e).__name__}: {e}")


if __name__ == "__main__":
    main()
