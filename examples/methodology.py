"""Example: measure something without producing a wrong answer.

    python3 examples/methodology.py

The point is not the answer, it is the shape. Every rule below was violated at least
once, and each violation produced a confident wrong conclusion that got committed
before something else contradicted it.

    from hooker import Method

    with Method(hook) as m:
        # 1. the control fires first, alone; if it does not, this RAISES
        # 2. a second breakpoint on this tid would raise
        # 3. returning None instead of a 0-trap result, so `if obs:` is correct
        obs = m.observe(hook.tid, addr, regs=["x8"], control=CONTROL)

Nothing here is required -- Watch and Gate still work standalone. Method is what
stops a measurement being reported when it measured nothing.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hooker import Method, Violation
from hooker.targets.eightballpool import PKG, PhysicsGate


def main():
    from hooker import Hook

    hook = Hook(PKG)
    print(f"pid={hook.pid}  base={hook.base:#x}")

    with PhysicsGate(hook) as g:
        # PhysicsGate has already set hook.tid
        # PhysicsGate already locates the ball fetch, and it is the address known to
        # fire whenever the physics loop runs -- which is exactly what a control is.
        CONTROL = g.fetch
        print(f"gate held; control (ball fetch) = {CONTROL:#x}\n")

        # --- what the game actually executes ---------------------------------
        candidates = [g.step, CONTROL + 4, CONTROL - 4, CONTROL + 0x10]
        print(f"probing {len(candidates)} candidate addresses...\n")

        with Method(hook) as m:
            # One observe() per candidate, sequential by construction. Each verifies
            # the control first, so a silent control aborts rather than producing a
            # table of zeros that reads like "this code never runs".
            live = []
            for c in candidates:
                obs = m.observe(hook.tid, c, regs=["x1"], control=CONTROL,
                                secs=4, what=f"candidate {c:#x}")
                if obs:                                  # None, not a zero
                    live.append((c, obs.traps))

        if not live:
            print("none of the candidates fired, and the control DID fire.")
            print("That is a real negative: this build does not execute them.")
            return 0

        print(f"{len(live)} of {len(candidates)} candidates execute:")
        for c, n in sorted(live, key=lambda e: -e[1]):
            print(f"  {c:#x}  {n} traps")

        # --- read a value back IMMEDIATELY -----------------------------------
        # Rule 4: a readback taken later cannot separate "rejected" from
        # "integrated". Write, read, and only then decide what it means.
        cue = g.cue()
        before = g.ball(cue)
        print(f"\ncue at ({before['x']:.3f},{before['y']:.3f})")

        with Method(hook) as m:
            hook.memory.write_pair(cue + 0x30, 120.0, 0.0)
            vx, vy = m.readback(hook, cue + 0x30)       # delay_s defaults to 0
            print(f"wrote (120.0, 0.0) -> readback ({vx:.6f}, {vy:.6f})")
            if vx != 120.0:
                print("  the write did not land at once -- that is a real answer about")
                print("  the field, not a tooling failure. Rule 4, honoured.")

            # To prove a value DECAYS rather than merely exists, wait deliberately.
            vx2, _ = m.readback(hook, cue + 0x30, delay_s=0.5)
            print(f"  after 0.5 s: ({vx2:.6f}, ...) -- decay is the velocity signature")

    ok, bad = g.verify_restored()
    print(f"\nrestored {'cleanly' if ok else 'PARTIALLY'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())