"""Example: find live functions by prologue, then watch the ones that fire.

    python3 examples/find_and_watch.py

The honest shape of the problem. A prologue is NOT a unique key -- the engine's common
one matches 4,000+ functions -- so this does not pretend to "find the physics step". It
collects candidates and keeps the ones this target actually executes, which is the
discriminator that works.

For a KNOWN function, use the target's finder: find_step_and_fetch() checks the body for
a second instruction as well as the prologue.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hooker import Hook
from hooker.targets.eightballpool import PKG, find_step_and_fetch

PROLOGUE = "fd7bbda9"      # stp x28, x27 -- extremely common in this binary


def main():
    hook = Hook(PKG)
    print(f"pid={hook.pid}  base={hook.base:#x}")

    # The reliable way to get a KNOWN function.
    step, fetch = find_step_and_fetch(hook)
    print(f"step={step:#x} fetch={fetch:#x}")
    hook.tid = hook.thread_reaching(step)
    print(f"physics tid={hook.tid}\n")

    print(f"collecting candidates for {PROLOGUE}...")
    cands = hook.find_functions(PROLOGUE, limit=4000)
    print(f"  {len(cands)} candidates -- a prologue this common identifies nothing\n")

    print("probing the first 10 with the step as the control...")
    probe = cands[:10]
    live = hook.find_by_probe(probe, secs=4, control=step)
    print(f"  {len(live)} of {len(probe)} actually fire:\n")
    for addr, n in live:
        tag = "   <- this is the step" if addr == step else ""
        print(f"    {addr:#x}: {n} traps{tag}")

    print("\nwatching the step itself:")
    for regs in hook.watch_here(step, regs=["x0", "x1"], secs=15):
        print("  " + "  ".join(f"{k}={v:#x}" for k, v in regs.items()))
        break
    else:
        print("  no trap -- the game may have moved on")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())