"""Example: is this address live? With a control, so zero means something.

    python3 examples/probe_sites.py

The control is the point. Two candidate addresses returning zero means nothing unless an
address that MUST fire did fire -- and twice in this project a silent control turned a
broken probe into a confident conclusion about the game.

liveness() raises rather than returning zeros when the control is silent.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hooker import Hook
from hooker.gate import PhysicsGate

PKG = "com.miniclip.eightballpool"


def main():
    hook = Hook(PKG)
    step, fetch = hook.find_step_and_fetch()

    with hook.physics_gate(secs=120) as g:
        tid = hook.tid
        print(f"gate byte {g.addr:#x} held at {tid}")
        print(f"step {step:#x}  fetch {fetch:#x}  array {g.array:#x}")

        counts = hook.watcher.liveness(tid, [step, fetch], secs=8, control=fetch)
        print()
        for a, n in sorted(counts.items()):
            tag = "  <- control" if a == fetch else ""
            print(f"  {a:#x}: {n} traps{tag}")

    ok, bad = g.verify_restored()
    print(f"\nrestored {'cleanly' if ok else 'PARTIALLY'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())