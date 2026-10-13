"""Example: find a function, watch it, read its registers.

    python3 examples/find_and_watch.py

Shows the three steps that used to be copied around: locate by prologue, find the thread
that runs it, and capture registers at entry.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hooker import Hook

PKG = "com.miniclip.eightballpool"

# The physics step's prologue: stp x28, x27, [sp, #-0x20]!
PROLOGUE = "fd7bbda9"


def main():
    hook = Hook(PKG)
    step = hook.find_function(PROLOGUE)
    print(f"step at {step:#x}")

    for regs in hook.watch(step, regs=["x0", "x1"], secs=15):
        print("  " + "  ".join(f"{k}={v:#x}" for k, v in regs.items()))
        break
    else:
        print("the step did not fire -- wrong tid, or the game is not at a table")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())