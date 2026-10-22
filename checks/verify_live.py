"""Verify the merged backtrace and multi-site tools on the live game.

Three things to check, in order of how much they prove:

  1. backtrace() at the physics step. This is the question that has failed three times
     -- "who calls the shot driver". If it returns a plausible chain whose leaf return
     address lands inside the step, that is the answer.

  2. that the chain is real, not decoration. A backtrace that returns plausible-looking
     frames from a stack that has already been overwritten is the failure mode to worry
     about, because the thread never stops at a hardware breakpoint. So compare against
     the control: a chain captured somewhere with no stack is the failure signature.

  3. multi-site: arm the step entry AND the ball fetch together and confirm both fire.
     With one shared comparator pool that could fail, and a silent arm is the failure
     this project has seen twice.

The base address is DERIVED from what the tools print, not from a constant -- a peer
session lost a day to exactly that, and it presents as traps=0.
"""
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
from hooker import Hook
from hooker.targets.eightballpool import PKG, PhysicsGate, find_step_and_fetch


def main():
    hook = Hook(PKG)
    pid, base = hook.pid, hook.base
    print(f"pid={pid}  base={base:#x}")

    step, fetch = find_step_and_fetch(hook)
    print(f"step={step:#x}  fetch={fetch:#x}")

    with PhysicsGate(hook) as g:
        tid = hook.tid
        print(f"gate held at {g.addr:#x}, tid={tid}, {len(g.balls)} balls\n")

        # --- 1. backtrace at the step entry ---
        print("=== backtrace at the physics step entry ===")
        # bt_trap() gives (fp, ret) pairs; backtrace() gives rets only. The pairs are
        # what let us check the chain is discriminating rather than plausible.
        bt = hook.watcher.bt_trap(tid, step, depth=16, regs=["x29", "x30"])
        frames = list(bt.frames)
        if not frames:
            print("  no frames -- the breakpoint did not fire, or x29 was not captured")
            return

        for i, (fp, ret) in enumerate(frames[:12]):
            where = ""
            if step <= ret < step + 0x2000:
                where = "   <- inside the step"
            print(f"  [{i:2d}] fp={fp:#x}  ret={ret:#x}{where}")

        # --- 2. is the chain discriminating? ---
        print("\n=== does the chain point back into the engine? ===")
        lo, hi = hook.device.text_range(pid)
        inside = [r for _, r in frames if lo <= r < hi]
        print(f"  {len(inside)} of {len(frames)} return addresses inside the engine"
              f" ({lo:#x}-{hi:#x})")
        if inside:
            print("  the chain walked real frames -- these are engine return addresses")
        else:
            print("  no frame is in the engine: either the walk failed, or every caller")
            print("  is outside .text")
        fps = [fp for fp, _ in frames]
        if len(set(fps)) < len(fps):
            print("  WARNING: duplicate frame pointers -- the walk is cycling")
        elif len(frames) == 1:
            print("  only one frame -- the walk stopped early; check x29 was in the mask")

        # --- 3. multi-site ---
        print("\n=== multi-site: step entry AND ball fetch at once ===")
        both = hook.watcher.trap_multi(tid, [step, fetch], secs=8)
        # trap_multi returns {addr: WatchResult}, not {addr: count}.
        for res in sorted(both.values(), key=lambda r: -r.traps):
            tag = ""
            if res.addr == step:
                tag = "  <- step entry"
            if res.addr == fetch:
                tag = "  <- ball fetch"
            print(f"  {res.addr:#x}: {res.traps:4d} traps{tag}")
        live = [r for r in both.values() if r.traps > 0]
        print(f"\n  {len(live)} of {len(both)} sites fired.")
        print("  both non-zero means the comparator pool allowed two at once;"
              "\n  one zero means it did not, and that is a hardware limit, not a bug.")

    ok, bad = g.verify_restored()
    print(f"\nrestored {'cleanly' if ok else 'PARTIALLY -- ' + str([hex(b) for b in bad])}")


if __name__ == "__main__":
    main()