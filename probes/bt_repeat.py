"""Is the backtrace reliable, or did we get lucky once?

Two runs on the same call, same tid, same address:

  run A: 4 frames, monotonically increasing fp, 3 return addresses inside the engine
  run B: 1 frame whose "return address" is a stack address (0x78f9e45490)

That is not noise to average over -- it is two different answers about the same call.
Either the walk is racing the thread (it is a hardware breakpoint, so the thread KEEPS
RUNNING and the frames underneath are reused the moment the kernel eats the exception),
or run B hit a sample whose x29 was not yet a frame pointer.

So repeat it and look at the DISTRIBUTION rather than at one answer. A walk that is
sometimes deep and sometimes one frame is measuring something real about when the chain
is intact -- and depth over repeats is the honest statistic.

Also record, per run, whether the chain is self-consistent: fp strictly increasing and
every return address inside the engine's .text. A chain failing either is not a chain.
"""
import os
import sys
from collections import Counter

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
from hooker import Hook
from hooker.targets.eightballpool import PKG, PhysicsGate, find_step_and_fetch

RUNS = 8


def main():
    hook = Hook(PKG)
    pid, base = hook.pid, hook.base
    lo, hi = hook.device.text_range(pid)
    step, fetch = find_step_and_fetch(hook)
    print(f"pid={pid}  step={step:#x}  engine {lo:#x}-{hi:#x}\n")

    depths, chains = Counter(), []
    with PhysicsGate(hook) as g:
        tid = hook.tid
        print(f"gate held at {g.addr:#x}, tid={tid}\n")
        print(f"=== {RUNS} backtraces at the step entry ===\n")

        for i in range(RUNS):
            bt = hook.watcher.bt_trap(tid, step, depth=16)
            frames = list(bt.frames)
            depths[len(frames)] += 1

            monotonic = all(frames[j][0] < frames[j + 1][0]
                            for j in range(len(frames) - 1))
            in_engine = [r for _, r in frames if lo <= r < hi]
            sane = [r for _, r in frames if lo <= r < hi or r < lo]

            print(f"  [{i}] {len(frames):2d} frames  "
                  f"traps={bt.traps}  monotonic={monotonic}  "
                  f"in-engine={len(in_engine)}/{len(frames)}")
            for j, (fp, ret) in enumerate(frames[:6]):
                tag = "engine" if lo <= ret < hi else ("STACK?" if ret < lo else "other")
                print(f"        [{j}] fp={fp:#x} ret={ret:#x}  {tag}")
            chains.append(frames)
            print()

        print(f"=== depth distribution over {RUNS} runs ===")
        for d in sorted(depths):
            bar = "#" * depths[d]
            print(f"  {d:2d} frames : {depths[d]:2d}  {bar}")

        good = [c for c in chains
                if len(c) >= 2
                and all(c[j][0] < c[j + 1][0] for j in range(len(c) - 1))]
        print(f"\n  self-consistent chains (fp strictly increasing, depth>=2): "
              f"{len(good)}/{len(chains)}")

        if good:
            # Which return addresses recur? Those are the real callers.
            seen = Counter(r for c in good for _, r in c if lo <= r < hi)
            print(f"\n  engine return addresses across good chains:")
            for r, n in seen.most_common(8):
                print(f"    {r:#x}  x{n}")
        else:
            print("\n  no self-consistent chain -- the walk is not working here.")

    ok, bad = g.verify_restored()
    print(f"\nrestored {'cleanly' if ok else 'PARTIALLY'}")


if __name__ == "__main__":
    main()