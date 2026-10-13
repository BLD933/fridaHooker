"""Example: hold the physics gate, read the rack, inject an impulse, restore.

    python3 examples/physics_gate.py 250 0

The whole thing, and it is meant to be this short. Everything it does -- finding the
step, locating the gate byte, capturing the ball array, restoring every byte afterwards
-- used to be fifty lines copied between scripts.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hooker import Hook
from hooker.targets.eightballpool import PKG, PhysicsGate


def main():
    vx = float(sys.argv[1]) if len(sys.argv) > 1 else 250.0
    vy = float(sys.argv[2]) if len(sys.argv) > 2 else 0.0

    hook = Hook(PKG)
    print(f"pid={hook.pid}  base={hook.base:#x}")

    with PhysicsGate(hook) as g:
        print(f"gate byte {g.addr:#x} held; {len(g.balls)} balls; "
              f"step={g.step:#x} fetch={g.fetch:#x}")

        cue = g.cue()
        before = g.ball(cue)
        print(f"cue at ({before['x']:.3f}, {before['y']:.3f})")

        # hook.pid binds hook.memory, so no pid argument is needed.
        hook.memory.write_pair(cue + 0x30, vx, vy)
        back = hook.memory.read_pair(cue + 0x30)
        print(f"injected v=({vx:.1f}, {vy:.1f}) -> readback "
              f"({back[0]:.3f}, {back[1]:.3f})")

        import time
        time.sleep(3.0)
        after = g.ball(cue)
        print(f"after: ({after['x']:.3f}, {after['y']:.3f})  "
              f"moved {abs(after['x'] - before['x']):.1f} units")

    ok, bad = g.verify_restored()
    print(f"\nrestored {'cleanly' if ok else 'PARTIALLY -- ' + str([hex(b) for b in bad])}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())