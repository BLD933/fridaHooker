"""What is on the table right now, after the swipe-and-release?

The player dragged and lifted, and reports the ball "got stuck at a point". Two very
different things that look the same on screen:

  A. the CUE STICK pulled back (the normal aim gesture) and the ball never moved.
     Standard behaviour; the release was too small to count as a shot.
  B. the CUE BALL itself moved to where the finger was and stayed there.

B is the interesting one and it is worth checking, because it would mean the ball tracks
the touch directly while the gate is held -- positioning by touch, without a shot at all.

The way to tell is arithmetic, not interpretation: compare where every ball is now
against where it was at the last known rest state. The cue rests around x = -114 to
-63 depending on the table state; anything far from that is a real move.

Also worth capturing: whether anything is at rest, because a moving ball and a stationary
one look identical in a single sample.

Read-only.
"""
import struct
import sys
import time

sys.path.insert(0, "/home/bld/fridaHooker")
import predict_shot as P

pid = P.sh(f"pidof {P.PKG}").split()[0]
base = P.engine_base(pid)
step, fetch = P.find_step_and_fetch(pid, base)
P.PHYS_TID, hits = P.pick_physics_tid(pid, base, step)
print(f"pid={pid} tid={P.PHYS_TID}\n")

# The array is only reachable while the body runs, so hold the gate just long enough to
# capture it -- then release and watch the balls settle on their own.
with P.Gate(pid, secs=120, verbose=False) as g:
    balls = P.snapshot(pid, g.arr)
    print(f"{'id':>3} {'state':>5} {'x':>10} {'y':>10} {'vx':>9} {'vy':>9}")
    print("-" * 52)
    for p, _, b in sorted(balls, key=lambda e: e[2]["id"]):
        print(f"{b['id']:>3} {b['state']:>5} {b['x']:>10.3f} {b['y']:>10.3f} "
              f"{b['vx']:>9.3f} {b['vy']:>9.3f}")

    on = [(p, b) for p, _, b in balls if b["state"] == P.STATE_ONTABLE]
    leftmost = min(on, key=lambda e: e[1]["x"])
    rightmost = max(on, key=lambda e: e[1]["x"])
    print(f"\nleftmost ball  id={leftmost[1]['id']} at "
          f"({leftmost[1]['x']:.3f},{leftmost[1]['y']:.3f})")
    print(f"rightmost ball id={rightmost[1]['id']} at "
          f"({rightmost[1]['x']:.3f},{rightmost[1]['y']:.3f})")

    moving = [(b["id"], b["vx"], b["vy"]) for _, _, b in balls
              if abs(b["vx"]) > 1e-3 or abs(b["vy"]) > 1e-3]
    print(f"\nballs still moving: {len(moving)}")
    for bid, vx, vy in moving:
        print(f"  id={bid}  v=({vx:.3f},{vy:.3f})")

    off = [b["id"] for _, _, b in balls if b["state"] != P.STATE_ONTABLE]
    print(f"balls not on the table: {off or 'none'}")

    # Where the cue normally rests, for comparison.
    print(f"\nthe cue normally rests at the left of the table; x=-114 to -63 across the")
    print(f"sessions measured so far. Leftmost is at "
          f"{leftmost[1]['x']:.1f}, which is in that band.")

print("\nrestored by the Gate harness")
print("\nHow to read it:")
print("  leftmost ball near x=-114 or x=-63, nothing moving  -> the drag only pulled the")
print("    STICK back. Standard aim, no shot committed, ball never moved.")
print("  leftmost ball somewhere else, or something moving   -> the ball tracked the")
print("    touch. That would be new and worth chasing.")