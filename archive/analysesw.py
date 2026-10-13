"""Analyse the recorded snapshots: which offset is the velocity?

shotwatch.c caught an event after 1.6M passes and wrote 401 snapshots of every ball's
full 0x180-byte struct. The captured transition is a ball being destroyed -- its position
becomes an uninitialised-pattern double, which is what the pocket event looks like, and
154.950 is exactly where the engine parks pocketed balls.

What we want is not that. We want the offset that carries a velocity: two adjacent
doubles, decaying under drag while the ball coasts.

Analysis, in order of usefulness:

  1. every offset that changed at all, so the candidates are visible
  2. adjacent pairs that changed TOGETHER -- position does that, and so does velocity,
     but velocity also DECAYS
  3. offsets whose magnitude peaks then falls, which is the drag signature and is the
     thing that distinguishes velocity from position

The filter for junk: values like 1797693134862315708... are uninitialised memory, not
physics. Anything past 1e6 is discarded.

No guessing an offset this time -- the data names it.
"""
import struct
import sys

OUT = "/home/bld/.claude/jobs/3d85e4cf/tmp/sw.out"
BALL_SZ = 0x180
LIM = 1e6

snaps = {}
for line in open(OUT):
    p = line.split()
    if len(p) != 4 or p[0] != "SNAP":
        continue
    k = int(p[1])
    v = float(p[3])
    if v != v or abs(v) > LIM:
        continue
    snaps.setdefault(k, {})[int(p[2])] = v

keys = sorted(snaps)
print(f"{len(keys)} snapshots, {len(snaps[keys[0]])} offsets each\n")

if len(keys) < 3:
    print("not enough snapshots to diff")
    sys.exit(0)

# The device emits each ball's full struct per snapshot, in address order, so each ball
# occupies a distinct run of offsets. Recover the layout from the offset values present.
alloffs = sorted(snaps[keys[0]])
print(f"offset range {alloffs[0]:#x} .. {alloffs[-1]:#x}")

# Per-ball series: chunk the offsets into contiguous runs of BALL_SZ/8 = 48.
STRIDE = BALL_SZ // 8
chunks = {}
for o in alloffs:
    chunks.setdefault(o // STRIDE, []).append(o)
print(f"{len(chunks)} chunks of {STRIDE} offsets\n")

for ci in sorted(chunks):
    offs = chunks[ci]
    if len(offs) < STRIDE:
        continue
    base = offs[0]
    changed = []
    for o in offs:
        vals = [snaps[k].get(o) for k in keys]
        if any(v is None for v in vals):
            continue
        if len({round(v, 9) for v in vals}) > 1:
            changed.append(o)

    if not changed:
        continue

    print(f"=== chunk {ci} (offsets {base:#x}..) : {len(changed)} changed ===")
    for o in changed:
        vals = [snaps[k].get(o, 0.0) for k in keys]
        # peak then fall == a quantity decaying under drag
        mags = [abs(v) for v in vals]
        imax = mags.index(max(mags))
        tag = ""
        if imax not in (0, len(mags) - 1) and mags[imax] > 0 and mags[-1] < mags[imax] * 0.98:
            tag = "   <-- PEAKS THEN FALLS: velocity under drag"
        if 0 <= (o - base) < BALL_SZ:
            tag += f"   (ball offset +{o - base:#x})"
        head = "  ".join(f"{v:.4g}" for v in vals[:6])
        print(f"  +{o - base:#06x}: {head}{tag}")
    print()

print("=== what a velocity field looks like, for comparison ===")
print("  two ADJACENT doubles (+0x00 and +0x08 of a pair) that both peak then fall,")
print("  starting large and shrinking toward zero as drag takes the ball to rest.")
print("  Position also appears as an adjacent pair but only INCREASES in magnitude")
print("  during travel and then stops -- it does not decay.")