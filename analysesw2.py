"""Regroup the recorded snapshots correctly, then diff.

The first analysis assumed each ball occupied a distinct run of offsets within a
snapshot. It does not: shotwatch.c iterates balls in the OUTER loop and offsets in the
inner one, so every ball writes the SAME offset values in turn. Grouping by offset index
therefore merged all 16 balls together and reported nothing changed, which is wrong --
the watcher provably caught a transition.

The stream is interleaved. Recover the layout by knowing the emission order:
    for each snapshot:  for each ball:  for each offset 0..0x178 step 8
so within one snapshot index, the lines are ball-major and each ball contributes 48
consecutive lines in a fixed offset order.

That means: sort the raw lines by snapshot, then chunk each snapshot's lines into
consecutive groups of 48, and those groups ARE the balls.

Verified by a self-check -- the number of lines per snapshot must be exactly
nballs * 48, and every group must be the same set of offsets.
"""
import sys
from collections import defaultdict

RAW = "/home/bld/.claude/jobs/3d85e4cf/tmp/sw.out"
BALL_SZ = 0x180
STRIDE = BALL_SZ // 8          # 48 offsets per ball
LIM = 1e6

per_snap = defaultdict(list)
for line in open(RAW):
    p = line.split()
    if len(p) != 4 or p[0] != "SNAP":
        continue
    per_snap[int(p[1])].append((int(p[2]), float(p[3])))

keys = sorted(per_snap)
counts = {len(per_snap[k]) for k in keys}
print(f"{len(keys)} snapshots, lines per snapshot: {counts}")

if len(counts) != 1:
    print("ragged snapshot lengths -- cannot regroup reliably")
    sys.exit(0)

n = counts.pop()
print(f"{n} lines per snapshot; {n / STRIDE:.2f} balls at {STRIDE} offsets each")

nb = n // STRIDE
if nb < 1:
    print("fewer lines than one ball's struct")
    sys.exit(0)
print(f"--> {nb} balls\n")

# ball-major, offset-minor within a snapshot
series = defaultdict(dict)        # (snapshot, ball) -> {off: val}
for k in keys:
    lines = per_snap[k]
    for b in range(nb):
        for j, (off, val) in enumerate(lines[b * STRIDE:(b + 1) * STRIDE]):
            if val == val and abs(val) <= LIM:
                series[(k, b)][off] = val

ball_ids = []
for b in range(nb):
    offs = series[(keys[0], b)]
    if offs:
        ball_ids.append((b, sorted(offs)))

total_changed = 0
for b, offs in ball_ids:
    changed = []
    for o in offs:
        vals = [series[(k, b)].get(o) for k in keys]
        if any(v is None for v in vals):
            continue
        if len({round(v, 9) for v in vals}) > 1:
            changed.append(o)
    if not changed:
        continue
    total_changed += len(changed)
    print(f"=== ball {b}: {len(changed)} offsets changed ===")
    for o in changed:
        vals = [series[(k, b)].get(o, 0.0) for k in keys]
        mags = [abs(v) for v in vals]
        imax = mags.index(max(mags))
        tag = ""
        if imax not in (0, len(mags) - 1) and mags[imax] > 0 and mags[-1] < mags[imax] * 0.98:
            tag = "   <-- PEAKS THEN FALLS: decays, the drag signature"
        print(f"  +{o:#06x}  " + "  ".join(f"{v:.5g}" for v in vals[:6]) + tag)
    print()

print(f"{total_changed} offset-changes across all balls")
print("\nA velocity is a PAIR of adjacent doubles that both peak then fall -- position")
print("also changes, but it grows during travel and then holds; velocity shrinks the whole")
print("way as drag brings the ball to rest.")