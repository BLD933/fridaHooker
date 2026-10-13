"""Diff EVERY ball across a shot, not just the one in the registers.

whichfield.py found zero changed offsets -- while the integrator fired 42 times, so it
was instrumenting the right function. The mistake was which ball: it took whatever
pointer x1/x0 held at the trap and diffed that. The integrator runs once per ball per
frame, so the trapped ball is an arbitrary one, usually not the one moving.

So diff all of them. Take a snapshot of every ball, fire, snapshot again, and report
every offset that moved in any ball. Then identify the moving ball by position -- the cue
starts leftmost -- and its velocity field is the offset whose magnitude decays while it
coasts.

This also settles whether +0x30 moves at all during a REAL shot, which the twelve dead
read sites already suggest it does not. If a different offset is the one carrying a
decaying pair, that is the velocity field and every earlier write was misaimed.
"""
import struct
import sys
import time

sys.path.insert(0, "/home/bld/fridaHooker")
import predict_shot as P

GHIDRA_BASE = 0x7885273000
FETCH = 0x7888D07F50
SZ = 0x180

pid = P.sh(f"pidof {P.PKG}").split()[0]
base = P.engine_base(pid)
delta = base - GHIDRA_BASE
step, _ = P.find_step_and_fetch(pid, base)
P.PHYS_TID, _ = P.pick_physics_tid(pid, base, step)
print(f"pid={pid} base={base:#x} delta={delta:#x} tid={P.PHYS_TID}\n", flush=True)


def trap(addr, secs, mask):
    out = P.sh(f"timeout {secs + 5} /data/local/tmp/rdwatch {P.PHYS_TID} {addr:x} "
               f"{mask:#x} {secs} 2 2>&1", timeout=secs + 20)
    if "traps=" not in out:
        return -1
    return int(out.split("traps=")[1].split()[0])


with P.Gate(pid, secs=900, verbose=False) as g:
    cn = trap(FETCH + delta, 6, 0x100)
    print(f"CONTROL: {cn} traps in 6 s", flush=True)
    if cn <= 0:
        raise SystemExit("control silent, aborting")

    addrs = sorted(g._gold)
    before = {p: P.read_mem(pid, p, SZ) for p in addrs}
    names = {p: P.parse_ball(g._gold[p])["id"] for p in addrs}

    cue = min(addrs, key=lambda p: P.parse_ball(g._gold[p])["x"])
    cb = P.parse_ball(g._gold[cue])
    print(f"cue is id {cb['id']} at ({cb['x']:.2f},{cb['y']:.2f}) @{cue:#x}")
    print(f"  +0x20 = ({cb['x']:.4f},{cb['y']:.4f})   +0x30 = "
          f"({cb['vx']:.6f},{cb['vy']:.6f})\n", flush=True)

    print(">>> FIRE ONE SHOT NOW <<<\n", flush=True)
    time.sleep(4.0)

    # sample every ball for two seconds
    series = {p: [] for p in addrs}
    t0 = time.time()
    while time.time() - t0 < 2.0:
        for p in addrs:
            b = P.read_mem(pid, p, SZ)
            if b is not None:
                series[p].append(b)
        time.sleep(0.03)

    print("did anything move at all?")
    any_moved = False
    for p in addrs:
        if len(series[p]) < 2:
            continue
        if any(series[p][0] != s for s in series[p][1:]):
            any_moved = True
            n = sum(1 for i in range(1, len(series[p])) if series[p][i - 1] != series[p][i])
            print(f"  id {names[p]:>2} @{p:#x}: changed {n} times")
    if not any_moved:
        print("  NOTHING moved on any ball. The shot did not happen, or the game")
        print("  reset the table. Re-run and fire earlier.")
        raise SystemExit(0)

    print("\noffsets that changed in the CUE, and their values over time:\n")
    cue_series = series[cue]
    changed = [o for o in range(0, SZ - 8, 8)
               if len({struct.unpack_from("<Q", s, o)[0] for s in cue_series}) > 1]
    print(f"  {len(changed)} offsets changed in the cue ball\n")
    print(f"  {'offset':>8}  {'first 6 values as doubles':<60}")
    for off in changed:
        vals = [struct.unpack_from("<d", s, off)[0] for s in cue_series[:6]]
        note = ""
        if off in (P.BALL_POS, P.BALL_POS + 8):
            note = "  <- BALL_POS"
        if off in (P.BALL_VEL, P.BALL_VEL + 8):
            note = "  <- assumed BALL_VEL"
        vs = "  ".join(f"{v:10.4g}" for v in vals)
        print(f"  +{off:#06x}  {vs}{note}")

    print("\noffsets that DECAY -- the signature of a velocity under drag:")
    for off in changed:
        mags = [abs(struct.unpack_from("<d", s, off)[0]) for s in cue_series]
        mags = [m for m in mags if m == m and m < 1e5]
        if len(mags) >= 3 and mags[-1] < mags[0] * 0.98:
            vs = "  ".join(f"{v:9.4g}" for v in mags[:6])
            print(f"  +{off:#06x}: {vs}")

    print("\noffsets in the cue that also moved in OTHER balls (shared physics state):")
    for p in addrs:
        if p == cue or len(series[p]) < 2:
            continue
        o2 = [o for o in changed
              if len({struct.unpack_from("<Q", s, o)[0] for s in series[p]}) > 1]
        if o2:
            print(f"  id {names[p]:>2}: +{', +'.join(hex(o) for o in o2)}")

print("\nrestored by the Gate harness")