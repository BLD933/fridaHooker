"""Which offset does the engine write to set a ball moving?

Established so far:
  - x1 at the per-ball integrator ENTRY is the ball struct, validated by halfwidth 136.0
  - the integrator runs (42 traps during a shot, control 48)
  - +0x30 is NOT the velocity field: twelve read sites, all silent, control firing

So trap the integrator entry and diff the ball struct across the shot. Whatever offset
changes is the one the engine drives. If the ball actually moves, that offset should
hold a velocity-like pair: two doubles of similar magnitude, decaying while the ball
coasts.

Nothing here is assumed. The diff decides.

Needs a human: fire one shot when prompted.
Read-only apart from the gate, which the harness releases.
"""
import struct
import sys
import time

sys.path.insert(0, "/home/bld/fridaHooker")
import predict_shot as P

GHIDRA_BASE = 0x7885273000
INTEGRATOR = 0x7888D071D0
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
               f"{mask:#x} {secs} 4 2>&1", timeout=secs + 22)
    if "traps=" not in out:
        return -1, {}
    n = int(out.split("traps=")[1].split()[0])
    got = {}
    for line in out.splitlines():
        if "ip=" not in line:
            continue
        for k in ("x0", "x1", "x2"):
            if f"{k}=" in line:
                try:
                    got[k] = int(line.split(f"{k}=")[1].split()[0], 16)
                except ValueError:
                    pass
    return n, got


with P.Gate(pid, secs=900, verbose=False) as g:
    cn, _ = trap(FETCH + delta, 6, 0x100)
    print(f"CONTROL: {cn} traps in 6 s", flush=True)
    if cn <= 0:
        raise SystemExit("control silent, aborting")

    cur = {p: P.parse_ball(g._gold[p]) for p in g._gold}
    rest = {}
    for p in g._gold:
        rest[p] = P.read_mem(pid, p, SZ)

    print("\n>>> FIRE ONE SHOT NOW <<<\n", flush=True)
    time.sleep(4)

    # Catch the integrator and grab the ball it is working on.
    n, regs = trap(INTEGRATOR + delta, 25, 0x1 | 0x2)
    print(f"integrator: {n} traps", flush=True)
    if n <= 0:
        raise SystemExit("integrator did not fire")

    ball = None
    for v in regs.values():
        if not (P.MIN_POS <= v <= P.MAX_POS):
            continue
        try:
            b = P.parse_ball(P.read_mem(pid, v, SZ))
            if abs(b["halfw"] - 136.0) < 1e-6:
                ball = v
                break
        except Exception:
            continue
    if ball is None:
        raise SystemExit("no ball in the registers at the integrator entry")
    print(f"ball at {ball:#x}", flush=True)

    # Sample the whole struct repeatedly over the next couple of seconds. The offsets
    # that move while the ball is in flight are the ones the engine drives.
    print("\nsampling the struct while the shot resolves\n", flush=True)
    samples = []
    t0 = time.time()
    while time.time() - t0 < 2.0:
        samples.append(P.read_mem(pid, ball, SZ))
        time.sleep(0.03)

    moved = []
    for off in range(0, SZ - 8, 8):
        vals = [struct.unpack_from("<Q", s, off)[0] for s in samples]
        if len(set(vals)) == 1:
            continue
        moved.append(off)

    print(f"{len(moved)} offsets changed while the ball was in flight:\n")
    print(f"  {'offset':>8} {'first':>14} {'last':>14}   as doubles")
    for off in moved:
        a = struct.unpack_from("<d", samples[0], off)[0]
        b = struct.unpack_from("<d", samples[-1], off)[0]
        note = ""
        if off in (P.BALL_POS, P.BALL_POS + 8):
            note = "  <- BALL_POS"
        elif off in (P.BALL_VEL, P.BALL_VEL + 8):
            note = "  <- the assumed BALL_VEL"
        elif abs(a) < 1e5 and abs(b) < 1e5 and (a != a or b != b):
            note = ""
        print(f"  +{off:#06x} {struct.unpack_from('<Q', samples[0], off)[0]:>14x} "
              f"{struct.unpack_from('<Q', samples[-1], off)[0]:>14x}   "
              f"{a:10.5g} -> {b:10.5g}{note}")

    # A velocity decays while the ball coasts: monotonic-ish and shrinking in magnitude.
    print("\ncandidates that look like a decaying velocity (magnitude falls over time):")
    for off in moved:
        vals = [abs(struct.unpack_from("<d", s, off)[0]) for s in samples]
        vals = [v for v in vals if v == v and v < 1e6]
        if len(vals) < 3:
            continue
        if vals[-1] < vals[0] and any(vals[i] >= vals[i + 1] for i in range(len(vals) - 1)):
            print(f"  +{off:#06x}: {[round(v, 3) for v in vals]}")

print("\nrestored by the Gate harness")