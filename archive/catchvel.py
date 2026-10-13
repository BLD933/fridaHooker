"""Catch the engine computing a velocity, and read the field it actually uses.

WHY THIS REPLACES THE OLD STEP 3. That step looked for the aim direction in the shot
object. It failed for a reason that turned out to be more basic: +0x30 is not the velocity
field. Twelve `ldr d0, [x?, #0x30]` sites were probed during a real shot and all twelve
returned zero traps while the ball-fetch control returned 48. So every velocity write
this project has made went to some other double, which is why they were all discarded
within 3 ms and why the aim solver bisected a quantity the engine never reads.

So stop looking for the aim and go find the velocity where the engine really computes it.

METHOD. The per-ball integrator is the function step calls for each ball. It receives
x1 = the ball struct. During a shot, the engine computes the ball's velocity and stores
it. That store is what we want: at that instruction the value is in a register, and the
ball pointer tells us which struct got it.

Two addresses are involved:
  - the integrator ENTRY, to catch x1 = the ball and know we are in the right function
  - the store inside it, to read the computed velocity

Which store is unknown -- that is the thing being discovered. So trap the ENTRY first with
a wide register mask, confirm we are in the integrator during a shot, and take the
register values at that point. x1 must be a heap pointer that parses as a ball; if it does,
the shot is being set up on that ball and the registers are the inputs.

Then, once the velocity field is known, a second run reads the ball before and after to
confirm which offset changed.

REBASING. The addresses come from the Ghidra dump of a previous process (base
0x7885273000). The live process has its own base. The delta is applied here so nothing is
hardcoded, and printed so a mismatch is visible rather than silent.

NEEDS A HUMAN: fire one shot while the window is open.
Read-only apart from holding the gate, which the Gate harness releases.
"""
import struct
import sys
import time

sys.path.insert(0, "/home/bld/fridaHooker")
import predict_shot as P

GHIDRA_BASE = 0x7885273000
# per-ball integrator in the Ghidra image, captured from the disassembly of the call site
INTEGRATOR = 0x7888D071D0
# the ball fetch, used as CONTROL -- must fire while physics runs
FETCH = 0x7888D07F50

pid = P.sh(f"pidof {P.PKG}").split()[0]
base = P.engine_base(pid)
delta = base - GHIDRA_BASE
step, fetch_now = P.find_step_and_fetch(pid, base)
P.PHYS_TID, hits = P.pick_physics_tid(pid, base, step)

print(f"pid={pid}  base={base:#x}  ghidra base={GHIDRA_BASE:#x}  delta={delta}")
print(f"step={step:#x}  tid={P.PHYS_TID}")
print(f"integrator  {INTEGRATOR + delta:#x}  (file offset {INTEGRATOR:#x} + delta)")
print(f"control     {FETCH + delta:#x}\n")

if not P.sh(f"ls /proc/{pid}/task/{P.PHYS_TID}").strip():
    raise SystemExit("physics thread gone -- the game relaunched mid-setup")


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
        for k in ("x0", "x1", "x2", "x3", "x8", "x9", "x19", "x20", "x21",
                  "x22", "d0", "d1"):
            if f"{k}=" in line:
                try:
                    got[k] = int(line.split(f"{k}=")[1].split()[0], 16)
                except ValueError:
                    pass
    return n, got


with P.Gate(pid, secs=600, verbose=False) as g:
    print(f"gate open, array {g.arr:#x}", flush=True)

    # CONTROL first. If this is silent nothing below means anything.
    cn, _ = trap(FETCH + delta, 6, 0x100)
    print(f"\nCONTROL ball fetch: {cn} traps in 6 s"
          f"{'' if cn > 0 else '   <-- SILENT, aborting'}", flush=True)
    if cn <= 0:
        raise SystemExit("control silent; aborting rather than report nonsense")

    print("\n>>> FIRE ONE SHOT NOW <<<\n", flush=True)

    # x0..x3 (the args) plus x19/x20/x21/x22 (callee-saved, commonly the ball pointer)
    mask = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 19) | (1 << 20) \
        | (1 << 21) | (1 << 22)
    n, regs = trap(INTEGRATOR + delta, 30, mask)
    print(f"integrator entry: {n} traps in 30 s", flush=True)

    if n <= 0:
        print("\nthe integrator entry did not fire. Either the address is stale for this")
        print("build, or the per-ball call path differs. The control proves physics ran,")
        print("so this is about the address, not about the physics being idle.")
        raise SystemExit(1)

    print("\nregisters at the integrator entry:")
    for k in sorted(regs, key=lambda s: int(s[1:])):
        v = regs[k]
        note = ""
        if P.MIN_POS <= v <= P.MAX_POS:
            note = "  (heap pointer)"
            try:
                b = P.parse_ball(P.read_mem(pid, v, P.BALL_SIZE))
                if abs(b["halfw"] - 136.0) < 1e-6:
                    note += f"  <- IS A BALL: id={b['id']} " \
                            f"pos=({b['x']:.2f},{b['y']:.2f}) state={b['state']}"
            except Exception:
                pass
        print(f"  {k:<4} = {v:#018x}{note}")

    balls = [v for v in regs.values() if P.MIN_POS <= v <= P.MAX_POS]
    for v in balls:
        try:
            b = P.parse_ball(P.read_mem(pid, v, P.BALL_SIZE))
            if abs(b["halfw"] - 136.0) < 1e-6:
                print(f"\nfound a ball in the registers at {v:#x}: id={b['id']}")
                print(f"  its +0x30 currently reads "
                      f"({P.parse_ball(P.read_mem(pid, v, P.BALL_SIZE))['vx']:.4f},"
                      f" {P.parse_ball(P.read_mem(pid, v, P.BALL_SIZE))['vy']:.4f})")
                print("\n  next step: trap again during a shot and compare this ball's")
                print("  full struct before and after, to see which offset the engine")
                print("  actually writes. That is the velocity field.")
                break
        except Exception:
            continue

print("\nrestored by the Gate harness")