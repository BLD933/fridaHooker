"""Symbolize a real frame walk, against the engine.

The unit tests check the lookup RULES. Nothing so far has checked that a name this tool
produces describes a frame the game's own code was really in. That is the claim that
matters, so it gets tested on the live target rather than on btstack.

Two things must be true for a name to mean anything here, and both are checked:

  1. The address is inside the engine mapping. A frame outside it would be libc, and
     attributing that to an engine function is exactly the failure to avoid.
  2. The engine base used for the conversion matches the CURRENT launch. ASLR moves it
     every time, and a base from a previous run produces confident nonsense -- a name
     for the right offset applied to an address from the wrong launch.

The gate is held for the duration, because a silent probe means the physics was not
running and any frame walk from it is meaningless.

Read-only apart from the gate byte, which is restored on exit.
"""
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
from hooker import Hook
from hooker.symbols import table
import predict_shot as P                       # noqa: E402

PKG = "com.miniclip.eightballpool"
DEPTH = 24
REGS = ["x0", "x1", "x2", "x19", "x20", "x21", "x22", "x29", "x30", "sp"]

hook = Hook(PKG, serial="R9YRB07CKZH")
sh = hook.device.sh
syms = table()

print("=== 0. the table, and where it claims to apply ===")
print(f"  build {syms.build}, {len(syms)} entries\n")


def engine_maps(pid):
    out = sh(f"cat /proc/{pid}/maps | grep -i VHx1KJM")
    ranges = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 1:
            continue
        rng = parts[0].split("-")
        if len(rng) == 2:
            ranges.append((int(rng[0], 16), int(rng[1], 16)))
    return ranges


pid = sh(f"pidof {PKG}").split()
if not pid or not pid[0].isdigit():
    raise SystemExit(f"the game is not running (pidof said {sh(f'pidof {PKG}')!r})")
pid = pid[0]
print(f"=== 1. the engine mapping, this launch ===")
maps = engine_maps(pid)
for lo, hi in maps:
    print(f"  {lo:#x} .. {hi:#x}  ({hi - lo:#x})")
base = hook.device.engine_base(pid)
print(f"  base = {base:#x}")
print(f"  physics_step is at {base + 0x3A94DD4:#x}")

print("\n=== 2. every table entry must land inside THIS launch's mapping ===")
out_of_range = []
for off in syms.offsets():
    addr = base + off
    if not any(a <= addr < b for a, b in maps):
        out_of_range.append((off, addr))
for off, addr in out_of_range:
    print(f"  OUTSIDE  {off:#x} -> {addr:#x}   {syms.symbols[off]}")
print(f"  {'ok  ' if not out_of_range else 'FAIL'} "
      f"{len(syms.offsets()) - len(out_of_range)}/{len(syms.offsets())} entries map "
      f"inside the engine")

# WHAT STEP 2 DOES NOT PROVE, and it is worth being blunt about: an address landing inside
# a 70 MB mapping says nothing about whether the NAME belongs there. Every entry passes
# this check against a wrong build too, because a stale offset is still inside the same
# mapping. What would prove it is reading the instruction bytes at that offset and seeing
# the prologue -- there is no symbol table to compare against, so the code has to speak.
# btgated is where that check belongs: its addresses are derived from its own symbol
# table, so a name that disagrees with nm is a real disagreement.
print("\n  this does NOT check the names -- see symbols_check.py against btgated")

print("\n=== 3. walk the frames at physics_step ===")
tids = P.renderer_tids(pid)
print(f"  {len(tids)} threads in the process")
hit = sh(f"/data/local/tmp/tidscan {base + 0x3A94DD4:x} 3 {' '.join(tids)} 2>&1")
rows = re.findall(r"^TID (\d+) HITS (\d+)$", hit, re.M)
fired = sorted(((int(t), int(h)) for t, h in rows if int(h) > 0), key=lambda x: -x[1])
if not fired:
    # NOT a failure of this tool and NOT evidence that the physics is gone: the app was
    # launched 20 s ago and is very likely still on a menu, where the physics loop does
    # not run. A silent control means the measurement is void, and reporting a walk from
    # it would be a number with nothing behind it.
    print("  no thread reached physics_step in 3s.")
    print("  That is expected while the app is on a menu -- the physics loop does not run")
    print("  there. Getting here does NOT mean the symbolizer failed; it means there is")
    print("  nothing to walk yet. Enter a table first, then re-run.")
    raise SystemExit(2)
print(f"  threads reaching physics_step: {[(t, h) for t, h in fired[:5]]}")
ptid = str(fired[0][0])

res = hook.watcher.bt_trap(ptid, base + 0x3A94DD4, regs=REGS, secs=14, n_want=1, depth=DEPTH)
print(f"\n  traps={res.traps}  frames={len(res.frames)}")
if not res.frames:
    print("  no frames captured; not proceeding")
    raise SystemExit(1)

print("\n=== 4. the same frames, raw ===")
for i, (fp, ret) in enumerate(res.frames[:DEPTH]):
    inengine = any(a <= ret < b for a, b in maps)
    tag = "engine" if inengine else "other "
    print(f"  #{i:<2d} ret={ret:#18x}  {tag}  fp={fp:#x}")

print("\n=== 5. the same frames, symbolized ===")
print(res.chain(base))

print("\n=== 6. what the walk actually proved ===")
inside = [(ret, n) for _, ret, n in syms.symbolize_frames(res.frames, base)
          if n and any(a <= ret < b for a, b in maps)]
named = [n for _, _, n in syms.symbolize_frames(res.frames, base) if n]
print(f"  frames total:               {len(res.frames)}")
print(f"  attributed to a name:       {len(named)}")
print(f"  of those, inside the engine:{len(inside)}")

# The check that has to hold: EVERY name we print must be for an address that is actually
# inside the engine. A name on an address outside the mapping is a name we made up, and it
# is the failure this whole tool exists to avoid.
outside_named = [(ret, n) for _, ret, n in syms.symbolize_frames(res.frames, base)
                 if n and not any(a <= ret < b for a, b in maps)]
ok = not outside_named
print(f"  {'ok  ' if ok else 'FAIL'} no name attached to an address outside the engine "
      f"({len(outside_named)} bad)")
for ret, n in outside_named:
    print(f"    {ret:#x} labelled {n}")

if inside:
    print("\n  engine functions the walk passed through:")
    for ret, n in inside:
        print(f"    {n:<36s} ret={ret:#x}")
else:
    print("\n  NOTE: no frame landed inside the engine -- the chain left it immediately.")
    print("  A real result, not a failure, but it means these names are untested against"
          "\n  live engine frames.")