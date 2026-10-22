"""Decode a real ball at a real trap, against the game.

The unit tests decode a scripted buffer. That proves the parser; it does not prove the
halfwidth validator accepts a genuine ball -- and a validator that is too strict is worse
than no validator, because it rejects the thing it exists to confirm.

So this arms IntegrateBall on the physics thread and asks for a typed decode. The
halfwidth must read ~136.0 and the state must be 1 (on table) or 4 (parked). If either
fails the decode says so, and that is the finding: not "the tool is broken" but "the
struct this register holds is not the ball we thought".

The chase_check.py script reads these same offsets by hand, so the numbers here are
checkable against what was already measured rather than against themselves.

Read-only.
"""
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
from hooker import Hook
from hooker.types import BALL, ArgSpec
import predict_shot as P                       # noqa: E402

PKG = "com.miniclip.eightballpool"
# x1 is the ball: IntegrateBall takes the ball struct in x1, which is what the
# halfwidth validator confirms rather than what a signature would say.
BALL_X1 = ArgSpec(BALL, arg_reg="x1", site="site")

hook = Hook(PKG, serial="R9YRB07CKZH")
sh = hook.device.sh

pids = sh(f"pidof {PKG}").split()
if not pids:
    raise SystemExit(f"{PKG} is not running (pidof said {sh(f'pidof {PKG}')!r}). "
                     f"Launch it and enter a table -- the physics loop does not run on "
                     f"a menu, and a zero here is a control failure, not a decode failure.")
pid = pids[0]
base = hook.device.engine_base(pid)
step = base + 0x3A94DD4
print(f"pid={pid}  base={base:#x}  physics_step={step:#x}")
print(f"decoding {BALL.name} (0x{BALL.size:x} bytes) from {BALL_X1.arg_reg}\n")

tids = P.renderer_tids(pid)
hit = sh(f"/data/local/tmp/tidscan {step:x} 3 {' '.join(tids)} 2>&1")
rows = [(int(t), int(h)) for t, h in re.findall(r"^TID (\d+) HITS (\d+)$", hit, re.M)]
fired = sorted((r for r in rows if r[1] > 0), key=lambda x: -x[1])
if not fired:
    raise SystemExit("no thread reached physics_step -- the app is very likely on a "
                     "menu. This is a CONTROL failure: nothing about the decode is "
                     "being tested yet.")
tid = str(fired[0][0])
print(f"physics thread: tid={tid} ({fired[0][1]} hits in 3s)\n")

res = hook.watcher.bt_trap(tid, step, regs=["x0", "x1", "x19", "x29", "x30", "sp"],
                           secs=12, n_want=1, depth=8, chase=BALL_X1, n_chase=1)

print(f"traps={res.traps}  frames={len(res.frames)}  chase entries={len(res.chase)}  "
      f"decodes={len(res.decoded)}")
print()
print("=== the raw chase ===")
for line in res.raw.splitlines():
    s = line.strip()
    if s.startswith("chase") or re.match(r"\+0x", s):
        print("  " + s)

print("\n=== the typed decode ===")
if not res.decoded:
    print("  nothing was decoded")
    raise SystemExit(1)

d = res.decoded[0]
print(f"  {d['reg']} = {d['ptr']:#x}")
print(f"  struct: {d['struct']}   site: {d['site']}")
print(f"  ok: {d['ok']}")
if not d["ok"]:
    print(f"  why: {d['why']}")
    print("\n  The validator refused this struct. That is the feature working: a wrong")
    print("  pointer that happens to be mapped would otherwise decode into a dozen")
    print("  plausible numbers.")
    raise SystemExit(1)

for k, v in d["fields"].items():
    if isinstance(v, float):
        print(f"    {k:10s} {v:.6f}")
    else:
        print(f"    {k:10s} {v}")

print()
checks = []
hw = d["fields"].get("halfwidth")
checks.append((f"halfwidth reads ~136.0 (got {hw})", hw is not None and abs(hw - 136.0) < 0.5))
st = d["fields"].get("state")
checks.append((f"state is 1 (on table) or 4 (parked), got {st}", st in (1, 4)))
checks.append((f"radius reads ~3.8 (got {d['fields'].get('radius')})",
               d["fields"].get("radius") is not None
               and abs(d["fields"]["radius"] - 3.8) < 0.1))
checks.append((f"ball_id in range (got {d['fields'].get('ball_id')})",
               0 <= (d["fields"].get("ball_id") or 0) < 16))

for name, ok in checks:
    print(f"  {'ok  ' if ok else 'FAIL'} {name}")

print("\n=== the same ball, typed vs the raw chase ===")
print("  chase_check.py reads +0x10/+0x20/+0x30 by hand and got halfwidth 136.0.")
print("  This decodes the same bytes into named fields and validates the struct, which")
print("  is what makes the number trustworthy rather than merely present.")

print(f"\n  validator state: {BALL.name} has a validator: {BALL.validator is not None}")
print(f"  fields: {len(BALL.fields)}  offsets: "
      f"{[hex(f.off) for f in BALL.fields]}")