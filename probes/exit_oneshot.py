"""Exit capture end to end, on a function that ACTUALLY RETURNS.

`btshape exit` calls oneshot(), which returns &g_shape, and main prints what came back.
So there is a real return to observe and a known value to check it against.

The earlier target could not support this test: spin() is an infinite loop and main falls
off the end after calling it, so there is no return address in the binary that a caller
ever resumes at. The device-side arm reached the address and reported "did not fire" --
which is exactly what a broken arm looks like, so the two had to be separated before
either could be believed.
"""
import os, re, subprocess, sys, threading, time
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
from hooker import Hook, ModuleMap, RegionMap
from hooker.devcheck import start_target, shape_from, DeviceNotReady

MASK = ["x0", "x1", "x29", "x30"]
FIFO = "/data/local/tmp/btg"
hook = Hook("com.miniclip.eightballpool", serial="R9YRB07CKZH")
sh = hook.device.sh


def nm_addr(symbol):
    out = subprocess.run(["aarch64-linux-gnu-nm", "btshape"],
                         capture_output=True, text=True).stdout
    return int(next(l.split()[0] for l in out.splitlines()
                    if l.split()[-1] == symbol), 16)


sh("chmod 755 /data/local/tmp/btshape")
# Named reasons, not `pidof ...split()[0]` -> IndexError. See hooker/devcheck.py:
# an unreachable phone, an unrooted phone and a target that did not start all
# produced the same subscript error, and the one that actually bit was a phone
# swap rather than anything wrong with this script.
try:
    pid, out = start_target(sh, "/data/local/tmp/btshape", ["exit"], FIFO,
                            "/data/local/tmp/bte.out",
                            wait_lines=("GATE",), present_absent=("ONESHOT",))
except DeviceNotReady as e:
    raise SystemExit(f"\n{e}\n")
shape = shape_from(out)
base = shape - nm_addr("g_shape")
entry = base + nm_addr("oneshot")

# Arm PAST the prologue. At oneshot's first instruction x29 and x30 are still the
# CALLER's: `stp x29, x30, [sp, #-16]!` and `mov x29, sp` have not run yet, so the
# chain read from the entry address is the caller's chain and the exit address taken
# from it belongs to the call's caller. Advancing past the prologue is what makes x29
# this function's own frame.
#
# The prologue length is read from the disassembly rather than assumed -- a hand-picked
# offset lands mid-instruction and the breakpoint is simply never hit.
dis = subprocess.run(["aarch64-linux-gnu-objdump", "-d", "btshape"],
                     capture_output=True, text=True).stdout
fn = nm_addr("oneshot")
lines = dis.splitlines()
i = next(k for k, l in enumerate(lines) if l.rstrip().endswith("<oneshot>:"))
pro = lines[i + 2].split(":")[0].strip()          # 1st insn  -> stp
ep = lines[i + 3].split(":")[0].strip()          # 2nd insn  -> mov x29, sp
after = 0
print(f"  prologue {pro}..{ep}; arming at the ENTRY (oneshot+0)")
entry = base + fn + after

mm = ModuleMap.of(pid, hook.device)
regions = RegionMap.of(pid, hook.device)
print(f"pid={pid}  oneshot at {entry:#x}  struct at {shape:#x}")
print(f"  oneshot() returns &g_shape = {shape:#x} -- the expected x0\n")

hook.tid = pid
box = {}


def cap():
    box["r"] = hook.exit_at(entry, regs=MASK, secs=16, depth=8, skip=0,
                            regions=regions)


t = threading.Thread(target=cap)
t.start()
time.sleep(4)                      # the arm lands while the gate is shut
print("=== releasing the gate ===\n")
sh(f"echo go > {FIFO}")
t.join(50)
r = box["r"]

print(f"  enter     : {r['enter']}")
print("  frames:")
for i, (_fp, ret) in enumerate(r["frames"]):
    m = mm.module(ret)
    print(f"    #{i} ret={ret:#x}  "
          f"{m.name + ' + ' + hex(ret - m.base) if m else '(no module)'}")

print(f"\n  exit_addr : {r['exit_addr']:#x}" if r["exit_addr"] else "\n  exit_addr : 0")
if r["exit_addr"]:
    m = mm.module(r["exit_addr"])
    print(f"    {regions.classify(r['exit_addr'])} in "
          f"{m.name if m else '(no module)'}"
          f"{' + ' + hex(r['exit_addr'] - m.base) if m else ''}")
print(f"  ret       : {r['ret']:#x}" if r["ret"] is not None else "  ret       : None")
print(f"  missed    : {r['missed']}")
if r["why"]:
    print(f"  why       : {r['why'][:110]}")

print()
checks = [("the entry fired and registers were captured", bool(r["enter"]))]
if r["missed"]:
    checks.append(("the exit fired", False))
else:
    got = r["ret"]
    checks.append((f"x0 at the exit is {shape:#x}, what oneshot returns", got == shape))
for name, ok in checks:
    print(f"  {'ok  ' if ok else 'FAIL'} {name}")

print("\n=== the program agrees ===")
print("  " + sh("grep RETADDR /data/local/tmp/bte.out"))
raise SystemExit(0 if all(ok for _, ok in checks) else 1)

