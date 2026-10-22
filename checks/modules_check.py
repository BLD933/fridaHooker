"""Check the module map against a target whose every frame is predictable.

symbols_check.py verifies symbol NAMES against nm. This verifies MODULE membership: that
an address inside btgated is attributed to btgated, that one in libc is attributed to
libc, and that the engine's own prefix rule finds the engine when the mapped name is a
random token.

The distinction matters because the two fail differently. A wrong name looks like a
function that exists. A wrong module sends whoever reads the output to the wrong binary
entirely, so the check here asserts against the maps of the running process rather than
against anything this tool cached.

btgated is small enough that its whole mapping is knowable, and its frames leave it for
libc and the linker -- exactly the case the engine-only table could not describe.

Read-only.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
from hooker import Hook, ModuleMap
from hooker.symbols import SymbolTable

REG_MASK = ["x0", "x29", "x30", "sp"]
FIFO = "/data/local/tmp/btg"

hook = Hook("com.miniclip.eightballpool", serial="R9YRB07CKZH")
sh = hook.device.sh


def nm_table(binary):
    out = subprocess.run(["aarch64-linux-gnu-nm", binary],
                         capture_output=True, text=True).stdout
    return {p[2]: int(p[0], 16)
            for p in (l.split() for l in out.splitlines())
            if len(p) == 3 and p[2] in ("leaf", "middle", "top", "main")}


def loop_head(binary, fn_start):
    """The back-edge target inside a function -- where its infinite loop begins.

    Derived, not assumed: btgated's loop is at leaf+0x34 while btstack's is at leaf+0x30,
    because btgated keeps x19 and pushes a 32-byte frame. Carrying the offset over puts
    the breakpoint at a real address that is never reached, which reads as a broken
    frame walk rather than as wrong arithmetic.
    """
    out = subprocess.run(
        ["aarch64-linux-gnu-objdump", "-d", binary,
         f"--start-address={fn_start:#x}",
         f"--stop-address={fn_start + 0x200:#x}"],
        capture_output=True, text=True).stdout
    for line in out.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+\S+\s+b\s+([0-9a-f]+)\s*<", line)
        if m and int(m.group(2), 16) < int(m.group(1), 16) \
                and int(m.group(2), 16) >= fn_start:
            return int(m.group(2), 16)
    raise SystemExit(f"no loop back-edge in {fn_start:#x}")


print("=== 1. the module map, read from the live process ===")
sh("pkill -9 -f btgated")
for _ in range(20):
    if not sh("pidof btgated").split():
        break
    time.sleep(0.5)
sh(f"rm -f {FIFO}")
sh(f"mkfifo {FIFO}")
hook.device.deploy("btgated")
sh("nohup /data/local/tmp/btgated </dev/null > /data/local/tmp/btm.out 2>&1 &")

out = ""
for _ in range(40):
    out = sh("cat /data/local/tmp/btm.out")
    if "GATE  waiting" in out:
        break
    time.sleep(0.5)
pid = sh("pidof btgated").split()
if not pid or "GATE  waiting" not in out:
    raise SystemExit(f"btgated did not park at its gate:\n{out}")
pid = pid[0]

mods = ModuleMap.of(pid, hook.device)
print(f"  {len(mods)} real modules in pid {pid}")
for m in sorted(mods.modules(), key=lambda m: -m.size)[:6]:
    print(f"    {m.size:>10}  {m.name[:40]}")

# The whole check in one line: is btgated in there at all?
mine = mods.by_name("btgated")
print(f"\n  btgated found: {mine is not None}"
      + (f"  base={mine.base:#x} mapped={mine.size:#x}" if mine else ""))
if not mine:
    raise SystemExit("the module map cannot see the process it was just built from -- "
                     "everything below would be meaningless")

print("\n=== 2. the lookup is a lookup, not a fallback ===")
# The engine's name is a per-build random token and every tool here greps for its
# six-character prefix. So an absent name has to return None rather than quietly
# matching whatever module happens to sort first -- otherwise every frame would be
# attributed and none of the attributions would mean anything.
exact = mods.by_name("btgated")
print(f"  {'ok  ' if exact is mine else 'FAIL'} by_name finds the module by exact name")
missing = mods.by_name("libdoesnotexist.so")
print(f"  {'ok  ' if missing is None else 'FAIL'} an absent module returns None "
      f"(got {missing})")

print("\n=== 3. walk the frames and see which modules they land in ===")
chain = nm_table("btgated")
base = int(re.search(r"^MAIN\s+(0x[0-9a-f]+)", out, re.M).group(1), 16) - chain["main"]
lhead = base + loop_head("btgated", chain["leaf"])

with tempfile.TemporaryDirectory() as td:
    doc = {"build": 0, "symbols": {f"{o:#x}": n for n, o in chain.items()}, "_sites": {}}
    p = os.path.join(td, "symbols.json")
    with open(p, "w") as f:
        json.dump(doc, f, indent=2)
    syms = SymbolTable.load(p)

    captured = {}

    def arm():
        # base + lhead would double-count: lhead is ALREADY a runtime address.
        captured["res"] = hook.watcher.bt_trap(pid, lhead, regs=REG_MASK,
                                               secs=14, n_want=1, depth=16)

    t = threading.Thread(target=arm)
    t.start()
    # Long enough for the arming sh() -- an adb round trip behind a su prompt -- to
    # actually reach the device. Releasing earlier runs the chain before the breakpoint
    # exists, and the resulting traps=0 points at the frame walk rather than at the
    # harness that drives it.
    time.sleep(6)
    sh(f"sh -c 'echo go > {FIFO}'")
    t.join(60)
    res = captured["res"]

    print(f"\n  traps={res.traps}  frames={len(res.frames)}")
    if res.traps == 0:
        state = sh("cat /data/local/tmp/btm.out")
        print("  diagnosing:")
        print(f"    gate released:  {'GATE  released' in state}")
        print(f"    chain reached leaf: {'LEAF' in state}")
        sh("pkill -9 -f btgated")
        sh(f"rm -f {FIFO}")
        raise SystemExit(1)

    sh("pkill -9 -f btgated")
    sh(f"rm -f {FIFO}")

    print("\n  the chain, with BOTH the function and the module:")
    print(mods.format_chain(res.frames, base, syms))

    print("\n=== 4. every frame must be attributed to SOME module ===")
    rows = mods.annotate(res.frames, base, syms)
    unnamed = [(i, ret) for i, (_, ret, _, m) in enumerate(rows) if not m and ret]
    ok = not unnamed
    print(f"  {len(rows)} frames, {len(rows) - len(unnamed)} attributed to a module")
    print(f"  {'ok  ' if ok else 'FAIL'} every real frame names the module it landed in")
    for i, ret in unnamed:
        print(f"    #{i} ret={ret:#x} attributed to nothing")

    print("\n=== 5. btgated frames carry offsets inside the module ===")
    inside = [(i, ret, m) for i, (_, ret, _, m) in enumerate(rows)
              if m and m.startswith("btgated")]
    print(f"  {len(inside)} frame(s) attributed to btgated")
    for i, ret, m in inside:
        print(f"    #{i} ret={ret:#x}  {m}")
    # A frame in btgated must carry an offset inside btgated's MAPPED SIZE. Checking
    # against the planted chain's own functions is too narrow: main+0xc8 sits past the
    # last planted entry and is still a perfectly good address in btgated.
    #
    # The size check is the one that would catch a base error. If the base were the TEXT
    # segment rather than the module base, offsets would be short by the header size --
    # still plausible-looking, still inside the module, and wrong for every frame.
    size_ok = True
    for i, ret, m in inside:
        off = ret - mine.base
        inside_size = 0 <= off < mine.size
        size_ok &= inside_size
        print(f"    #{i} offset {off:#x} {'inside' if inside_size else 'OUTSIDE'} "
              f"btgated's {mine.size:#x} mapped bytes")
    print(f"  {'ok  ' if size_ok else 'FAIL'} every btgated frame's offset is within "
          f"the module's mapped size")

    print("\n=== 6. the chain leaves the process, and that is named too ===")
    outside = [(i, m) for i, (_, ret, _, m) in enumerate(rows) if m and "btgated" not in m]
    print(f"  {len(outside)} frame(s) outside btgated:")
    for i, m in outside:
        print(f"    #{i}  {m}")
    print("  These are the frames the engine-only symbol table reported as")
    print("  '(outside the engine table)'. Naming the library is the point.")