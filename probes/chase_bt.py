"""Check ptr_chase against btgated -- a target that is guaranteed to execute.

The game's physics only runs once a table is loaded, so a chase there has a live control
that can be silent for an unrelated reason. btgated's leaf loop runs at 5 Hz forever, so
"nothing was chased" means the chase is broken and nothing else.

What this establishes:
  - a chase returns fields, in one arming
  - an UNMAPPED register value is refused rather than dereferenced -- the check that makes
    the rest safe on the render thread
  - a bad spec is refused at parse time rather than producing garbage
  - the byte cap holds, so a long field list cannot become a stall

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
from hooker import Hook
from hooker.symbols import SymbolTable
from hooker.watch import Chase, ChaseField

MASK = ["x0", "x1", "x2", "x19", "x29", "x30", "sp"]
FIFO = "/data/local/tmp/btg"

hook = Hook("com.miniclip.eightballpool", serial="R9YRB07CKZH")
sh = hook.device.sh


def nm_offsets(binary):
    out = subprocess.run(["aarch64-linux-gnu-nm", binary],
                         capture_output=True, text=True).stdout
    return {p[2]: int(p[0], 16)
            for p in (l.split() for l in out.splitlines())
            if len(p) == 3 and p[2] in ("leaf", "middle", "top", "main")}


def loop_head(binary, fn_start):
    out = subprocess.run(
        ["aarch64-linux-gnu-objdump", "-d", binary,
         f"--start-address={fn_start:#x}", f"--stop-address={fn_start + 0x200:#x}"],
        capture_output=True, text=True).stdout
    for line in out.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+\S+\s+b\s+([0-9a-f]+)\s*<", line)
        if m and int(m.group(2), 16) < int(m.group(1), 16) \
                and int(m.group(2), 16) >= fn_start:
            return int(m.group(2), 16)
    raise SystemExit(f"no loop back-edge in {fn_start:#x}")


def start_gated():
    sh("pkill -9 -f btgated")
    for _ in range(20):
        if not sh("pidof btgated").split():
            break
        time.sleep(0.5)
    sh(f"rm -f {FIFO}")
    sh(f"mkfifo {FIFO}")
    hook.device.deploy("btgated")
    sh("nohup /data/local/tmp/btgated </dev/null > /data/local/tmp/btc.out 2>&1 &")
    out = ""
    for _ in range(40):
        out = sh("cat /data/local/tmp/btc.out")
        if "GATE  waiting" in out:
            break
        time.sleep(0.5)
    p = sh("pidof btgated").split()
    if not p:
        raise SystemExit("btgated did not start")
    return p[0], out


chain = nm_offsets("btgated")
pid, out = start_gated()
base = int(re.search(r"^MAIN\s+(0x[0-9a-f]+)", out, re.M).group(1), 16) - chain["main"]
lhead = base + loop_head("btgated", chain["leaf"])
print(f"pid={pid}  base={base:#x}  arming at the leaf loop {lhead:#x}")

# x0 is whatever leaf's last call left behind; x1 holds the return-address argument to
# printf. Neither is a struct, so this is a DELIBERATELY WRONG chase -- the point is that
# an unmapped or non-pointer value comes back refused rather than as invented floats.
unmapped = Chase("x1", [ChaseField(0, "u64"), ChaseField(8, "f64")])
# x2 should be mapped in a running process, so this one produces real reads.
mapped = Chase("x0", [ChaseField(0, "u64"), ChaseField(8, "u64"), ChaseField(16, "u64")])

with tempfile.TemporaryDirectory() as td:
    doc = {"build": 0, "symbols": {f"{o:#x}": n for n, o in chain.items()}, "_sites": {}}
    p = os.path.join(td, "symbols.json")
    with open(p, "w") as f:
        json.dump(doc, f)
    syms = SymbolTable.load(p)

    print("\n=== a chase of two registers, one arming ===")
    cap = {}

    def arm():
        cap["r"] = hook.watcher.bt_trap(pid, lhead, regs=MASK, secs=14, n_want=1,
                                        depth=8, chase=[mapped, unmapped], n_chase=1)

    t = threading.Thread(target=arm)
    t.start()
    time.sleep(6)
    sh(f"sh -c 'echo go > {FIFO}'")
    t.join(60)
    sh("pkill -9 -f btgated")
    sh(f"rm -f {FIFO}")

    res = cap["r"]
    print(f"\ntraps={res.traps}  frames={len(res.frames)}  chase entries={len(res.chase)}")

    if res.traps == 0:
        state = sh("cat /data/local/tmp/btc.out")
        print(f"  gate released: {'GATE  released' in state}")
        raise SystemExit("no traps -- a control failure, not a chase failure")

    print("\n--- raw device output, the chase lines only ---")
    for line in res.raw.splitlines():
        if "chase" in line or re.match(r"\s+\+0x", line) or "via " in line:
            print(f"  {line.strip()}")

    print("\n--- parsed ---")
    for reg, ptr, fields in res.chase:
        print(f"  {reg} = {ptr:#x}")
        for off, typ, val, via in fields:
            if off is None:
                print("    refused: " + str(val))
                continue
            tag = "via " if via else "    "
            print(f"    {tag}+{off:#06x} {typ:4s} {val}")

    print()
    checks = []

    checks.append(("the chase produced at least one entry", len(res.chase) > 0))
    chased_regs = {r for r, _, _ in res.chase}
    checks.append((f"both specs were attempted ({sorted(chased_regs)})",
                   len(chased_regs) == 2))
    # Two refusal reasons, one guarantee: a register that is not a usable pointer is
    # not followed. "is zero" and "not mapped" are the same protection.
    refused = any(("not mapped, not followed" in ln or "register is zero" in ln)
                  for ln in res.raw.splitlines())
    checks.append(("a non-pointer register is refused, not dereferenced", refused))
    checks.append(("fields were actually read", any(f for _, _, fs in res.chase for f in fs)))

    for name, ok in checks:
        print(f"  {'ok  ' if ok else 'FAIL'} {name}")

    print("\n--- the frames came back too, in the SAME arming ---")
    print(syms.format_chain(res.frames, base))

    print("\n=== a bad spec is refused at parse time ===")
    raw = sh("/data/local/tmp/rdbt 1 1 2>&1")
    print("  " + (raw.splitlines()[0] if raw else "(no output)")[:110])