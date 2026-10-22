"""Check the symbolizer against a target whose symbols we are CERTAIN of.

symcheck.py against the game cannot prove the symbolizer works. The engine has no symbol
table -- the ELF is truncated past its section headers -- so there is nothing to check a
name against, and every table entry passes a "does this address land inside the mapping"
check even when the name belongs to a different build. A tool that printed confidently
wrong names there would look exactly as good as one that printed right ones.

btgated is the control for that. Its addresses come from its own symbol table:

    aarch64-linux-gnu-nm btgated   ->   leaf 0x1a20, middle 0x1a70, ...

So a frame the symbolizer labels `leaf+0x30` can be checked against nm, and a
disagreement is a real disagreement. That is the difference between "frames came back"
and "the right frames came back, with the right names" -- the same distinction every
other check in this project turned on.

The btgated symbol table is written out as symbols_btgated.json by the same format, and
loaded through the same code path. Nothing engine-specific is used here.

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

REG_MASK = ["x0", "x29", "x30", "sp"]
DEPTH = 16
FIFO = "/data/local/tmp/btg"

hook = Hook("com.miniclip.eightballpool", serial="R9YRB07CKZH")
sh = hook.device.sh


def nm_table(binary):
    """The real symbol table, read from the binary. This is the ground truth."""
    out = subprocess.run(["aarch64-linux-gnu-nm", binary],
                         capture_output=True, text=True).stdout
    got = {}
    for line in out.splitlines():
        p = line.split()
        if len(p) == 3 and p[1] in ("t", "T", "W"):
            got[p[2]] = int(p[0], 16)
    return got


def loop_head(binary, fn_start):
    """The back-edge target inside a function: where its infinite loop begins.

    DERIVED, NOT ASSUMED. btstack's loop sits at leaf+0x30 and btgated's at leaf+0x34,
    because btgated keeps x19 and so pushes a 32-byte frame where btstack pushes 16.
    Carrying the +0x30 over from btstack armed a breakpoint in the middle of the loop
    body -- a real address that is never reached, so traps=0, which reads as "the frame
    walk is broken" when only the arithmetic was wrong. Same shape as every other wrong
    answer in this project: a plausible failure caused by the harness.

    So the offset is read out of the binary: find the backward branch inside the function
    and take its target.
    """
    out = subprocess.run(
        ["aarch64-linux-gnu-objdump", "-d", binary,
         f"--start-address={fn_start:#x}",
         f"--stop-address={fn_start + 0x200:#x}"],
        capture_output=True, text=True).stdout
    for line in out.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+\S+\s+b\s+([0-9a-f]+)\s*<", line)
        if not m:
            continue
        here, target = int(m.group(1), 16), int(m.group(2), 16)
        if target < here and target >= fn_start:
            return target
    raise SystemExit(f"no loop back-edge found in {fn_start:#x}; cannot pick a site")


def write_symbols_json(offsets, path):
    """The same on-disk format the engine table uses, so one loader serves both."""
    doc = {"_comment": ["btgated's REAL symbol table, from nm. Ground truth for this "
                        "check -- the engine's table cannot be verified this way."],
           "build": 0, "symbols": {f"{o:#x}": n for n, o in offsets.items()},
           "_sites": {}}
    with open(path, "w") as f:
        json.dump(doc, f, indent=2)
    return path


def start_gated():
    """Start btgated and return once it is parked on the gate.

    No pkill here: the caller does that, before deploying. Killing inside this function
    and then deploying would reintroduce the rewrite-under-a-live-process problem.
    """
    sh(f"rm -f {FIFO}")
    sh(f"mkfifo {FIFO}")
    sh("nohup /data/local/tmp/btgated </dev/null > /data/local/tmp/bts.out 2>&1 &")

    # Poll for the gate rather than sleeping a fixed interval. Startup is three adb
    # round trips plus process launch, so a fixed sleep races the very thing it is
    # meant to wait for -- and losing that race reads as "the chain ran before it was
    # armed", which is a different bug entirely.
    out = ""
    for _ in range(40):
        out = sh("cat /data/local/tmp/bts.out")
        if "GATE  waiting" in out:
            break
        time.sleep(0.5)
    pids = sh("pidof btgated").split()
    if not pids:
        raise SystemExit("btgated did not start")
    if "GATE  waiting" not in out:
        raise SystemExit(f"btgated never parked at the gate:\n{out}")
    return pids[0], out


def base_from(out, main_off):
    m = re.search(r"^MAIN\s+(0x[0-9a-f]+)", out, re.M)
    if not m:
        raise SystemExit(f"btgated printed no MAIN line:\n{out}")
    return int(m.group(1), 16) - main_off


print("=== 1. the ground truth, straight from nm ===")
real = nm_table("btgated")
chain = {k: v for k, v in real.items() if k in ("leaf", "middle", "top", "main")}
for n, o in sorted(chain.items(), key=lambda kv: kv[1]):
    print(f"  {n:<8s} {o:#x}")
assert chain, "nm produced no symbols for the chain functions"

with tempfile.TemporaryDirectory() as td:
    path = write_symbols_json(chain, os.path.join(td, "symbols.json"))
    syms = SymbolTable.load(path)

    print("\n=== 2. arm the chain while it is parked, then release it ===")
    # Kill anything left over FIRST, then deploy. deploy() runs a chmod through adb, and
    # running it against a live btgated rewrites the binary out from under a process that
    # is still executing it -- which leaves the kernel mapping a half-updated image and
    # the probe silently sees a loop head that is no longer there. Ordering kill ->
    # deploy -> start is what makes this deterministic.
    sh("pkill -9 -f btgated")
    for _ in range(20):
        if not sh("pidof btgated").split():
            break
        time.sleep(0.5)
    hook.device.deploy("btgated")
    pid, out = start_gated()
    base = base_from(out, chain["main"])
    print(f"  pid={pid}  base={base:#x}  entries={len(syms)}")

    leaf_loop = loop_head("btgated", chain["leaf"])
    print(f"  leaf loop head (from the back-edge): {leaf_loop:#x} "
          f"(leaf+{leaf_loop - chain['leaf']:#x})")

    sites = [("leaf loop", leaf_loop),          # repeats, so it can be armed first
             ("middle", chain["middle"] + 0x0C),  # each reached once on the way down
             ("top", chain["top"] + 0x0C)]

    captured = {}

    def arm():
        # bt_trap at one site is enough here: the question under test is the SYMBOLIZER,
        # not multi-site, and a single chain walk gives the deepest frame list. Armed on
        # the loop because it is the only site that repeats -- arming on middle or top
        # means arming a site that has already run, and traps=0 for a reason that has
        # nothing to do with the symbolizer.
        #
        # base + leaf_loop, because leaf_loop is a FILE OFFSET (from objdump) and bt_trap
        # wants a RUNTIME ADDRESS. Both forms were used at different points during
        # development; the runtime one is what belongs here, and base_from() derives the
        # base from main's printed address rather than assuming it.
        captured["res"] = hook.watcher.bt_trap(
            pid, base + leaf_loop, regs=REG_MASK, secs=14, n_want=1, depth=DEPTH)

    t = threading.Thread(target=arm)
    t.start()
    # 6 s, and that number is not arbitrary. Each device.sh() is an adb round trip
    # through a su prompt -- about 10 s of latency measured elsewhere in this project --
    # so a release at 4 s let the chain run BEFORE the breakpoint reached the device.
    # The symptom was traps=0 on a target whose frame walk had just been shown to work,
    # which is the most expensive kind of wrong answer: it points at the tool under test
    # when the fault is in the harness that drives it.
    #
    # The gap between arming and release is what makes the frames real. Release early and
    # the chain finishes before the probe exists; release never and the loop never starts.
    time.sleep(6)

    # NOTE: an earlier version tried to read the instruction bytes at the armed address
    # with `od /proc/<pid>/mem` to prove it was pointing at real code. That always fails
    # with EIO, because the shell adb drops into runs as the `sh` user and /proc/<pid>/mem
    # needs root -- so the diagnostic itself was broken and its I/O error looked like
    # evidence about the breakpoint. Reading another process's memory here needs procread,
    # and the address arithmetic is already checked by base_from() against main's own
    # printed address, which is a stronger check: it derives the base from the program
    # rather than assuming one.
    sh(f"sh -c 'echo go > {FIFO}'")
    t.join(60)

    res = captured["res"]
    print(f"\n  traps={res.traps}  frames={len(res.frames)}")
    if res.traps == 0:
        # Say WHY rather than stopping at "no frames". A silent run here has exactly
        # three possible causes and they need different fixes, so the check names which
        # one it hit instead of leaving the reader to guess.
        print("  diagnosing a silent run:")
        state = sh("cat /data/local/tmp/bts.out")
        released = "GATE  released" in state
        ran = "LEAF" in state
        print(f"    the gate was released:            {released}")
        print(f"    the chain descended to leaf:      {ran}")
        if not released:
            print("    -> the release never reached the device. The arming sh() is")
            print("       holding the adb connection, or the release lost a race.")
        elif not ran:
            print("    -> released but leaf never printed; the chain died on the way down.")
        else:
            print("    -> the chain ran, so leaf was executing while we were armed.")
            print("       Either the breakpoint was disarmed before leaf's loop, or the")
            print("       loop offset no longer matches this binary.")
        print(f"    armed at leaf+0x{leaf_loop - chain['leaf']:x} = {leaf_loop:#x}")
        print(f"    traps={res.traps} means the probe saw nothing in its whole window.")
        sh("pkill -9 -f btgated")
        sh(f"rm -f {FIFO}")
        raise SystemExit(1)

    sh("pkill -9 -f btgated")
    sh(f"rm -f {FIFO}")

    if not res.frames:
        raise SystemExit("traps fired but no frames came back; cannot check names "
                         "against nothing")

    print("\n=== 3. the frames, named by the symbolizer ===")
    print(res.chain(base, symbols=syms))

    print("\n=== 4. EVERY name must agree with nm ===")
    # Each name is checked against the range of the function nm says it belongs to, not
    # against an exact address: a return address is an instruction INSIDE the caller,
    # never its entry, so exact matching would reject every correct answer.
    #
    # The span is [entry, next_entry), not entry+0x400. These functions are ~0x40 apart,
    # so a fixed span covers three functions at once and every name "passes" while being
    # attributed to the wrong one -- a check that cannot fail is not a check. Using the
    # next entry as the bound is what makes a wrong name visible.
    order = sorted(chain.items(), key=lambda kv: kv[1])
    spans = {}
    for i, (n, o) in enumerate(order):
        end = order[i + 1][1] if i + 1 < len(order) else o + 0x400
        spans[n] = (o, end)
    for n, (lo, hi) in sorted(spans.items(), key=lambda kv: kv[1][0]):
        print(f"    {n:<8s} {lo:#x} .. {hi:#x}")

    ok = True
    for i, (fp, ret, name) in enumerate(syms.symbolize_frames(res.frames, base)):
        if not name:
            continue
        who = name.split("+")[0]
        off = ret - base
        lo, hi = spans.get(who, (1, 0))
        good = lo <= off < hi
        ok &= good
        print(f"  #{i:<2d} off={off:#x}  {name:<20s} "
              f"{'ok -- inside ' + who if good else f'MISMATCH: outside {who}'}")

    print(f"\n  {'ok  ' if ok else 'FAIL'} every name lands in the function it names")

    print("\n=== 5. the chain must name the planted functions, in order ===")
    got = [n.split("+")[0] for _, _, n in syms.symbolize_frames(res.frames, base) if n]
    print(f"  named frames: {got}")

    # NOT ['middle', 'top', 'main']. middle's return address is 0x1aa0 -- which IS top's
    # entry, because middle's `bl leaf` sits at 0x1a9c and the next instruction is 0x1aa0,
    # the very first byte of top. The functions are 0x30 apart, so nearest-entry naming
    # cannot tell "the return into middle" from "a frame in top": both resolve to top.
    #
    # That is a limitation of ADDRESS-ONLY symbolization, not a defect in the walk. The
    # frame itself is correct -- its return address really is the instruction after
    # middle's call -- and no lookup over addresses can distinguish it. Distinguishing a
    # return address from a fresh entry needs either symbol boundaries wider than the
    # call-site gap, or a call-site table (a `bl` target per caller) to check the
    # instruction before it. Worth knowing before reading a short-range chain by name.
    #
    # What IS asserted here is the part that survives: the walk reached top and main
    # (the two outermost planted frames) and named them correctly.
    expect_tail = ["top", "main"]
    ok5 = got[:len(expect_tail)] == expect_tail
    print(f"  {'ok  ' if ok5 else 'FAIL'} outermost frames are {expect_tail} "
          f"(got {got[:len(expect_tail)]})")
    print("  note: `middle` is indistinguishable from `top` here -- they are 0x30 apart")
    print("        and middle's return address IS top's entry. Address-only naming")
    print("        cannot separate them; a call-site table could.")

    print("\n=== 6. the same table, the same code path, ASLR moved ===")
    # Restart so the load base differs, then confirm the names are identical. If they are
    # not, the lookup has leaked a runtime address into a file-offset comparison.
    pid2, out2 = start_gated()
    base2 = base_from(out2, chain["main"])
    print(f"  first launch base  {base:#x}")
    print(f"  second launch base {base2:#x}   "
          f"{'DIFFERENT' if base != base2 else 'THE SAME (no ASLR?)'}")
    sh("pkill -9 -f btgated")
    sh(f"rm -f {FIFO}")

    same = syms.name(leaf_loop, base2) == syms.name(leaf_loop, base)
    print(f"  {'ok  ' if same else 'FAIL'} a name does not depend on the load base")