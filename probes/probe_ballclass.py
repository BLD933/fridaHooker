"""The ball's PHYSICS class is at ball+0x00, not ball+0x18.

THE MISREAD THIS FIXES.  The resolver reads the class pointer from the FIRST WORD
of the object it is given:

    FUN_03dba2bc(long *param_1, undefined8 param_2)
      plVar3 = (long *)*param_1;      // the CLASS POINTER = *(obj)

So for the object the integrator dispatches on -- the BALL -- the class is at
ball+0x00.  The class at ball+0x18 (the "engine instance") is a DIFFERENT object:
its chain came back as a four-class Cocos2D RENDERER tree (visit, draw, transform,
color, opacity), which is the sprite.  Walking it for `velocity` was looking in
the wrong place, and it is why the chain produced nothing.

WHICH REGISTER IS THE BALL.  The live call site says so, and the Ghidra decompile
does not:

    0x77cb714f80  add  x2, sp, #0x68      // the dt pointer
    0x77cb714f84  and  w3, w21, #1        // the flags
    0x77cb714f88  mov  x0, x20            // the out parameter
    0x77cb714f8c  mov  x1, x26            // x26 = the BALL, just fetched
    0x77cb714f90  bl   IntegrateBall

and inside the live integrator:

    0x77cb714210  mov  x20, x1            // x20 = the ball
    0x77cb714258  ldp  w8, w23, [x20, #0xa0]   // ball TYPE and STATE

so the ball is x1, and Ghidra's FUN_03b941d0 -- which puts the ball in param_3 and
passes FIVE arguments -- is a DIFFERENT BUILD of the engine than the live process.
The live build's integrator takes FOUR: (out, ball, dt_ptr, flags).

That is worth stating plainly, because the stored analysis has been used to
reason about this function: the Ghidra image is not this build.

WHAT THIS SCRIPT DOES.  It reads ball+0x00, walks that class's chain, and prints
every method, so `velocity` and `spin` can be found.  Then it disassembles their
implementations, because the INSTRUCTION is the answer: a getter's `ldr d0, [x0,
#imm]` names the offset the engine reads.

READ-ONLY.
"""
import os
import re
import struct
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

import predict_shot as P                       # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

PKG = "com.miniclip.eightballpool"
WANT = ("velocity", "spin", "setVelocity:", "setSpin:", "position", "setPosition:",
        "state", "setState:", "onTable", "isMovingOrSpinning")


def log(m):
    print(m, flush=True)


def cstr(pid, addr):
    blob = P.read_mem(pid, addr, 64)
    if not blob:
        return None
    raw = blob.split(b"\x00")[0]
    if not raw:
        return None
    try:
        s = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    return s if all(32 <= ord(c) < 127 for c in s) else None


def read_cache(pid, cls):
    blob = P.read_mem(pid, cls + 0x40, 8)
    if not blob:
        return {}
    cache = struct.unpack("<Q", blob)[0]
    if not cache:
        return {}
    head = P.read_mem(pid, cache, 0x648)
    if not head:
        return {}
    n = struct.unpack_from("<I", head, 0)[0]
    out = {}
    for k in range(min(n, 100)):
        key = struct.unpack_from("<Q", head, 8 + k * 8)[0]
        impl = struct.unpack_from("<Q", head, 0x328 + k * 8)[0]
        name = cstr(pid, key)
        if name:
            out[name] = impl
    return out


def read_lists(pid, cls):
    blob = P.read_mem(pid, cls + 0x38, 8)
    if not blob:
        return {}
    table = struct.unpack("<Q", blob)[0]
    if not table:
        return {}
    out = {}
    for i in range(64):
        p = P.read_mem(pid, table + i * 8, 8)
        if not p:
            break
        lst = struct.unpack("<Q", p)[0]
        if not lst:
            break
        head = P.read_mem(pid, lst, 0x18)
        if not head:
            continue
        count = struct.unpack_from("<i", head, 8)[0]
        if not 0 < count < 4096:
            continue
        body = P.read_mem(pid, lst + 0x10, 24 * count)
        if not body:
            continue
        for k in range(count):
            key = struct.unpack_from("<Q", body, 24 * k)[0]
            impl = struct.unpack_from("<Q", body, 24 * k + 0x10)[0]
            name = cstr(pid, key)
            if name:
                out[name] = impl
    return out


def fresh_cue(pid, base):
    step, fetch = P.find_step_and_fetch(pid, base)
    # ONLY the MCRenderer threads.  Scanning ALL of them arms a breakpoint on
    # the UI thread too, and that freezes the game until its watchdog kills it
    # (measured: am_proc_died, no tombstone -- 2026-10-21).
    tids = P.renderer_tids(pid)
    hit = P.sh(f"/data/local/tmp/tidscan {step:x} 3 {' '.join(tids)} 2>&1")
    rows = [(int(t), int(h)) for t, h in
            re.findall(r"^TID (\d+) HITS (\d+)$", hit, re.M)]
    fired = sorted((r for r in rows if r[1] > 0), key=lambda x: -x[1])
    if not fired:
        raise SystemExit("no thread reaches the physics step -- not on a table")
    tid = fired[0][0]
    out = P.sh(f"timeout 20 /data/local/tmp/rdwatch {tid} {step:x} {(1 << 1):#x} 15 1 2>&1",
               timeout=40)
    x22 = None
    for line in out.splitlines():
        if "x1=" in line:
            x22 = int(line.split("x1=")[1].split()[0], 16)
            break
    if x22 is None:
        raise SystemExit("the step did not trap -- cannot locate the gate byte")
    P.root(f"nohup /data/local/tmp/holdbyte {pid} {x22:X} 01 120 "
           f">/data/local/tmp/hold.out 2>&1 &")
    time.sleep(1.4)
    try:
        out2 = P.sh(f"timeout 25 /data/local/tmp/rdwatch {tid} {fetch:x} {(1 << 8):#x} 15 1 2>&1",
                    timeout=45)
        arr, _, traps = P.parse_probe(out2)
        if not arr:
            raise SystemExit(f"no array (traps={traps})")
        balls = P.snapshot(pid, arr)
        if not balls:
            raise SystemExit("no ball decoded")
        return min(balls, key=lambda t: t[2]["x"])
    finally:
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.4)


def main():
    pid = int(P.sh(f"pidof {PKG}").split()[0])
    base = P.engine_base(pid)
    log(f"pid={pid}  base={base:#x}")

    cue_addr, cue_blob, cue = fresh_cue(pid, base)
    log(f"cue={cue_addr:#x}  id={cue['id']}  pos=({cue['x']:.2f},{cue['y']:.2f})")

    phys_cls = struct.unpack_from("<Q", cue_blob, 0x00)[0]
    inst = struct.unpack_from("<Q", cue_blob, 0x18)[0]
    inst_cls = struct.unpack("<Q", P.read_mem(pid, inst, 8))[0]
    log(f"ball+0x00 class   {phys_cls:#x}  (offset {phys_cls - base:#x}, "
        f"Ghidra {phys_cls - base + 0x100000:#x})")
    log(f"ball+0x18 -> {inst:#x} -> class {inst_cls:#x}  (the SPRITE's class)")

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    log("\n=== the ball's physics class chain ===")
    found = {}
    seen = set()
    cls = phys_cls
    depth = 0
    while cls and cls not in seen and depth < 8:
        seen.add(cls)
        methods = dict(read_cache(pid, cls))
        methods.update(read_lists(pid, cls))
        log(f"\n--- chain[{depth}] class {cls:#x}  (offset {cls - base:#x}, "
            f"Ghidra {cls - base + 0x100000:#x})  {len(methods)} methods")
        for name in sorted(methods):
            impl = methods[name]
            mark = ""
            if name in WANT:
                mark = "   <== WANTED"
                found.setdefault(name, impl)
            log(f"      {name:30s} impl {impl:#x}  "
                f"(offset {impl - base:#x}, Ghidra {impl - base + 0x100000:#x}){mark}")
        p = P.read_mem(pid, cls + 8, 8)
        cls = struct.unpack("<Q", p)[0] if p else 0
        depth += 1

    if not found:
        raise SystemExit("\nNO 'velocity' or 'spin' in this chain. The class pointer is "
                         "wrong, or the method lives in a CHILD class (class+0x38). "
                         "This is a control failure, not a measurement.")

    log("\n=== the getters, disassembled: THE OFFSET IS THE ANSWER ===")
    for name, impl in sorted(found.items()):
        log(f"\n--- {name}  impl {impl:#x}  "
            f"(offset {impl - base:#x}, Ghidra {impl - base + 0x100000:#x})")
        blob = P.read_mem(pid, impl, 0x120)
        if not blob:
            log("    UNREADABLE")
            continue
        for ins in md.disasm(blob, impl):
            if ins.mnemonic in ("ldr", "ldp", "ldur", "ldur2", "ldr s", "str", "stp"):
                log(f"    {ins.address:#x}  {ins.mnemonic:6s} {ins.op_str}")
            if ins.mnemonic == "ret":
                break


if __name__ == "__main__":
    main()
