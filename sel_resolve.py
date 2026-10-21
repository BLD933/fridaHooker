"""Resolve the engine's Objective-C selectors to the methods that implement them.

    python3 selectors.py                 # the ball's class chain, dumped
    python3 selectors.py --find velocity # every class that implements it

WHY THIS EXISTS.  The engine dispatches on selectors, and the decompiler shows the
shape:

    FUN_03dba2bc(obj, selector)   ->  an IMP
    (*IMP)(obj, selector, &out)    ->  the value, through an out-pointer

So the selector NAMES the field. `velocity` and `spin` are dispatched by the
integrator, and the method that implements them reads the offset. Reading the
instruction is the answer; nothing can argue with it.

THE TWO LOOKUP TABLES.  A class descriptor holds two of them:

  class+0x40  the LOOKUP CACHE.  count at +0, keys at +8+8k, implementations at
              +0x328+8k.  This is the fast path, and it is populated lazily --
              a selector only appears here after it has been resolved once.

  class+0x38  the METHOD LIST.  An array of pointers, NULL-terminated.  Each entry
              is a list with a count at +8 and, from +0x10, records of 24 bytes:
              key at +0x10+24k, an unknown word at +0x18+24k, and the IMP at
              +0x20+24k.

The resolver (FUN_03dba338) walks the cache first, then the method list, then
follows class+0x08 to the PARENT and repeats.  So a selector can be found in a
parent's cache while the class you started from has none of it -- which is exactly
what happens with the ball: its own class has `position`, `setPosition:` and
`radius`, and NOT `velocity` or `spin`.

THE KEY IS THE SELECTOR'S ADDRESS, not its text.  `*param_2` in the resolver is the
pointer to the selector string, so the key in both tables is that pointer -- for
`velocity` it is the address of the string "velocity" in the process's image.

READ-ONLY.  The gate is held only long enough to capture the ball array, and it is
released immediately.
"""
import argparse
import os
import re
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import predict_shot as P                       # noqa: E402

PKG = "com.miniclip.eightballpool"

# The selector constants the integrator dispatches on, as Ghidra addresses.  Each
# one is the address of a POINTER to the selector string, so the pointer is read
# out of the running process rather than assumed.
#
# THE GHIDRA ADDRESS IS THE RUNTIME OFFSET PLUS 0x100000.  That holds for the code
# mappings (the step is at base+0x3a94dd4 and Ghidra calls it FUN_03b94dd4) and
# for the data mappings (the ball's class is at base+0x4b522f0 and Ghidra calls it
# 0x4c522f0), so one rule covers both.
SELECTOR_CONSTS = {
    0x4EC6E38: "velocity",
    0x4EC6EC8: "setVelocity:",
    0x4EC6DE8: "spin",
    0x4EC6D88: "position",
    0x4EC6EB8: "setState:",
    0x4EC6D58: "isMovingOrSpinning",
    0x4EC6D08: "frictionProperties",
    0x4EC6E18: "tableProperties",
    0x4EC6E28: "tableShape",
    0x4EC6D48: "isFastComputationEnabled",
    0x4EC6D68: "onTable",
    0x4EC6DF8: "stop",
}

CACHE_KEYS = 0x08
CACHE_IMPLS = 0x328
CACHE_MAX = 100
LIST_COUNT = 0x08
LIST_KEY = 0x10
LIST_IMPL = 0x20
LIST_STRIDE = 24


def log(m):
    print(m, flush=True)


def cstr(pid, addr):
    """A C string, or None."""
    if not addr:
        return None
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


def fresh_ball(pid, base):
    """(address, blob) of the cue ball, derived FRESH.

    A hardcoded ball address from a previous run is already stale -- one did stop
    resolving within the same session -- so every run re-derives it.
    """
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
        raise SystemExit("no thread reaches the physics step -- the app is not on a "
                         "table. A control failure, not a probe failure.")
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
            raise SystemExit(f"no array (traps={traps}) -- the body did not run")
        balls = P.snapshot(pid, arr)
        if not balls:
            raise SystemExit("no ball decoded from the array")
        return min(balls, key=lambda t: t[2]["x"])[0], balls[0][1]
    finally:
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.4)


def read_cache(pid, cls):
    """{name: impl} from the class's lookup cache."""
    blob = P.read_mem(pid, cls + 0x40, 8)
    if not blob:
        return {}
    cache = struct.unpack("<Q", blob)[0]
    if not cache:
        return {}
    head = P.read_mem(pid, cache, CACHE_IMPLS + CACHE_MAX * 8)
    if not head:
        return {}
    n = struct.unpack_from("<I", head, 0)[0]
    out = {}
    for k in range(min(n, CACHE_MAX)):
        key = struct.unpack_from("<Q", head, CACHE_KEYS + k * 8)[0]
        impl = struct.unpack_from("<Q", head, CACHE_IMPLS + k * 8)[0]
        name = cstr(pid, key)
        if name:
            out[name] = impl
    return out


def read_method_lists(pid, cls):
    """{name: impl} from the class's method list array."""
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
        head = P.read_mem(pid, lst, LIST_KEY + 8)
        if not head:
            continue
        count = struct.unpack_from("<i", head, LIST_COUNT)[0]
        if not 0 < count < 4096:
            continue
        body = P.read_mem(pid, lst + LIST_KEY, LIST_STRIDE * count)
        if not body:
            continue
        for k in range(count):
            key = struct.unpack_from("<Q", body, LIST_STRIDE * k)[0]
            impl = struct.unpack_from("<Q", body, LIST_STRIDE * k + 0x10)[0]
            name = cstr(pid, key)
            if name:
                out[name] = impl
    return out


def selector_pointers(pid, base):
    """{name: selector_pointer} for every named constant, read from the process."""
    out = {}
    for const, name in SELECTOR_CONSTS.items():
        off = const - 0x100000
        blob = P.read_mem(pid, base + off, 8)
        if not blob:
            continue
        ptr = struct.unpack("<Q", blob)[0]
        s = cstr(pid, ptr)
        if s and s.rstrip(":") == name.rstrip(":"):
            out[name] = ptr
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--find", default=None,
                    help="only show classes that implement this selector")
    ap.add_argument("--chain", type=int, default=8,
                    help="how many parent classes to walk")
    args = ap.parse_args()

    pid = int(P.sh(f"pidof {P.PKG}").split()[0])
    base = P.engine_base(pid)
    log(f"pid={pid}  base={base:#x}")

    cue_addr, cue_blob = fresh_ball(pid, base)
    inst = struct.unpack_from("<Q", cue_blob, 0x18)[0]
    cls = struct.unpack("<Q", P.read_mem(pid, inst, 8))[0]
    log(f"cue={cue_addr:#x}  instance={inst:#x}  class={cls:#x} "
        f"(engine offset {cls - base:#x}, Ghidra {cls - base + 0x100000:#x})")

    log("\n=== the selector constants, read from the process ===")
    sel = selector_pointers(pid, base)
    for name, ptr in sorted(sel.items()):
        log(f"  {name:26s} selector object {ptr:#x}")
    missing = set(SELECTOR_CONSTS.values()) - set(sel)
    if missing:
        log(f"  NOT RESOLVED: {sorted(missing)}  "
            "(the constant is wrong for this build, or the string is elsewhere)")

    log("\n=== the class chain ===")
    seen = set()
    depth = 0
    cls_cur = cls
    while cls_cur and cls_cur not in seen and depth < args.chain:
        seen.add(cls_cur)
        cache = read_cache(pid, cls_cur)
        lists = read_method_lists(pid, cls_cur)
        log(f"\n--- chain[{depth}] class {cls_cur:#x}  "
            f"(offset {cls_cur - base:#x}, Ghidra {cls_cur - base + 0x100000:#x})")
        log(f"    cache: {len(cache)} methods   method list: {len(lists)} methods")
        allm = dict(cache)
        allm.update(lists)
        for name in sorted(allm):
            if args.find and args.find not in name:
                continue
            impl = allm[name]
            log(f"      {name:28s} impl {impl:#x}  "
                f"(offset {impl - base:#x}, Ghidra {impl - base + 0x100000:#x})")
        p = P.read_mem(pid, cls_cur + 8, 8)
        cls_cur = struct.unpack("<Q", p)[0] if p else 0
        depth += 1


if __name__ == "__main__":
    main()
