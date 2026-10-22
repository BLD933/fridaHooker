"""Find the object that answers `simulateShot:time:` -- the engine's own shot simulator.

    python3 find_controller.py
    python3 find_controller.py --arpath /data/local/tmp/pool.arp

WHY THIS EXISTS.  Everything the project has built so far PREDICTS a shot by
copying the rack and watching the copies integrate.  That clone shares the real
ball's inner engine object at +0x18, and the engine frees that object -- so the
clone crashes the game (documented: CRASH-LOCATED.md, and it happened again on
2026-10-22).  It is the wrong primitive.

The right one is already in the game: `simulateShot:time:` (selref 0x4829DF0),
the engine's own shot simulation.  It takes a shot object and a time, and returns
what the engine thinks happens.  The project never called it because the
CONTROLLER object was never found.  This finds it.

THE SHAPE, from SHOT-API.md:

    controller           param_1
    controller + 0x4d0   the shot object      (setAimAngle:, setPower:, setEnglish:)
    controller + 0x4e8   the cue animator
    controller + 0x4e0   the English control

So: scan the writable heap for an 8-byte-aligned word W such that
*(W + 0x4d0) is a pointer to a class descriptor that implements
`simulateShot:time:`.  That word is the controller.

HOW "IMPLEMENTS" IS DECIDED.  The class descriptor's lookup cache (class+0x40) or
method list (class+0x38) contains the selector's own string pointer as a key.
`sel_resolve.read_method_lists` and `read_cache` already do that walk, so this
reuses them rather than reimplementing the resolver's search order.

WHAT MAKES THIS A FINDING AND NOT A LUCKY ADDRESS.  Every hit is cross-checked
against the SHOT object: `*(W + 0x4d0)` must be a LIVE object whose own class
implements `setAimAngle:`.  A controller whose +0x4d0 does not look like a shot is
reported as a suspicious hit, not a success.  And the search prints how many
candidates it examined, so "no hits" is distinguishable from "the scan did not
run".

READ-ONLY.  Nothing is written and nothing is called.
"""
import argparse
import os
import re
import struct
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

import predict_shot as P                       # noqa: E402
from sel_resolve import cstr, read_cache, read_method_lists   # noqa: E402

PKG = "com.miniclip.eightballpool"

# The selector constants, as GHIDRA addresses (runtime = ghidra - 0x100000).
SIMULATE = 0x4829DF0
SET_AIM = 0x4829750
SHOT_FIELD = 0x4D0

# The engine's heap is large.  These are scanned; the filter below is what makes
# it affordable -- only reads that can even be a controller are followed.
CHUNK = 1 << 20


def log(m):
    print(m, flush=True)


def selector_ptr(pid, base, ghidra_const):
    """The address of the selector STRING that a selref slot points at."""
    slot = base + (ghidra_const - 0x100000)
    blob = P.read_mem(pid, slot, 8)
    if not blob:
        return None
    ptr = struct.unpack("<Q", blob)[0]
    return ptr or None


def class_of(pid, obj):
    """The class descriptor of a live object, or None."""
    blob = P.read_mem(pid, obj, 8)
    if not blob:
        return None
    return struct.unpack("<Q", blob)[0] or None


def implements(pid, cls, name):
    """Does `cls` (or a parent) implement the selector `name`?

    The helpers return SELECTOR NAMES, resolved from the key pointers by reading
    the string each one addresses -- so the comparison is on the name, not on the
    pointer.  Comparing pointers here was the first version and it matched
    nothing: the key in a method list is the pointer to the string, but the
    helpers have already dereferenced it.
    """
    seen = set()
    while cls and cls not in seen and len(seen) < 8:
        seen.add(cls)
        try:
            if name in read_method_lists(pid, cls) or name in read_cache(pid, cls):
                return True
        except Exception:                       # noqa: BLE001 - a bad class only
            pass                                # means "not this one"
        blob = P.read_mem(pid, cls + 0x08, 8)
        cls = struct.unpack("<Q", blob)[0] if blob else None
    return False


def heap_regions(pid):
    """Writable, non-file mappings -- where malloc'd objects live."""
    out = []
    for line in P.sh("cat /proc/%d/maps" % pid).splitlines():
        p = line.split()
        if len(p) < 2:
            continue
        if "rw" not in p[1]:
            continue
        name = p[5] if len(p) > 5 else ""
        if "(deleted)" in name or name.endswith(".so") or name.endswith(".dex"):
            continue
        lo, hi = (int(x, 16) for x in p[0].split("-"))
        out.append((lo, hi))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-mb", type=float, default=400.0,
                    help="stop after this much heap has been scanned")
    ap.add_argument("--json", default="/tmp/controller.json")
    args = ap.parse_args()

    pid = int(P.sh("pidof %s" % PKG).split()[0])
    base = P.engine_base(pid)
    log("pid %d  base %#x" % (pid, base))

    sim_ptr = selector_ptr(pid, base, SIMULATE)
    aim_ptr = selector_ptr(pid, base, SET_AIM)
    sim_key = cstr(pid, sim_ptr) if sim_ptr else None
    aim_key = cstr(pid, aim_ptr) if aim_ptr else None
    log("simulateShot:time: -> %r" % sim_key)
    log("setAimAngle:       -> %r" % aim_key)
    # THE NAMES ARE ALSO A CONTROL on the constants: the selref slots are read
    # out of the live process, and if the Ghidra constant were wrong the name
    # would be a random string or None.  A wrong name here stops the run.
    if sim_key != "simulateShot:time:" or aim_key != "setAimAngle:":
        raise SystemExit("the selref constants did not resolve to the expected "
                         "selector names. Nothing below this would mean anything.")
    if not sim_key or not aim_key:
        # A zero here is the selref slot not pointing at a string -- which is a
        # different claim from "the selector has no implementation".
        raise SystemExit("a selref did not resolve. Nothing below this would mean "
                         "anything, so stopping rather than reporting no hits.")

    regs = heap_regions(pid)
    total = sum(hi - lo for lo, hi in regs)
    log("scanning %d writable regions, %.0f MB, capped at %.0f MB"
        % (len(regs), total / 1e6, args.max_mb))

    budget = int(args.max_mb * 1e6)
    scanned = 0
    candidates = 0
    hits = []

    for lo, hi in regs:
        off = lo
        while off < hi and scanned < budget:
            want = min(CHUNK, hi - off)
            blob = P.read_mem(pid, off, want)
            if not blob or len(blob) < 8:
                off += want
                continue
            scanned += len(blob)
            n = len(blob) // 8 * 8
            # ONE unpack for the whole chunk.  The per-word struct.unpack_from in
            # the first version made the Python loop the bottleneck -- 131k calls
            # per megabyte -- and a 2.3 GB heap is 300M of them.
            words = struct.unpack_from("<%dQ" % (n // 8), blob, 0)
            for w in words:
                # A controller is a heap pointer.  Anything outside the process's
                # own address space cannot be one, and rejecting it early is what
                # keeps this from opening the shot field on garbage.
                if w < 0x100000000 or (w >> 48) != 0x0000:
                    continue
                candidates += 1
                s = P.read_mem(pid, w + SHOT_FIELD, 8)
                if not s:
                    continue
                shot = struct.unpack("<Q", s)[0]
                if shot < 0x100000000 or (shot >> 48) != 0x0000:
                    continue
                shot_cls = class_of(pid, shot)
                if not shot_cls:
                    continue
                if not implements(pid, shot_cls, aim_key):
                    continue
                ctrl_cls = class_of(pid, w)
                if not ctrl_cls:
                    continue
                ok = implements(pid, ctrl_cls, sim_key)
                log("  HIT controller %#x  class %#x  simulateShot: %s"
                    % (w, ctrl_cls, "YES" if ok else "no"))
                hits.append({"controller": w, "controller_class": ctrl_cls,
                             "shot": shot, "shot_class": shot_cls,
                             "implements_simulate": ok})
            off += want

    log("\nscanned %.1f MB, followed %d heap-pointer candidates, %d hit(s)"
        % (scanned / 1e6, candidates, len(hits)))

    for h in hits:
        if h["implements_simulate"]:
            log("\n  controller %#x" % h["controller"])
            log("    its shot object  %#x   (class %#x)"
                % (h["shot"], h["shot_class"]))
            # What the shot's own fields look like right now.
            blob = P.read_mem(pid, h["shot"], 0x120)
            if blob:
                log("    doubles in the shot object:")
                for off in range(0, 0x120, 8):
                    d = struct.unpack_from("<d", blob, off)[0]
                    if d == d and 1e-9 < abs(d) < 1e6:
                        log("      +%#05x  %r" % (off, d))

    import json
    json.dump({"pid": pid, "base": base, "scanned_mb": scanned / 1e6,
               "candidates": candidates, "hits": hits},
              open(args.json, "w"), indent=1)
    log("\nwrote %s" % args.json)

    if not hits:
        # Distinguish the two silences, which is the whole point of counting.
        log("\nNO HIT. %d candidates were followed and their +0x4d0 checked, so "
            "this is 'no object in the scanned heap has that shape', not 'the "
            "scan did not run'. The cap was %.0f MB; raise --max-mb before "
            "concluding the controller does not exist." % (candidates, args.max_mb))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
