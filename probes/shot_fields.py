"""Resolve the live shot object's aim/power field offsets -- read-only.

    python3 probes/shot_fields.py

The engine keeps the shot inputs on the object at `controller + 0x4d0`
(docs/SHOT-API.md).  The setters take a pointer to a double, so the offsets they
store into ARE the field offsets.  This reads them out of the live process:

  1. trap the physics step once and read x0  -> the controller
  2. controller + 0x4d0                      -> the shot object
  3. resolve setAimAngle:/setPower:/setEnglish: from its class chain
  4. disassemble each IMP and print the stores (str d?, [x0, #off])
  5. dump the object's doubles so the mapping is visible

Nothing is written, nothing is called, no shot is fired.
"""
import os
import re
import struct
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import predict_shot as P                       # noqa: E402
from sel_resolve import read_cache, read_method_lists   # noqa: E402

PKG = "com.miniclip.eightballpool"
SHOT_OFF = 0x4D0
WANT = ("setAimAngle:", "setPower:", "setEnglish:")

try:
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
    MD = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
except Exception:                               # noqa: BLE001
    MD = None


def log(m):
    print(m, flush=True)


def step_x0(pid, tid, step, secs=3):
    out_path = "/data/local/tmp/rdwatch_step.txt"
    P.sh(f"rm -f {out_path}; timeout {secs + 12} /data/local/tmp/rdwatch "
         f"{tid} {step:x} 0x1 {secs} 1 > {out_path} 2>&1", timeout=secs + 25)
    out = P.sh(f"cat {out_path}", timeout=30)
    for line in out.splitlines():
        if "x0=" in line:
            for part in line.split():
                if part.startswith("x0="):
                    return int(part.split("=", 1)[1], 16), out
    return None, out


def chain_lookup(pid, cls, names):
    """{name: impl} across the class chain (method list + lookup cache)."""
    found = {}
    seen = set()
    cur = cls
    while cur and cur not in seen and len(seen) < 10:
        seen.add(cur)
        try:
            methods = dict(read_cache(pid, cur))
            methods.update(read_method_lists(pid, cur))
        except Exception:                       # noqa: BLE001
            methods = {}
        for n in names:
            if n in methods and n not in found:
                found[n] = methods[n]
        blob = P.read_mem(pid, cur + 8, 8)
        cur = struct.unpack("<Q", blob)[0] if blob else 0
    return found


def disasm_stores(pid, impl, count=64):
    code = P.read_mem(pid, impl, count * 4)
    if not code:
        return []
    rows = []
    for ins in MD.disasm(code, impl):
        rows.append(ins)
    return rows


def main():
    pid = int(P.sh("pidof %s" % PKG).split()[0])
    base = P.engine_base(pid)
    step, fetch = P.find_step_and_fetch(pid, base)
    tid, hits = P.pick_physics_tid(pid, base, step)
    log("pid=%d base=%#x step=%#x tid=%s hits=%s" % (pid, base, step, tid, hits))
    if not tid:
        raise SystemExit("no physics thread -- not on a table")

    controller, raw = step_x0(pid, tid, step)
    if not controller:
        raise SystemExit("step did not trap; rdwatch said:\n" + raw)
    log("controller (step x0) = %#x" % controller)

    shot = controller + SHOT_OFF
    blob = P.read_mem(pid, shot, 0x140)
    if not blob:
        raise SystemExit("shot object %#x did not read back" % shot)
    shot_cls = struct.unpack_from("<Q", blob, 0)[0]
    log("shot object = %#x   class = %#x (engine off %#x)"
        % (shot, shot_cls, shot_cls - base))

    log("\n=== doubles in the shot object ===")
    for off in range(0, 0x140, 8):
        d = struct.unpack_from("<d", blob, off)[0]
        u = struct.unpack_from("<Q", blob, off)[0]
        if d == d and 1e-9 < abs(d) < 1e7:
            log("  +%#05x  %-24r   (u64 %#x)" % (off, d, u))
        elif u > 0x100000000:
            log("  +%#05x  %-24s   (u64 %#x -> %#x)"
                % (off, "<ptr>", u, u))

    log("\n=== the setter IMPs ===")
    imps = chain_lookup(pid, shot_cls, WANT)
    if MD is None:
        raise SystemExit("capstone is not installed -- cannot disassemble")
    for name in WANT:
        impl = imps.get(name)
        if not impl:
            log("\n%s: NOT FOUND in the class chain" % name)
            continue
        log("\n%s  impl %#x (engine off %#x)" % (name, impl, impl - base))
        rows = disasm_stores(pid, impl)
        stores = []
        for ins in rows:
            text = "%s %s" % (ins.mnemonic, ins.op_str)
            log("  %#x  %s" % (ins.address, text))
            if ins.mnemonic.startswith("str") and ("[x0" in ins.op_str
                                                   or "[x1" in ins.op_str):
                stores.append(text)
            if ins.mnemonic.startswith("ret"):
                break
        log("  STORES: %s" % ("; ".join(stores) if stores else "none seen"))

    log("\nread-only: nothing written, nothing called")


if __name__ == "__main__":
    main()
