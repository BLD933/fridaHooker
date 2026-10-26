"""Find and disassemble the live `simulateShot:time:` implementation.

Read-only.  No breakpoints, no writes, no calls.

    python3 probes/sim_method.py [--gm 0x...]

The GameManager is the object that implements `simulateShot:time:` and owns the
VisualCue at +0x4d0 (game/shot_state.py).  The method tables are read the same
way sel_resolve does it, but both the selector KEY and the IMP are kept, so the
disassembly is tied to the live selector pointer as well as the code.
"""
import argparse
import os
import struct
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import predict_shot as P                       # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM   # noqa: E402
from sel_resolve import cstr                   # noqa: E402

WANT = ("simulateShot:time:", "setAimAngle:", "setPower:", "setEnglish:",
        "aimAngle", "simulateRelease", "simulateDragWithDistance:")


def u64(pid, addr):
    b = P.read_mem(pid, addr, 8)
    return struct.unpack("<Q", b)[0] if b and len(b) == 8 else None


def cache_entries(pid, cls):
    """{name: (selector_ptr, imp)} from the class lookup cache."""
    blob = P.read_mem(pid, cls + 0x40, 8)
    cache = struct.unpack("<Q", blob)[0] if blob and len(blob) == 8 else None
    if not cache:
        return {}
    head = P.read_mem(pid, cache, 0x328 + 100 * 8)
    if not head:
        return {}
    n = struct.unpack_from("<I", head, 0)[0]
    out = {}
    for k in range(min(n, 100)):
        key = struct.unpack_from("<Q", head, 0x08 + k * 8)[0]
        imp = struct.unpack_from("<Q", head, 0x328 + k * 8)[0]
        name = cstr(pid, key)
        if name:
            out[name] = (key, imp, "cache")
    return out


def list_entries(pid, cls):
    """{name: (selector_ptr, imp)} from the class method lists."""
    blob = P.read_mem(pid, cls + 0x38, 8)
    table = struct.unpack("<Q", blob)[0] if blob and len(blob) == 8 else None
    if not table:
        return {}
    out = {}
    for i in range(64):
        p = u64(pid, table + i * 8)
        if not p:
            break
        head = P.read_mem(pid, p, 0x10)
        if not head:
            continue
        count = struct.unpack_from("<i", head, 0x08)[0]
        if not 0 < count < 4096:
            continue
        body = P.read_mem(pid, p + 0x10, 24 * count)
        if not body:
            continue
        for k in range(count):
            key = struct.unpack_from("<Q", body, 24 * k)[0]
            imp = struct.unpack_from("<Q", body, 24 * k + 0x10)[0]
            name = cstr(pid, key)
            if name:
                out[name] = (key, imp, "list")
    return out


def chain(pid, cls):
    found, seen, cur = {}, set(), cls
    while cur and cur not in seen and len(seen) < 12:
        seen.add(cur)
        for table in (cache_entries(pid, cur), list_entries(pid, cur)):
            for name, (key, imp, source) in table.items():
                found.setdefault(name, (key, imp, source, cur))
        cur = u64(pid, cur + 0x08)
    return found


def interesting(ins, addr, base):
    """Does this instruction touch an argument/return register we care about?"""
    op = ins.op_str
    regs = []
    for r in ("x2", "w2", "x3", "w3", "x8", "w8", "x0", "w0"):
        if r in op.replace(",", " ").split():
            regs.append(r)
    fp = [r for r in ("s0", "d0", "s1", "d1", "s2", "d2", "s3", "d3")
          if r in op.replace(",", " ").split()]
    return regs or fp


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gm", type=lambda s: int(s, 0), default=None)
    ap.add_argument("--bytes", type=lambda s: int(s, 0), default=0x400)
    args = ap.parse_args()

    pid = int(P.sh(f"pidof {P.PKG}").split()[0])
    base = P.engine_base(pid)
    gm = args.gm
    if gm is None:
        # Read the cached GameManager without triggering a heap scan.
        import json
        try:
            d = json.load(open("/tmp/shot_state_cache.json"))
            gm = int(d.get("%d:%x" % (pid, base), ""), 16)
        except (OSError, ValueError, TypeError):
            gm = None
    if not gm:
        raise SystemExit("no GameManager: run game/shot_state.py first or pass --gm")

    cls = u64(pid, gm)
    print(f"pid={pid}  base={base:#x}  gm={gm:#x}")
    print(f"gm class {cls:#x}  (engine +{cls-base:#x})")
    print(f"shot     {u64(pid, gm + 0x4d0):#x}")

    methods = chain(pid, cls)
    print(f"\n=== methods in the GameManager chain ({len(methods)}) ===")
    for name in WANT:
        if name in methods:
            key, imp, source, owner = methods[name]
            print(f"  {name:26s} IMP {imp:#x} (engine +{imp-base:#x})  "
                  f"sel {key:#x}  {source}  owner {owner:#x}")

    hit = methods.get("simulateShot:time:")
    if not hit:
        print("\nsimulateShot:time: NOT FOUND in the chain")
        return 1
    sel, imp, _, owner = hit
    print(f"\n=== simulateShot:time: IMP {imp:#x} (engine +{imp-base:#x}) ===")
    print(f"selector string {cstr(pid, sel)!r} at {sel:#x}")
    blob = P.read_mem(pid, imp, args.bytes)
    if not blob:
        raise SystemExit("IMP is unreadable")

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    n = 0
    touched = []
    direct = []
    for ins in md.disasm(blob, imp):
        print(f"  +{ins.address - imp:#06x}  {ins.mnemonic:8s} {ins.op_str}")
        t = interesting(ins, ins.address, base)
        if t:
            touched.append((ins.address - imp, ins.mnemonic, ins.op_str, t))
        if ins.mnemonic in ("bl", "b") and ins.op_str.startswith("#"):
            direct.append((ins.address - imp, ins.mnemonic,
                           int(ins.op_str[1:], 16)))
        n += 1
        if ins.mnemonic == "ret" and n > 4:
            break
        if n >= 256:
            print("  ... (stop after 256 instructions)")
            break

    print(f"\n=== argument/return register uses ({len(touched)}) ===")
    for off, mnemonic, op, regs in touched:
        print(f"  +{off:#06x}  {mnemonic:8s} {op:44s} -> {','.join(regs)}")

    sim_obj = u64(pid, gm + 0x3c8)
    print(f"\n=== GameManager+0x3c8 = {sim_obj:#x} ===")
    if sim_obj:
        scls = u64(pid, sim_obj)
        print(f"class {scls:#x}  (engine +{scls-base:#x})")
        smethods = chain(pid, scls)
        print(f"class chain methods: {len(smethods)}")
        for name, (key, simp, source, owner) in sorted(smethods.items()):
            if "simulate" in name or "shot" in name.lower() or "ball" in name.lower():
                print(f"  {name:34s} IMP {simp:#x} (engine +{simp-base:#x})  {source}")

    print("\n=== heads of the direct calls/tails in the IMP ===")
    for off, kind, target in direct:
        print(f"\n--- +{off:#06x} {kind} {target:#x} (engine +{target-base:#x}) ---")
        callee = P.read_mem(pid, target, 0x100)
        if not callee:
            print("  unreadable")
            continue
        for ins in md.disasm(callee, target):
            print(f"  +{ins.address - target:#06x}  {ins.mnemonic:8s} {ins.op_str}")
            if ins.mnemonic in ("ret", "b") and ins.address - target > 8:
                break

    print("\nread-only: nothing was written, nothing was called")
    return 0


if __name__ == "__main__":
    sys.exit(main())
