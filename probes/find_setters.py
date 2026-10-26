"""Find the setter IMPs by scanning engine data for the selector pointers.

The dispatch sites load the selector pointer from a selref slot whose runtime
address is base + (ghidra - 0x100000).  Method records key on that same pointer,
so an 8-byte scan of the image's data mappings finds every record; the IMP is
the third word of the 24-byte record.

READ-ONLY.  No breakpoints, no writes.
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import predict_shot as P                       # noqa: E402
from sel_resolve import cstr                    # noqa: E402

SELREFS = {
    "setAimAngle:": 0x4729750,
    "setPower:":    0x4729860,
    "setEnglish:":  0x47297d0,
    "simulateShot:time:": 0x4729df0,
}


def main():
    pid = int(P.sh(f"pidof {P.PKG}").split()[0])
    base = P.engine_base(pid)
    print(f"pid={pid}  base={base:#x}")

    maps = P.root(f"cat /proc/{pid}/maps")
    ranges = []
    for line in maps.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        lo_s, hi_s = parts[0].split("-")
        lo, hi = int(lo_s, 16), int(hi_s, 16)
        perms = parts[1]
        if not perms.startswith("r"):
            continue
        if lo < base or lo >= base + 0x6000000:
            continue
        ranges.append((lo, hi, perms, parts[5] if len(parts) > 5 else ""))
    for lo, hi, perms, name in ranges:
        print(f"  data mapping {lo:#x}-{hi:#x} {perms} {name[:40]}")

    dev = P._dev()
    for name, off in SELREFS.items():
        slot = base + off
        blob = P.read_mem(pid, slot, 8)
        if not blob:
            print(f"\n{name}: selref {slot:#x} unreadable")
            continue
        sel = struct.unpack("<Q", blob)[0]
        print(f"\n=== {name}  selref {slot:#x} -> {sel:#x} ({cstr(pid, sel)!r}) ===")
        if not sel:
            continue
        hits = []
        for lo, hi, perms, _ in ranges:
            found = dev.transport.mem_scan(pid, pattern=struct.pack("<Q", sel),
                                       lo=lo, hi=hi, max_hits=400, timeout=180)
            hits.extend(found)
        print(f"  {len(hits)} reference(s)")
        for h in hits:
            rec = P.read_mem(pid, h, 0x30)
            if not rec or len(rec) < 0x30:
                continue
            key, unk, imp = struct.unpack_from("<QQQ", rec, 0)
            code = lambda a: base <= a < base + 0x42f2000
            if code(imp):
                print(f"  hit {h:#x}  as-record-key: imp {imp:#x} "
                      f"(engine +{imp-base:#x})  unk {unk:#x}")
                continue
            pre = P.read_mem(pid, h - 0x10, 0x10)
            pkey, pimp = struct.unpack("<QQ", pre) if pre else (0, 0)
            if pkey == sel and code(h):
                print(f"  hit {h:#x}  as-record-IMP: engine +{h-base:#x}")
                continue
            # Context dump: what is around it?
            ctx = struct.unpack("<6Q", rec)
            print(f"  hit {h:#x}  ctx " + " ".join(f"{w:#x}" for w in ctx))


if __name__ == "__main__":
    main()
