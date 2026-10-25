"""Verify the live controller/shot pair found by the heap shape scan.

Reads the controller and shot objects, the aim/power/english fields the setter
IMPs store, and polls them briefly.  Read-only: no writes, no calls, no shots.

    python3 probes/live_shot_read.py
"""
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import predict_shot as P                       # noqa: E402
from sel_resolve import read_cache, read_method_lists  # noqa: E402

CTRL = 0x782ABD7E08
SHOT = 0x71E65B2F08
SHOT_CLS = 0x7825A90670
WANT = ("setAimAngle:", "setPower:", "setEnglish:", "simulateShot:time:")


def u64(pid, addr):
    b = P.read_mem(pid, addr, 8)
    return struct.unpack("<Q", b)[0] if b and len(b) == 8 else None


def f64(pid, addr):
    b = P.read_mem(pid, addr, 8)
    return struct.unpack("<d", b)[0] if b and len(b) == 8 else None


def u8(pid, addr):
    b = P.read_mem(pid, addr, 1)
    return b[0] if b else None


def chain_methods(pid, cls):
    found = {}
    seen = set()
    cur = cls
    while cur and cur not in seen and len(seen) < 12:
        seen.add(cur)
        try:
            methods = dict(read_cache(pid, cur))
            methods.update(read_method_lists(pid, cur))
        except Exception:                       # noqa: BLE001
            methods = {}
        for name, imp in methods.items():
            found.setdefault(name, imp)
        cur = u64(pid, cur + 8)
    return found


def snapshot(pid):
    shot = u64(pid, CTRL + 0x4D0)
    row = {
        "shot": shot,
        "shot_cls": u64(pid, shot) if shot else None,
        "aim_obj": u64(pid, shot + 0x3B8) if shot else None,
        "english_ctrl": u64(pid, CTRL + 0x4E0),
        "animator": u64(pid, CTRL + 0x4E8),
    }
    if row["aim_obj"]:
        row["aim"] = f64(pid, row["aim_obj"] + 0x28)
        row["aim_notify"] = u8(pid, row["aim_obj"] + 0x30)
    if shot:
        row["power_raw"] = f64(pid, shot + 0x3C0)
        row["power_scaled"] = f64(pid, shot + 0x428)
        row["power_scale"] = f64(pid, shot + 0x488)
        row["eng_a"] = f64(pid, shot + 0x3C8)
        row["eng_b"] = f64(pid, shot + 0x3D0)
        row["eng_c"] = f64(pid, shot + 0x600)
        row["eng_d"] = f64(pid, shot + 0x610)
        row["eng_e"] = f64(pid, shot + 0x608)
        row["flag_3cf"] = u8(pid, shot + 0x3CF)
        row["flag_3d2"] = u8(pid, shot + 0x3D2)
    return row


def main():
    pid = int(P.sh("pidof %s" % P.PKG).split()[0])
    base = P.engine_base(pid)
    print("pid=%d base=%#x" % (pid, base))

    print("\n=== controller ===")
    print("ctrl            %#x" % CTRL)
    print("ctrl class      %#x" % (u64(pid, CTRL) or 0))
    print("ctrl+0x4d0 shot %#x (expected %#x)" % (u64(pid, CTRL + 0x4D0) or 0, SHOT))
    for off in range(0, 0x560, 8):
        v = u64(pid, CTRL + off)
        if not v or v < 0x700000000000:
            continue
        head = u64(pid, v)
        if head and head > 0x700000000000:
            print("  +%#05x -> %#x  [0]=%#x" % (off, v, head))

    shot_cls = u64(pid, SHOT)
    print("\nshot class      %#x (expected %#x) match=%s"
          % (shot_cls or 0, SHOT_CLS, shot_cls == SHOT_CLS))
    methods = chain_methods(pid, shot_cls) if shot_cls else {}
    print("class chain: %d named methods" % len(methods))
    for name in WANT:
        imp = methods.get(name)
        print("  %-20s %s" % (name, ("%#x (engine +%#x)" % (imp, imp - base))
                              if imp else "NOT FOUND"))

    print("\n=== shot field poll (2 s) ===")
    keys = ("aim", "aim_notify", "power_raw", "power_scaled", "power_scale",
            "eng_a", "eng_b", "eng_c", "eng_d", "eng_e", "flag_3cf", "flag_3d2")
    last = None
    for i in range(9):
        row = snapshot(pid)
        if not row["shot"]:
            print("shot pointer vanished")
            break
        view = " ".join("%s=%s" % (k, row.get(k)) for k in keys)
        if view != last:
            print("t=%4.2fs  %s" % (i * 0.25, view))
            last = view
        time.sleep(0.25)

    row = snapshot(pid)
    eng = row["english_ctrl"] or 0
    anim = row["animator"] or 0
    print("\nshot class now  %#x" % (u64(pid, SHOT) or 0))
    print("english ctrl    %#x  (class %#x)"
          % (eng, (u64(pid, eng) or 0) if eng else 0))
    print("animator        %#x  (class %#x)"
          % (anim, (u64(pid, anim) or 0) if anim else 0))

    print("\n=== static references in engine mappings ===")
    dev = P._dev()
    maps = P.root("cat /proc/%d/maps" % pid)
    ranges = []
    for line in maps.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        lo_s, hi_s = parts[0].split("-")
        lo, hi = int(lo_s, 16), int(hi_s, 16)
        if not parts[1].startswith("r"):
            continue
        if lo < base or lo >= base + 0x6000000:
            continue
        ranges.append((lo, hi, parts[1]))
    for label, addr in (("ctrl", CTRL), ("shot", SHOT)):
        hits = []
        pat = struct.pack("<Q", addr)
        for lo, hi, _ in ranges:
            hits.extend(dev.transport.mem_scan(pid, pattern=pat, lo=lo, hi=hi,
                                               max_hits=40, timeout=60))
        print("%s %#x: %d static ref(s)" % (label, addr, len(hits)))
        for h in hits[:10]:
            ctx = P.read_mem(pid, h - 8, 0x18)
            words = struct.unpack("<3Q", ctx) if ctx and len(ctx) == 0x18 else ()
            print("  %#x  ctx %s" % (h, " ".join("%#x" % w for w in words)))

    print("\nread-only: nothing written, nothing called")


if __name__ == "__main__":
    main()
