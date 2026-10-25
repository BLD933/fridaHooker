"""Compare the shape-scan controller with the physics-step x0 object.

Both have the documented +0x4d0 / +0x4e0 / +0x4e8 layout, so one of them is the
player's input controller and the other may be a physics-side twin (other
player, replay, etc.).  Compare class chains, shot classes and live fields.

READ-ONLY.
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import predict_shot as P                       # noqa: E402
from sel_resolve import read_cache, read_method_lists, cstr  # noqa: E402

CTRL_A = 0x782ABD7E08      # shape-scan hit: class 0x78253615c0
CTRL_B = 0x71F00F0008      # physics step x0: class 0x78258efaf8
WANT = ("setAimAngle:", "setPower:", "setEnglish:", "simulateShot:time:",
        "aimAngle", "showPlayerInputsWithTime:")


def u64(pid, addr):
    b = P.read_mem(pid, addr, 8)
    return struct.unpack("<Q", b)[0] if b and len(b) == 8 else None


def f64(pid, addr):
    b = P.read_mem(pid, addr, 8)
    return struct.unpack("<d", b)[0] if b and len(b) == 8 else None


def chain(pid, cls):
    found, seen, cur = {}, set(), cls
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


def obj_report(pid, tag, ctrl):
    print("\n=== %s controller %#x ===" % (tag, ctrl))
    cls = u64(pid, ctrl)
    print("class %#x" % (cls or 0))
    shot = u64(pid, ctrl + 0x4D0)
    eng = u64(pid, ctrl + 0x4E0)
    anim = u64(pid, ctrl + 0x4E8)
    print("shot %#x  english %#x  animator %#x" % (shot or 0, eng or 0, anim or 0))
    if shot:
        print("shot class %#x" % (u64(pid, shot) or 0))
        aim_obj = u64(pid, shot + 0x3B8)
        print("aim obj %#x" % (aim_obj or 0))
        if aim_obj:
            print("aim %.12f rad  notify %s"
                  % (f64(pid, aim_obj + 0x28) or 0.0,
                     P.read_mem(pid, aim_obj + 0x30, 1)))
        print("power raw %.12f  scaled %.12f  scale %.12f"
              % (f64(pid, shot + 0x3C0) or 0.0,
                 f64(pid, shot + 0x428) or 0.0,
                 f64(pid, shot + 0x488) or 0.0))
        print("eng %r %r  %r %r  %r"
              % (f64(pid, shot + 0x3C8), f64(pid, shot + 0x3D0),
                 f64(pid, shot + 0x600), f64(pid, shot + 0x610),
                 f64(pid, shot + 0x608)))
    if eng:
        print("english class %#x" % (u64(pid, eng) or 0))
    if anim:
        print("animator class %#x" % (u64(pid, anim) or 0))
    if cls:
        methods = chain(pid, cls)
        print("class chain methods: %d" % len(methods))
        for name in WANT:
            imp = methods.get(name)
            if imp:
                print("  %-30s %#x" % (name, imp))
    return shot


def main():
    pid = int(P.sh("pidof %s" % P.PKG).split()[0])
    base = P.engine_base(pid)
    print("pid %d base %#x" % (pid, base))
    shot_a = obj_report(pid, "shape-scan", CTRL_A)
    shot_b = obj_report(pid, "physics-x0", CTRL_B)

    print("\n=== cross references ===")
    for label, obj in (("A", CTRL_A), ("B", CTRL_B)):
        blob = P.read_mem(pid, obj, 0x198)
        if blob:
            ptrs = [(off, struct.unpack_from("<Q", blob, off)[0])
                    for off in range(0, 0x198, 8)]
            ptrs = [(off, v) for off, v in ptrs if v and v > 0x700000000000]
            print("%s references: %s" % (label, " ".join(
                "+%#x->%#x" % (off, v) for off, v in ptrs)))

    print("\n=== scene-class identity ===")
    for tag, ctrl in (("A", CTRL_A), ("B", CTRL_B)):
        cls = u64(pid, ctrl)
        parent = u64(pid, cls + 8) if cls else 0
        print("%s cls %#x parent %#x" % (tag, cls or 0, parent or 0))
        blob = P.read_mem(pid, cls, 0x48)
        if blob:
            words = struct.unpack("<9Q", blob)
            print("   descriptor: " + " ".join("%#x" % w for w in words))
    # Same selector, different IMP?  Compare the IMPs from each chain.
    ma = chain(pid, u64(pid, CTRL_A)) if u64(pid, CTRL_A) else {}
    mb = chain(pid, u64(pid, CTRL_B)) if u64(pid, CTRL_B) else {}
    for name in WANT:
        a, b = ma.get(name), mb.get(name)
        if a or b:
            print("  %-30s A=%s B=%s same=%s"
                  % (name, ("%#x" % a) if a else "-", ("%#x" % b) if b else "-",
                     a == b))

    print("\nread-only: nothing written, nothing called")


if __name__ == "__main__":
    main()
