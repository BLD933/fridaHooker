"""Read ball+0x18 -- the inner object the crashing resolver dereferences.

CRASH-LOCATED.md, corrected chain:

    #02  0x3b95548   physics step:  blr x8          (call the ball's method)
    #01  0x2d482cc   inside it:     bl 0x3dba2bc    (resolve an inner object)
    #00  0x3dba348   the cache:     ldr x20,[x0,#0x40]   <- x0 == 0

The method is FUN_02d48214(ball, ...):  uVar5 = *(ball + 0x18) and it resolves
that.  FUN_03dba2bc then loads x20 = *(uVar5) and, on the cbz, TAIL-CALLS the
cache with x0 = NULL -- the "guard" branch is the faulting path, not a guard.

So the crash condition is:  *(ball + 0x18) == 0.

This prints the raw 8 bytes at +0x18 for every ball in the array, plus what
*(ball+0x18) points at, so the condition can be checked rather than assumed.
"""
import struct
import sys
import os

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
import predict_shot as P  # noqa: E402

PID = int(sys.argv[1]) if len(sys.argv) > 1 else 26879
ARRAY = int(sys.argv[2], 16) if len(sys.argv) > 2 else 0x780d2af100

BALL_SIZE = 0x180
INNER = 0x18


def main():
    raw = P.read_mem(PID, ARRAY, 16 * 8)
    ptrs = struct.unpack("<16Q", raw)
    print("array %#x -> %d pointers" % (ARRAY, len(ptrs)))
    print()
    print("slot  ball            +0x18 (inner obj)   *(+0x18)   state  halfw")
    for i, p in enumerate(ptrs):
        if p == 0:
            print("%4d  %016x  %s" % (i, p, "(null slot)"))
            continue
        blob = P.read_mem(PID, p, BALL_SIZE)
        if blob is None:
            print("%4d  %016x  unreadable" % (i, p))
            continue
        inner = struct.unpack_from("<Q", blob, INNER)[0]
        state = struct.unpack_from("<i", blob, 0xA4)[0]
        halfw = struct.unpack_from("<d", blob, 0x10)[0]
        # what does the inner object point at? that is the vtable slot the
        # resolver dereferences at +0x40.
        head = P.read_mem(PID, inner, 8) if inner else None
        headv = struct.unpack("<Q", head)[0] if head else None
        print("%4d  %016x  %016x  %s  %5d  %6.1f" % (
            i, p, inner,
            ("NULL  <-- CRASH CONDITION" if inner == 0
             else ("%016x" % headv) if headv is not None else "unreadable"),
            state, halfw))


if __name__ == "__main__":
    main()
