"""Read the game's 16 ball positions straight out of memory and print them in world coords.

This is the ground truth that the screen fit is validated against: if the pixels say the
cue is at (-59, -2) and the engine says (-59.4, -1.7), the world frame is the same frame
the physics uses and predictions can be drawn on the screen.
"""
import struct
import sys
import os
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
import predict_shot as P

N = 16


def main():
    pid = int(P.sh("pidof %s" % P.PKG).strip().split()[0])
    base = P.engine_base(pid)
    print("pid=%d base=%#x" % (pid, base))
    step, fetch = P.find_step_and_fetch(pid, base)
    tid, hits = P.pick_physics_tid(pid, base, step)
    print("physics tid %s (%d hits)  step=%#x fetch=%#x" % (tid, hits, step, fetch))

    P.root("nohup /data/local/tmp/holdbyte %s %X 01 900 >/dev/null 2>&1 &" % (pid, 0)) if False else None

    # the gate byte lives in x22 at the step; find it
    o = P.sh("timeout 20 /data/local/tmp/rdwatch %d %x %x 8 1 2>&1" % (tid, step + 0x40, 1 << 22))
    x22 = next((int(l.split("x22=")[1].split()[0], 16) for l in o.splitlines() if "x22=" in l), None)
    print("gate %#x" % x22)

    # the fetch probe only fires while the physics is RUNNING, so hold the gate at 1
    P.root("nohup /data/local/tmp/holdbyte %s %X 01 900 >/dev/null 2>&1 &" % (pid, x22))
    time.sleep(1.2)
    array = None
    for _ in range(12):
        out = P.sh("timeout 25 /data/local/tmp/rdwatch %d %x %x 12 1 2>&1" % (tid, fetch, 1 << 8))
        a, _, traps = P.parse_probe(out)
        if a:
            array = a
            break
        time.sleep(0.8)
    P.sh("pkill -9 -f holdbyte")
    if not array:
        raise SystemExit("array not found")
    print("array %#x" % array)

    print("\n  slot  id  type   state        x           y          vx          vy")
    for i in range(N):
        b = P.read_mem(pid, array + i * 8, 8)
        ptr = struct.unpack("<Q", b)[0]
        blob = P.read_mem(pid, ptr, 0x180)
        if not blob:
            print("  %4d  (unreadable)" % i)
            continue
        x, y = struct.unpack_from("<dd", blob, 0x20)
        vx, vy = struct.unpack_from("<dd", blob, 0x30)
        typ = struct.unpack_from("<Q", blob, 0xA0)[0] & 0xFFFFFFFF
        st = struct.unpack_from("<i", blob, 0xA4)[0]
        bid = struct.unpack_from("<i", blob, 0xA8)[0]
        print("  %4d  %2d  %4d  %5d  %9.3f  %9.3f  %9.3f  %9.3f"
              % (i, bid, typ, st, x, y, vx, vy))


main()
