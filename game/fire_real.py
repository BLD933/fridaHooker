#!/usr/bin/env python3
"""Fire ONE real break into the real rack, and restore nothing.

    python3 fire_real.py --vx 600 --vy 0

Every other script here restores the rack afterwards.  That is right for a clone
simulation and wrong for a break: the whole-rack restore is what killed the
process on a fired shot (see WHY-RESTORE-CRASHES.md), and it also puts the balls
back, which is the opposite of what a break is for.  Only the gate byte is
touched on the way out -- it is the one thing that must not be left high.

The rack is read back after the balls settle so the caller can aim at a table
that is actually open.
"""
import argparse
import os
import struct
import subprocess
import sys
import time

# The device serial is NOT hard-coded here.  It used to be "172.32.1.94:5555", a TCP address that went away in a reboot; the
# stale value then made every root() call return empty with "device not found" on
# stderr, which reads as a broken probe rather than a broken address.  predict_shot
# resolves the serial the same way hooker.Device does -- the configured one if it is
# attached, otherwise the one device that is -- so the environment is left alone
# and the default is the USB serial that is actually there.
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

import predict_shot as P            # noqa: E402
import sample_traj as ST            # noqa: E402
import tempfile                     # noqa: E402

ST._scratch = tempfile.mkdtemp(prefix="fire_")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vx", type=float, default=600.0)
    ap.add_argument("--vy", type=float, default=0.0)
    ap.add_argument("--settle", type=float, default=14.0,
                    help="max seconds to wait for rest (returns as soon as all "
                         "balls are still)")
    ap.add_argument("--record", action="store_true",
                    help="record the shot with readsnap16 so animate_traj.py can draw it")
    ap.add_argument("--traj-out", default="/tmp/real_shot.bin",
                    help="with --record, where the device recording is pulled to")
    args = ap.parse_args()

    pid = int(P.sh("pidof %s" % P.PKG).split()[0])
    base = P.engine_base(pid)
    step, fetch = P.find_step_and_fetch(pid, base)
    tid, _ = P.pick_physics_tid(pid, base, step)
    if not tid:
        raise SystemExit("no physics thread -- not at a table")

    o = P.sh("timeout 20 /data/local/tmp/rdwatch %d %x %x 8 1 2>&1"
             % (tid, step + 0x40, 1 << 22))
    x22 = next((int(l.split("x22=")[1].split()[0], 16)
                for l in o.splitlines() if "x22=" in l), None)
    if not x22:
        raise SystemExit("no gate byte")

    def freeze():
        """Hold the gate SHUT so the write lands on a table nothing is stepping.

        Launching holdbyte with 01 is the opposite of this -- it pins the byte
        high, which is running.  Naming this freeze while doing that let the
        readback come back as (16.56, -20.02) against a written (-449.94, 7.13):
        the engine had already integrated the shot before the check.
        """
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.35)
        P.write_mem(pid, x22, b"\x00")
        time.sleep(0.3)

    def release():
        P.root("nohup /data/local/tmp/holdbyte %s %X 01 900 >/dev/null 2>&1 &"
               % (pid, x22))
        time.sleep(1.2)

    # The array probe needs the gate OPEN -- the fetch only traps when the body
    # runs, so probing a frozen table spins out the whole retry budget and
    # reports "no ball array" on a perfectly good table.  Hold it, probe, then
    # shut it for the write.
    P.root("nohup /data/local/tmp/holdbyte %s %X 01 900 >/dev/null 2>&1 &"
           % (pid, x22))
    time.sleep(1.2)
    array = None
    for _ in range(12):
        o = P.sh("timeout 25 /data/local/tmp/rdwatch %d %x %x 12 1 2>&1"
                 % (tid, fetch, 1 << 8))
        a, _, _ = P.parse_probe(o)
        if a:
            array = a
            break
        time.sleep(0.8)
    if not array:
        raise SystemExit("no ball array")

    ptrs = []
    for i in range(16):
        ptrs.append(struct.unpack("<Q", P.read_mem(pid, array + i * 8, 8))[0])
    cue_addr = None
    for p in ptrs:
        blob = P.read_mem(pid, p, ST.BALL)
        if not blob:
            # A single failed read under load is not "there is no ball there".
            # Letting None through raised TypeError inside parse_ball, which is
            # a probe bug being reported as a bad table.
            continue
        b = ST.parse_ball(blob)
        if b["id"] == 0:
            cue_addr = p
            print("cue at (%.2f, %.2f) state %d" % (b["x"], b["y"], b["state"]))
    if cue_addr is None:
        raise SystemExit("no cue ball")

    freeze()
    P.write_mem(pid, cue_addr + P.BALL_VEL, struct.pack("<dd", args.vx, args.vy))
    # The readback is retried: adb over USB drops under the load this puts on the
    # device, and a single failed read was being reported as "no readback", which
    # the caller reads as a failed fire.  The shot had already been written.
    back = None
    for _ in range(5):
        try:
            back = ST.parse_ball(P.read_mem(pid, cue_addr, ST.BALL))
            break
        except Exception:
            time.sleep(0.5)
    if back is not None:
        print("wrote velocity; readback (%.2f, %.2f) state %d"
              % (back["vx"], back["vy"], back["state"]))
    else:
        print("wrote velocity; readback UNAVAILABLE (the write still went in)")

    # RECORD THE REAL SHOT so it can be animated -- and start the recorder BEFORE the
    # release, not after it. Started after, the first record lands mid-shot: measured
    # on a 380/40 break, the cue's first recorded position was already 60 units from
    # where it started, so the animation of a real shot began in the middle of it.
    # readsnap16 is a separate process and does not touch the gate, so it runs while
    # the table is still frozen and the first records are the pre-shot rack.
    #
    # 12 ms is ~83 Hz for 16 scattered structs: enough to see the sequence without
    # pulling a 60 MB file back over adb for every shot.
    snap_file = "/data/local/tmp/fire_%d.bin" % pid
    snap_err = "/data/local/tmp/fire_%d.log" % pid
    snapshot = None
    if args.record:
        if P.sh("ls /data/local/tmp/readsnap16 2>/dev/null").strip():
            # readsnap16 takes 16 addresses: pid, out, secs, interval_us, then addrs.
            addr_args = " ".join("%x" % p for p in ptrs)
            P.root("pkill -9 -f readsnap16; %s %d %s %.1f %d %s >/dev/null 2>%s & "
                   "sleep 0.3; pidof readsnap16"
                   % ("/data/local/tmp/readsnap16", pid, snap_file,
                      args.settle + 2.0, 12000, addr_args, snap_err))
            snapshot = snap_file
        else:
            print("readsnap16 is not on the device -- not recording "
                  "(make readsnap16, or device.deploy(\"readsnap16\"))")
    release()
    print("released")

    # Wait for the table to be STILL, not for a fixed clock.  A break settles in
    # ~2 s and the old fixed 12-14 s sleep was the single largest cost in a shot;
    # a shot that has not settled by --settle is reported, not silently truncated.
    t0 = time.time()
    settled = False
    while time.time() - t0 < args.settle:
        time.sleep(0.5)
        still = True
        for p in ptrs:
            try:
                b = ST.parse_ball(P.read_mem(pid, p, ST.BALL))
            except Exception:
                still = False
                break
            if abs(b["vx"]) > 0.5 or abs(b["vy"]) > 0.5:
                still = False
                break
        if still:
            settled = True
            break
    print("settled after %.1f s%s" % (time.time() - t0,
                                     "" if settled else " (NOT at rest -- reading anyway)"))

    if snapshot:
        # SIGTERM flushes readsnap16's stdio buffer; SIGKILL would drop the tail.
        P.sh("pkill -f readsnap16")
        time.sleep(0.4)
        local = args.traj_out
        try:
            # This script has no Device (it talks to predict_shot only), so the pull
            # goes through the adb argv predict_shot itself resolved -- the same serial
            # every other call here uses.
            r = subprocess.run(P._adb() + ["pull", snapshot, local],
                               capture_output=True, text=True)
            if r.returncode != 0:
                raise RuntimeError((r.stderr or r.stdout).strip()[:200])
            print("recorded the shot -> %s" % local)
        except Exception as e:
            print("could not pull the recording: %s" % e)
        try:
            print("device says: %s" % P.sh("cat %s" % snap_err).strip())
        except Exception:
            pass
        P.sh("rm -f %s %s" % (snapshot, snap_err))

    print("\nafter the break:")
    for p in ptrs:
        b = None
        for _ in range(5):
            try:
                b = ST.parse_ball(P.read_mem(pid, p, ST.BALL))
                break
            except Exception:
                time.sleep(0.8)
        if b is None:
            print("  ball ?  (unreadable)")
            continue
        print("  ball %2d  (%7.2f,%7.2f)  state %d" % (b["id"], b["x"], b["y"], b["state"]))
    P.sh("pkill -9 -f holdbyte")


if __name__ == "__main__":
    main()
