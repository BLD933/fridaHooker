"""Round-trip the engine's own getters: write spin, ask the engine what it is.

    python3 probe_getter_roundtrip.py

THE POINT.  A raw memory write can land and be echoed back by the read while the
engine never sees it.  The engine's own getter cannot echo what it never read, so a
write that the getter returns is a write the engine has.

THE OFFSETS, from the engine's own accessors (probe_getters.py):

    velocity      ldr q0, [x0, #0x30]                    +0x30, +0x38
    spin          ldur q0,[x0,#0x48] + ldr d1,[x0,#0x58]  +0x48, +0x50, +0x58
    mass          ldr d0, [x0, #0x60]                    +0x60

THE CATCH.  The getters return their result through the AAPCS64 INDIRECT-RESULT
register, which for a struct is x8 -- and `pt_call` sets x0..x7 but not x8.  So
calling the getter naively means the engine writes its result into whatever x8
happens to hold, which is not a buffer the caller can read.

So this script does not call the getters directly.  It calls them with x8 pointed
at a SCRATCH page in the target (mapped by Call._map_rwx), then reads that page.
That is the round-trip: the engine's own code reads its own field, and the caller
reads the page the engine wrote.

READ-ONLY EXCEPT FOR THE FIELDS IT WRITES on the cue ball.
"""
import os
import re
import struct
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

import predict_shot as P                       # noqa: E402
from hooker import Call                        # noqa: E402

PKG = "com.miniclip.eightballpool"

VEL_GETTER = 0x2C4997C
SPIN_GETTER = 0x2C49934
MASS_GETTER = 0x2C49994
POS_GETTER = 0x2C4995C

F_POS = 0x20
F_VEL = 0x30
F_SPIN = 0x48
F_MASS = 0x60
F_STATE = 0xA4


def log(m):
    print(m, flush=True)


def main():
    pid = int(P.sh(f"pidof {PKG}").split()[0])
    base = P.engine_base(pid)
    step, fetch = P.find_step_and_fetch(pid, base)
    log(f"pid={pid}  base={base:#x}")

    # ONLY the MCRenderer threads.  Scanning ALL of them arms a breakpoint on
    # the UI thread too, and that freezes the game until its watchdog kills it
    # (measured: am_proc_died, no tombstone -- 2026-10-21).
    tids = P.renderer_tids(pid)
    hit = P.sh(f"/data/local/tmp/tidscan {step:x} 4 {' '.join(tids)} 2>&1")
    rows = [(int(t), int(h)) for t, h in re.findall(r"^TID (\d+) HITS (\d+)$", hit, re.M)]
    fired = sorted((r for r in rows if r[1] > 0), key=lambda x: -x[1])
    if not fired:
        raise SystemExit("no thread reaches the step -- not on a table")
    tid = fired[0][0]
    log(f"physics tid = {tid}")

    out = P.sh(f"timeout 20 /data/local/tmp/rdwatch {tid} {step:x} {(1 << 1):#x} 15 1 2>&1",
               timeout=40)
    x22 = None
    for line in out.splitlines():
        if "x1=" in line:
            x22 = int(line.split("x1=")[1].split()[0], 16)
            break
    if x22 is None:
        raise SystemExit("the step did not trap")
    saved_flag = P.read_mem(pid, x22, 1)
    saved_dt = P.read_mem(pid, x22 + 8, 8)

    try:
        P.root(f"nohup /data/local/tmp/holdbyte {pid} {x22:X} 01 120 "
               f">/data/local/tmp/hold.out 2>&1 &")
        time.sleep(1.4)
        o = P.sh(f"timeout 25 /data/local/tmp/rdwatch {tid} {fetch:x} "
                 f"{(1 << 8):#x} 15 1 2>&1", timeout=45)
        arr, _, traps = P.parse_probe(o)
        if not arr:
            raise SystemExit(f"no array (traps={traps})")
        balls = P.snapshot(pid, arr)
        on = [(p, b) for p, _, b in balls if b["state"] == 1]
        if not on:
            raise SystemExit("no ball on the table")
        # Any ball is fine -- the getters are per-ball.  Pick the one nearest the
        # middle, and note it is a LIVE ball.
        cue_addr, cue = min(on, key=lambda t: abs(t[1]["x"]))
        log(f"the ball under test is {cue_addr:#x}  id={cue['id']}  "
            f"pos=({cue['x']:.2f},{cue['y']:.2f})")

        # The DEVICE, not just a pid. Call(pid=...) builds its own Device with no serial
        # and transport_mode="auto"; when hookerd is already up it dials it and gets
        # root, but any fallback to adb then runs with no -s and no su key, and pt_call's
        # SEIZE comes back EPERM -- which reads as "the game refuses to be traced".
        # Pass the same adb/serial/key this probe already uses.
        _adb = P._adb()
        from hooker.device import Device as _Device
        dev = _Device(serial=(_adb[2] if len(_adb) > 2 else None),
                      sukey=P.SUKEY, check_device=False)
        c = Call(device=dev, pid=pid, tid=tid)
        g = c.gadget_in(process_name=PKG)
        log(f"gadget {g:#x}")
        scratch = c._map_rwx(0x1000)
        log(f"scratch page {scratch:#x}")
        if not scratch:
            raise SystemExit("no scratch page -- the round trip cannot be read")

        def live_tid(preferred=None):
            """A MCRenderer tid that exists RIGHT NOW.

            The renderer threads are short-lived: measured over 10 s the set went
            1 -> 6 -> 4 threads, and a tid picked before the gate work was gone by
            the time pt_call attached, so SEIZE failed with ESRCH and that reads as
            "the game refuses to be traced". Re-resolve per call, prefer the one that
            was proven to reach the physics step, and name the failure when none is
            left rather than attaching to a corpse.
            """
            alive = []
            for x in P.sh(f"for d in /proc/{pid}/task/*; do "
                          f"c=$(cat $d/comm 2>/dev/null); "
                          f"[ \"$c\" = MCRenderer ] && basename $d; done").split():
                if x.isdigit() and P.sh(f"ls -d /proc/{x} 2>/dev/null").strip():
                    alive.append(int(x))
            if preferred in alive:
                return preferred
            if not alive:
                raise SystemExit(
                    f"no MCRenderer thread is alive in pid {pid} (the game is "
                    f"{'running' if P.sh(f'pidof {PKG}').strip() else 'GONE'}). "
                    "Aborting: an ESRCH from attaching to a dead tid is not a "
                    "statement about the engine.")
            return alive[0]

        def call_getter(off, name):
            """Call the getter with its out-parameter register set to the scratch page.

            THE REGISTER MAPPING.  The getters are ObjC methods: (self, _cmd, out).
            pt_call puts its arguments at x0..x7, so the call is

                x0 = the ball        (self)
                x1 = the scratch     (the out-parameter, which the getter writes to)
                x2 = the selector     (unused by these getters)

            The earlier version passed the out-parameter in x8, which is where AAPCS64
            puts the indirect-result register -- but pt_call does not SET x8, so the
            engine wrote its result wherever x8 happened to be.  The arguments belong
            in x0..x2 because this is a method call with an explicit out-parameter,
            not a C function returning a struct.
            """
            c.tid = live_tid(preferred=tid)
            r = c.call(base + off, [cue_addr, scratch, 0])
            blob = P.read_mem(pid, scratch, 64)
            return r, blob

        log("\n=== the CONTROL: the engine reads its own fields ===")
        for off, name, size in ((POS_GETTER, "position", 16),
                                (VEL_GETTER, "velocity", 16),
                                (SPIN_GETTER, "spin", 24),
                                (MASS_GETTER, "mass", 8)):
            r, blob = call_getter(off, name)
            vals = struct.unpack_from("<4d", blob, 0)
            log(f"  {name:10s} x0={r:#x}  "
                f"scratch=({vals[0]:.6g}, {vals[1]:.6g}, {vals[2]:.6g}, {vals[3]:.6g})")

        log("\n=== the ROUND TRIP: write spin, ask the engine what it is ===")
        want = (123.0, -45.0, 77.0)
        P.write_mem(pid, cue_addr + F_SPIN, struct.pack("<3d", *want))
        raw = struct.unpack("<3d", P.read_mem(pid, cue_addr + F_SPIN, 24))
        log(f"  wrote spin {want}   raw memory reads back {raw}")
        r, blob = call_getter(SPIN_GETTER, "spin")
        got = struct.unpack_from("<3d", blob, 0)
        log(f"  the engine's spin getter returned {got}")
        ok = all(abs(a - b) < 1e-6 for a, b in zip(want, got))
        log(f"  {'MATCH' if ok else 'MISMATCH'}  <- the getter {'SEES' if ok else 'does NOT see'} the write")

        log("\n=== and velocity, the same way ===")
        wantv = (-12.5, 7.25)
        P.write_mem(pid, cue_addr + F_VEL, struct.pack("<2d", *wantv))
        rawv = struct.unpack("<2d", P.read_mem(pid, cue_addr + F_VEL, 16))
        log(f"  wrote velocity {wantv}   raw memory reads back {rawv}")
        r, blob = call_getter(VEL_GETTER, "velocity")
        gotv = struct.unpack_from("<2d", blob, 0)
        log(f"  the engine's velocity getter returned {gotv}")
        okv = all(abs(a - b) < 1e-6 for a, b in zip(wantv, gotv))
        log(f"  {'MATCH' if okv else 'MISMATCH'}  <- the getter {'SEES' if okv else 'does NOT see'} the write")
    finally:
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.5)
        P.write_mem(pid, x22, saved_flag)
        P.write_mem(pid, x22 + 8, saved_dt)
        log("\nreleased the gate and restored the flag and the dt")


if __name__ == "__main__":
    main()
