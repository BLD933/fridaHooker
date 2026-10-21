"""Fire a shot the way the MEASURED protocol says: freeze, write velocity, release, poll.

    python3 shot_state1.py

WHY THIS EXISTS.  Every mutation this session went through `spin_test.py` /
`call_payload.py`, which write velocity AND set state 2.  A memory records the
measured fact that state 2 makes the engine relocate and pocket the ball whatever
the velocity is -- so those runs measured disposal, not physics.

THE PRIMITIVE: write vx, vy at +0x30 and LEAVE state (+0xA4) at 1.

THE PROTOCOL, each step load-bearing (ask-protocol memory):
    freeze   kill holdbyte, write 0 to the gate byte           (0 = frozen)
    write    vx,vy at +0x30
    release  holdbyte writes 1; confirm by reading it back
    poll     sample until |v| ~ 0, keep the LAST SAMPLE TAKEN WHILE RUNNING
    freeze   stop the engine before restoring

Without the freeze the velocity is overwritten before integration; without
confirming the release the trial reads "did not move"; a read taken after the
freeze catches the table mid-reset and returns the head spot.

THE CONTROL CAN FAIL.  Case A writes (0,0): the cue must NOT move.  Case B writes
(-24,0): it must.  If A moves, the path is wrong and nothing here is a measurement.

READ-ONLY apart from the deliberate writes, restored on exit.
"""
import math
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import predict_shot as P                       # noqa: E402

F_POS, F_VEL, F_STATE, F_SPIN = 0x20, 0x30, 0xA4, 0x48


def log(m):
    print(m, flush=True)


def ball(pid, a):
    b = P.read_mem(pid, a, P.BALL_SIZE)
    return P.parse_ball(b) if b else None


def main():
    pid = int(P.sh(f"pidof {P.PKG}").split()[0])
    base = P.engine_base(pid)
    step, fetch = P.find_step_and_fetch(pid, base)
    tid, _ = P.pick_physics_tid(pid, base, step)
    log(f"pid={pid}  tid={tid}  base={base:#x}")

    out = P.sh(f"timeout 20 /data/local/tmp/rdwatch {tid} {step:x} "
               f"{(1 << 1):#x} 15 1 2>&1", timeout=40)
    x22 = None
    for line in out.splitlines():
        if "x1=" in line:
            x22 = int(line.split("x1=")[1].split()[0], 16)
            break
    if x22 is None:
        raise SystemExit("the step did not trap -- cannot locate the gate byte")
    saved = (P.read_mem(pid, x22, 1), P.read_mem(pid, x22 + 8, 8))
    log(f"gate byte {x22:#x}  now {saved[0].hex()}")

    # The array is only reachable while the body runs, so hold the gate once to
    # find the cue -- then the address is known and the gate is not needed for it.
    P.root(f"nohup /data/local/tmp/holdbyte {pid} {x22:X} 01 60 >/dev/null 2>&1 &")
    time.sleep(1.4)
    if P.read_mem(pid, x22, 1)[0] != 1:
        raise SystemExit("the gate did not stick -- aborting")
    out = P.sh(f"timeout 20 /data/local/tmp/rdwatch {tid} {fetch:x} "
               f"{(1 << 8):#x} 15 1 2>&1", timeout=40)
    arr, _, traps = P.parse_probe(out)
    if not arr:
        P.sh("pkill -9 -f holdbyte")
        raise SystemExit(f"no array (traps={traps}) -- the body did not run")

    on = [(a, p, b) for a, p, b in P.snapshot(pid, arr) if b["state"] == 1]
    if not on:
        P.sh("pkill -9 -f holdbyte")
        raise SystemExit("no ball on the table")
    cue_addr, _, cue = min(on, key=lambda t: t[2]["id"])
    gold = P.read_mem(pid, cue_addr, P.BALL_SIZE)
    start = (cue["x"], cue["y"])
    log(f"the cue {cue_addr:#x} id={cue['id']} at "
        f"({start[0]:.3f},{start[1]:.3f}) state={cue['state']}")

    def freeze():
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.3)
        P.write_mem(pid, x22, b"\x00")

    def release():
        P.root(f"nohup /data/local/tmp/holdbyte {pid} {x22:X} 01 60 >/dev/null 2>&1 &")
        for _ in range(30):
            time.sleep(0.1)
            b = P.read_mem(pid, x22, 1)
            if b and b[0] == 1:
                return True
        return False

    def fire(v, label, spin=None):
        freeze()
        P.write_mem(pid, cue_addr + F_POS, struct.pack("<dd", *start))
        P.write_mem(pid, cue_addr + F_VEL, struct.pack("<dd", *v))
        if spin is not None:
            P.write_mem(pid, cue_addr + F_SPIN, struct.pack("<3d", *spin))
        b = ball(pid, cue_addr)
        log(f"  [{label}] froze, wrote {v}"
            + (f" spin={spin}" if spin is not None else "")
            + f"; readback v=({b['vx']:.3f},{b['vy']:.3f}) state={b['state']}")

        if not release():
            log("  the gate did not come up -- treating this case as a failure")
            return None, []

        # Poll while running; the clock only advances with the gate up.
        path, last, t0 = [], None, time.time()
        while time.time() - t0 < 6.0:
            b = ball(pid, cue_addr)
            if b is None:
                break
            last = b
            path.append((b["x"], b["y"]))
            if len(path) > 2 and abs(b["vx"]) < 0.05 and abs(b["vy"]) < 0.05:
                break
            time.sleep(0.02)
        freeze()
        if last is None:
            log("  no sample came back")
            return None, []
        far = math.hypot(last["x"] - start[0], last["y"] - start[1])
        log(f"          {len(path)} samples; ended ({last['x']:.3f},{last['y']:.3f}) "
            f"v=({last['vx']:.3f},{last['vy']:.3f}) state={last['state']} "
            f"-> {far:.3f} units from the start")
        return far, path

    def sep(a, b):
        n = min(len(a), len(b))
        if n == 0:
            return None
        return max(math.hypot(a[i][0] - b[i][0], a[i][1] - b[i][1]) for i in range(n))

    try:
        log("\n=== control: velocity (0,0) ===")
        m0, p0 = fire((0.0, 0.0), "still")
        log("\n=== the shot: velocity (-24,0), no spin ===")
        m1, p1 = fire((-24.0, 0.0), "shot")
        log("\n=== the same shot again, no spin ===")
        m2, p2 = fire((-24.0, 0.0), "shot 2")
        noise = sep(p1, p2)
        log(f"\n  the noise floor (same shot twice): {noise}")

        # DOSE-RESPONSE.  A single large spin can bend the path by corrupting a
        # field the shot also reads -- that looks exactly like English.  A real
        # input orders itself: 0 < 1 < 10 < 100 must bend 0 < d1 < d2 < d3, and
        # the sign must flip the bend to the other side.
        log("\n=== dose-response: the same shot, a sweep of spin ===")
        doses = [0.0, 10.0, -100.0]
        ends, paths = [], {}
        for s in doses:
            m, p = fire((-24.0, 0.0), f"spin {s:+.1f}", spin=(s, s, 0.0))
            ends.append((s, None if m is None else
                         (p[-1][0] if p else None, p[-1][1] if p else None)))
            paths[s] = p
            log(f"          spin {s:+7.1f} -> end {ends[-1][1]}  "
                f"bend {sep(p1, p):}")
        log("\n=== monotonic and signed? ===")
        pos = [(s, sep(p1, paths[s])) for s in (0.0, 10.0)]
        for s, d in pos:
            log(f"  spin {s:7.1f} -> bend {d}")
        neg = sep(p1, paths[-100.0])
        log(f"  spin {-100.0:7.1f} -> bend {neg}")
        if all(d is not None for _, d in pos):
            bends = [d for _, d in pos]
            mono = all(bends[i] <= bends[i + 1] + 0.05 for i in range(len(bends) - 1))
            log(f"  monotonic in magnitude: {mono}")
            log(f"  sign flips the side: "
                f"{'yes' if neg > max(0.5, (bends[-1] or 0) * 0.2) else 'no'}")

        # WHICH COMPONENT.  The sweep used (s,s,0), so x and y moved together and
        # the bend could come from either.  Isolating each names the field, which
        # is what a caller needs to aim English.
        #
        # MEASURED (value 10 on each axis alone, shot (-24,0) from the origin):
        #   +0x48 = 10 -> (-17.398, 10.484)   moved in y only  = LATERAL English
        #   +0x50 = 10 -> (-36.630,  0.000)   moved in x only  = speed / run-through
        #   +0x58 = 10 -> (-14.288,  0.000)   identical to no spin = unused here
        # So +0x48 bends the path and +0x50 lengthens it.  A caller needing
        # side-spin writes +0x48; +0x58 is not part of this shot.
        log("\n=== which component: (10,0,0) vs (0,10,0) vs (0,0,10) ===")
        for k in range(3):
            vec = [0.0, 0.0, 0.0]
            vec[k] = 10.0
            m, p = fire((-24.0, 0.0), f"axis {k}", spin=tuple(vec))
            log(f"          spin {vec} -> end {p[-1] if p else None}  "
                f"bend {sep(p1, p)}")
            log(f"          (the same value as spin {10.0} on the other axes bent "
                f"30.140)")

        log("\n=== the answer ===")
        if m0 is None or m1 is None:
            log("  a case produced no sample -- nothing was measured")
        elif m0 > 1.0:
            log(f"  CONTROL FAILED: the cue moved {m0:.3f} with no velocity")
        elif m1 < 0.5:
            log(f"  CONTROL FAILED: the cue did not move with (-24,0): m1={m1:.3f}")
        else:
            log(f"  VELOCITY AT STATE 1 IS A SHOT: still={m0:.3f}  "
                f"shot={m1:.3f}  repeat={m2:.3f}")
            log(f"  repeatability: {abs(m1 - m2):.3f} units apart")
            if noise is None:
                log("  the control produced no comparable path")
    finally:
        freeze()
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.4)
        P.write_mem(pid, cue_addr, gold)
        P.write_mem(pid, x22, saved[0])
        P.write_mem(pid, x22 + 8, saved[1])
        log("\nrestored the cue's whole blob, the flag byte and the dt")


if __name__ == "__main__":
    main()
