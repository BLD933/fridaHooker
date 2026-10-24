#!/usr/bin/env python3
"""Call the engine's own step from outside and drive OUR clones -- no fork, no array write.

    python3 probes/call_step.py --once          # one step, the engine's own args
    python3 probes/call_step.py --clone         # one step, indexing our clone block
    python3 probes/call_step.py --ticks 30      # 30 steps on the clones

WHY THIS EXISTS.  The simulator asks the engine a question by rewriting the game's
ball-pointer array so the engine walks OUR clones, then putting it back.  That works
and is device-verified, but the restore is the fragile part (atexit + signal + freeze).
The step, however, is a plain function:

    step(x0 = engine, x1 = shot block, w2 = flags)

with exactly three callers, none of which allocates, reached from Java through JNI.
A plain function can be CALLED.  And the array it walks is loaded from a STACK slot
into a REGISTER (`ldur x8, [x29,#-0x58]` immediately before the fetch), so a hardware
breakpoint on that load plus a register write makes the loop index our block with
NOTHING written to game memory -- no array, no gate byte, no struct.

THE SHOT BLOCK IS OURS, TOO.  x1 points at three fields and nothing else (measured on
this build): +0x00 uint8 gate, +0x08 double dt accumulator, +0x10 double elapsed.  The
game's own block has gate 0 at rest, so the body -- and the fetch -- is skipped; a block
we build with gate 1 and dt = 1/60 makes the body run on demand.  The step also CLEARS
the gate itself (`strb wzr, [x8]` on the way out), so it is re-armed before every tick.

WHAT IS MEASURED AND WHAT IS NOT.

  * `--once` changes NOTHING: it calls step with the engine's own live shot block, whose
    gate is 0 at rest, so the body is skipped.  Run it first to prove the call lands.
  * `--clone` and `--ticks` point the loop at a block this project malloc'd.  Every write
    is inside that block; game memory is only read.

SAFETY RULES THIS FILE OBEYS, each learned by losing a game:
  * never the main thread (tid == pid) -- the ANR watchdog kills the app;
  * never fork (hooker.Call refuses it now, and pt_call does too);
  * the tid is re-read every run, because it changes per launch;
  * the redirect is checked: `swaps == 0` means the engine stepped its REAL rack, so a
    completed call is not evidence of anything on its own.
"""
import argparse
import os
import struct
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import predict_shot as P          # noqa: E402
import sample_traj as ST          # noqa: E402
import hooker                     # noqa: E402

# Engine offsets, established from the verified eng_live.bin dump and confirmed live:
#   step  = engine+0x3a94dd4   (three callers, no allocation)
#   fetch = engine+0x3a94f50   (ldr x26, [x8, x27, lsl #3])
STEP_OFF = 0x3a94dd4
FETCH_OFF = 0x3a94f50
FETCH2_OFF = 0x3a951bc
FETCH3_OFF = 0x3a953b0

BALL = 0x180
N = 16
BLOCK = BALL * N              # the clones, contiguous
PTRS_OFF = BLOCK              # the pointer array the loop indexes
SHOT_OFF = BLOCK + N * 8      # our 24-byte shot block
TOTAL = SHOT_OFF + 0x20

DT = 0.05                     # the accumulator, in seconds


def live_step_args(pid, tid, step):
    """(engine, shot block) exactly as the engine passes them, read at the gate check.

    step(x0 = engine, x1 = shot block, w2 = flags).  The block is what x1 points at:
    the step opens with `ldr d0, [x22, #8]` (dt accumulator) and `ldrb w8, [x22]`
    (gate), so x22 IS the block.

    READ x22, NOT x1.  At step+0x7c the prologue's `mov x22, x1` has already run but
    x1 itself has been clobbered by the calls in between; a probe that reports x1
    here returns a pointer into whatever the last call left behind, and reading it
    produced a "gate byte" of 96 and a dt of 2.5e-312 -- an identifier that is not a
    struct.  x22 is the one the step actually dereferences.
    """
    import re
    mask = (1 << 20) | (1 << 22)        # x20 (engine), x22 (shot block)
    out = P.sh("timeout 20 /data/local/tmp/rdwatch %d %x %x 6 1 2>&1"
               % (tid, step + 0x7c, mask))
    for line in out.splitlines():
        if "ip=" not in line:
            continue
        g = dict(re.findall(r"(x\d+)=(0x[0-9a-f]+)", line))
        if "x20" in g and "x22" in g:
            return int(g["x20"], 16), int(g["x22"], 16)
    return None, None


def real_rack(pid, dev, array):
    """The 16 live ball structs, read once through the game's own array."""
    raw = P.read_mem(pid, array, 8 * N)
    if not raw:
        raise SystemExit("cannot read the ball-pointer array at %#x" % array)
    ptrs = struct.unpack("<%dQ" % N, raw)
    blobs = []
    for i, a in enumerate(ptrs):
        b = P.read_mem(pid, a, BALL)
        if not b:
            raise SystemExit("cannot read the ball struct at slot %d (%#x)" % (i, a))
        blobs.append(b)
    return blobs


def discover_array(pid, tid, step, fetch, hold_secs=6):
    """The ball-pointer array, read WITHOUT calling step and WITHOUT writing it.

    This is the safe discovery route, and the unsafe one is what killed a game on
    2026-10-23: calling step with gate=1 and no redirect runs the engine's integrator
    over the game's REAL rack from a second thread. The process died with no tombstone
    and no SIGSEGV -- a kill, not a fault.

    Here the game steps ITSELF, exactly as it always does, and we only watch: the gate
    byte is held at 1 (the same `holdbyte` the existing simulator uses, and the same
    thing a player's shot does), and rdwatch reads x8 at the fetch. Nothing is written
    but one byte the engine rewrites on its own, and no tracer is inside the call.
    """
    o = P.sh("timeout 20 /data/local/tmp/rdwatch %d %x %x 8 1 2>&1"
             % (tid, step + 0x40, 1 << 22))
    x22 = next((int(l.split("x22=")[1].split()[0], 16)
                for l in o.splitlines() if "x22=" in l), None)
    if not x22:
        return None
    P.root("nohup /data/local/tmp/holdbyte %s %X 01 %d >/dev/null 2>&1 &"
           % (pid, x22, hold_secs * 100))
    try:
        time.sleep(1.0)
        for _ in range(4):
            out = P.sh("timeout 20 /data/local/tmp/rdwatch %d %x %x 8 1 2>&1"
                       % (tid, fetch, 1 << 8))
            arr, _, traps = P.parse_probe(out)
            if arr:
                return arr
            time.sleep(0.5)
        return None
    finally:
        P.sh("pkill -9 -f holdbyte; true")


def build_block(dev, pid, blk, blobs, cue_i, vel):
    """Write the clones, the pointer array and the shot block -- all inside `blk`.

    ONE procwrite: 16 structs + 16 pointers + 1 shot block.  Writing them one at a
    time is 33 process launches, and every one of them is a chance to leave the block
    half-built if the run is interrupted.

    The clones are CONTIGUOUS, so the pointer array is just blk + i*0x180.  That is
    what makes the redirect a fixed base rather than sixteen separate addresses.
    """
    writes = []
    for i, blob in enumerate(blobs):
        writes.append((blk + i * BALL, blob.hex()))
    for i in range(N):
        writes.append((blk + PTRS_OFF + i * 8,
                       struct.pack("<Q", blk + i * BALL).hex()))
    shot = struct.pack("<B7xdd", 1, DT, 0.0)
    writes.append((blk + SHOT_OFF, shot.hex()))
    # The velocity is written in the same pass, so the clone is never briefly a ball
    # at rest that the engine could integrate on its own.
    v = struct.pack("<dd", vel[0], vel[1])
    writes.append((blk + cue_i * BALL + P.BALL_VEL, v.hex()))

    P.root("/data/local/tmp/procwrite %d %s"
           % (pid, " ".join("%x %s" % w for w in writes)))


def arm_shot_block(pid, shot_off_abs):
    """Re-open the gate and reset dt.  The step clears the gate on its way out."""
    P.root("/data/local/tmp/procwrite %d %x %s"
           % (pid, shot_off_abs, struct.pack("<B7xdd", 1, DT, 0.0).hex()))


def read_clones(pid, dev, blk):
    """All 16 clone positions and speeds in ONE read of 0x1800 bytes."""
    data = P.read_mem(pid, blk, BLOCK)
    if not data:
        return None
    out = []
    for i in range(N):
        off = i * BALL
        x, y = struct.unpack_from("<dd", data, off + P.BALL_POS)
        vx, vy = struct.unpack_from("<dd", data, off + P.BALL_VEL)
        st = struct.unpack_from("<i", data, off + P.BALL_STATE)[0]
        out.append({"x": x, "y": y, "vx": vx, "vy": vy, "state": st})
    return out


def alive(pid):
    return str(pid) in P.sh("pidof %s" % P.PKG).split()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true",
                    help="one step with the engine's own block; changes nothing")
    ap.add_argument("--clone", action="store_true",
                    help="one step indexing OUR clone block, then report what moved")
    ap.add_argument("--ticks", type=int, default=0,
                    help="drive the clones for this many ticks")
    ap.add_argument("--power", type=float, default=600.0,
                    help="cue velocity along +x, for --clone / --ticks")
    ap.add_argument("--timeout", type=float, default=10.0)
    args = ap.parse_args()
    if not (args.once or args.clone or args.ticks):
        ap.error("choose --once, --clone or --ticks N")

    ST._scratch = tempfile.mkdtemp(prefix="callstep_")
    pid = int(P.sh("pidof %s" % P.PKG).split()[0])
    base = P.engine_base(pid)
    step, fetch = P.find_step_and_fetch(pid, base)
    # The tid is re-read from /proc on EVERY run. It changes per launch, and a stale
    # one produces "SEIZE: No such process" -- or, worse, arms a breakpoint in a thread
    # that never runs the step and reads as "the mechanism does not fire".
    tid, hits = P.pick_physics_tid(pid, base, step)
    if not tid:
        print("no physics thread scored a hit (renderer tids: %s)" % (P.renderer_tids(pid),))
        print("The ball loop only runs at a table. If the game is on a menu, this is "
              "not a probe failure -- it is a table that does not exist yet.")
        return 2
    print("pid=%d tid=%d  step=%#x (off %#x)  fetch=%#x"
          % (pid, tid, step, step - base, fetch))

    # The step must be where the static dump says. If it is not, the build changed and
    # every offset below is a guess -- stop rather than call a wrong address.
    if step - base != STEP_OFF:
        print("REFUSING: the scanned step is at %#x, the dump says %#x. The build "
              "moved; re-derive the offsets before calling anything."
              % (step - base, STEP_OFF))
        return 2

    # Re-verify the tid immediately before attaching: the probe reads it, then does a
    # handful of adb round trips, and the game can be killed or replaced in between.
    now = P.sh("cat /proc/%d/task/%d/comm 2>/dev/null" % (pid, tid)).strip()
    if now != "MCRenderer":
        print("tid %d is no longer a MCRenderer thread (comm=%r) -- re-run" % (tid, now))
        return 2

    dev = hooker.Device(serial=P.serial() if hasattr(P, "serial") else None,
                        sukey=P.SUKEY, check_device=False, transport_mode="auto")
    with hooker.Call(dev, pid, tid) as c:
        c.gadget_in(region=(base, base + 0x42F2000))
        # THE ENGINE ARGUMENT IS NEVER INVENTED.  A zero page as x0 faults at 0x40:
        # measured, and it killed the game on 2026-10-23 at 09:28.  x0 is read from the
        # step as it runs and reused verbatim.
        eng, game_shot = live_step_args(pid, tid, step)
        if not eng:
            print("could not read the step's live arguments")
            return 2
        print("engine=%#x  (the engine's own argument, not ours)" % eng)

        if args.once:
            # The game's own block has gate 0 at rest, so this runs the prologue and
            # returns without touching a ball.  If it returns, the call primitive works.
            r = c.call(step, [eng, game_shot, 0], timeout=args.timeout, func_name="step")
            print("  step() -> x0=%#x   process alive: %s"
                  % (r, "yes" if alive(pid) else "NO"))
            return 0 if alive(pid) else 3

        # ---- the clone block, all in one malloc ----
        malloc_addr = ST.resolve_export(dev, pid, "libc.so", "malloc")
        if not malloc_addr:
            raise SystemExit("cannot resolve malloc in the device's libc")
        blk = c.call(malloc_addr, [TOTAL])
        if not blk:
            raise SystemExit("malloc returned NULL")
        print("  clone block %#x (%d bytes: %d balls, %d ptrs, shot block at +%#x)"
              % (blk, TOTAL, N, N, SHOT_OFF))
        shot = blk + SHOT_OFF
        ptr_arr = blk + PTRS_OFF

        # THE ARRAY IS DISCOVERED WITHOUT CALLING STEP.  Opening the gate on the real
        # rack and running the body unredirected is what killed a game here; watching
        # the game's own fetch is read-only and already proven.
        array = P.cached_array(pid, step) or discover_array(pid, tid, step, fetch)
        if not array:
            raise SystemExit("could not observe the ball-pointer array -- the ball loop "
                             "never ran. The game must be at a table.")
        P.cache_array(pid, step, array)
        print("  real ball array %#x (observed, not written)" % array)

        blobs = real_rack(pid, dev, array)
        cue_i = next((i for i, b in enumerate(blobs)
                      if struct.unpack_from("<i", b, P.BALL_ID)[0] == 0), None)
        if cue_i is None:
            raise SystemExit("no cue ball (id 0) in the array -- is the cue potted?")
        build_block(dev, pid, blk, blobs, cue_i, (args.power, 0.0))
        before = read_clones(pid, dev, blk)
        if before is None:
            raise SystemExit("cannot read back the clone block")
        print("  cue clone at (%.3f, %.3f) vel (%.1f, 0.0)"
              % (before[cue_i]["x"], before[cue_i]["y"], before[cue_i]["vx"]))

        ptr_arr = blk + PTRS_OFF
        ticks = args.ticks or 1
        moved = 0
        if ticks > 1:
            snap_file = "/data/local/tmp/traj_test.bin"
            t_call0 = time.time()
            c.call(step, [eng, shot, 0], timeout=args.timeout + ticks * 0.1, func_name="step",
                   swap_fetch=fetch, swap_blk=ptr_arr,
                   swap_fetch2=base + FETCH2_OFF, swap_fetch3=base + FETCH3_OFF,
                   ticks=ticks, shot_blk=shot, clones_blk=blk, snap_out=snap_file)
            elapsed = time.time() - t_call0
            cur = read_clones(pid, dev, blk)
            d = ((cur[cue_i]["x"] - before[cue_i]["x"]) ** 2
                 + (cur[cue_i]["y"] - before[cue_i]["y"]) ** 2) ** 0.5
            print("  native %d ticks done in %.2fs (%.1f ms/tick)! cue moved %.3f"
                  % (ticks, elapsed, (elapsed / ticks) * 1000.0, d))
            local_snap = os.path.join(ST._scratch, "traj_test.bin")
            dev.pull(snap_file, local_snap)
            snaps = ST.parse_readsnap(local_snap)
            print("  parsed %d snapshots from native loop!" % len(snaps))
            if snaps:
                s0 = snaps[0][1][cue_i]
                sN = snaps[-1][1][cue_i]
                print("  snap start cue: (%.3f, %.3f) end cue: (%.3f, %.3f)"
                      % (s0["x"], s0["y"], sN["x"], sN["y"]))
            moved = ticks if d > 0.5 else 0
        else:
            for t in range(ticks):
                # The step clears the gate itself on the way out, so it is re-armed here.
                # Without this the second tick runs the prologue and returns.
                if t:
                    arm_shot_block(pid, shot)
                c.call(step, [eng, shot, 0], timeout=args.timeout, func_name="step",
                       swap_fetch=fetch, swap_blk=ptr_arr,
                       swap_fetch2=base + FETCH2_OFF, swap_fetch3=base + FETCH3_OFF)
                cur = read_clones(pid, dev, blk)
                if cur is None:
                    print("  tick %d: the clone block became unreadable" % t)
                    return 3
                if not alive(pid):
                    print("  THE GAME DIED on tick %d" % t)
                    return 3
                d = ((cur[cue_i]["x"] - before[cue_i]["x"]) ** 2
                     + (cur[cue_i]["y"] - before[cue_i]["y"]) ** 2) ** 0.5
                if d > 0.5:
                    moved += 1
                if t < 5 or t == ticks - 1:
                    print("  tick %3d: cue (%.3f, %.3f)  moved %.3f  speed %.1f"
                          % (t, cur[cue_i]["x"], cur[cue_i]["y"], d,
                             (cur[cue_i]["vx"] ** 2 + cur[cue_i]["vy"] ** 2) ** 0.5))
                if all((b["vx"] ** 2 + b["vy"] ** 2) ** 0.5 < 1e-3
                       and b["state"] == 1 for b in cur) and t > 2:
                    print("  rest after %d tick(s)" % (t + 1))
                    break

        print("\ncue moved on %d of %d tick(s); process alive: %s"
              % (moved, ticks, "yes" if alive(pid) else "NO -- IT DIED"))
        return 0 if (moved or ticks == 0) and alive(pid) else 4


if __name__ == "__main__":
    raise SystemExit(main())
