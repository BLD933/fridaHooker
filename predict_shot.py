#!/usr/bin/env python3
"""predict_shot.py — predict where the rack ends up, using the game's own physics.

The mechanism is the hardware-breakpoint one already proven on this device
(hbscan / rdwatch / velcap): `perf_event_open` with PERF_TYPE_BREAKPOINT programs
only the arm64 debug registers, so nothing is written to the game's `.text` and
no signal reaches its userspace. A software breakpoint would be a real code
patch, and AppDome SIGKILLs the process while one sits there, so this deliberately
never uses ptrace.

How a prediction is produced:

  1. Arm a hw execute breakpoint on the step's ball fetch
     (`ldr x28, [x8, x25, lsl #3]`). Every trap hands us x8, the ball-pointer
     array, and x2, the dt pointer. Both are plain pointers into the game's heap.
  2. Snapshot every ball's full struct out of /proc/<pid>/mem.
  3. Set the cue ball's velocity to the candidate shot.
  4. Let the game run its own integrator for a while -- no injection, no
     reimplementation of physics. The snapshot is taken again afterwards.
  5. Report the new positions, then restore the snapshot byte for byte so the
     real game is left exactly as it was found.

The catch that shapes the whole design: the step early-outs unless the timestep
advances, so the ball loop only runs while balls are actually moving. The window
therefore has to be opened by firing a shot, which is what --gesture does.
"""
import argparse
import struct
import subprocess
import sys
import time

PKG = "com.miniclip.eightballpool"

# Offsets inside the ball struct, all confirmed live on this build.
BALL_HALFWIDTH = 0x10     # double, reads 136.0 -- used to validate a ball
BALL_POS = 0x20           # double x, double y
BALL_VEL = 0x30           # double vx, double vy
BALL_RADIUS = 0x40        # double, reads 3.8005
BALL_STATE = 0xA4         # int32, 1 = on table, 4 = pocketed
BALL_ID = 0xA8            # int32 ball number, confirmed by slot i -> id i (0 = white cue)
BALL_SNAP = 0x180         # bytes snapshotted per ball (the whole struct)

STATE_ONTABLE = 1
MIN_POS = 0x7000000000    # plausible heap pointers on this device
MAX_POS = 0x8000000000
STEP_OFF = 0x3A94DD4      # step, relative to the engine mapping start
BALL_SIZE = 0x180         # one ball struct; the array's pointers are this far apart
# arm64 perf user-register indices; x0..x30 are 0..30, sp is 31
R_X8, R_X22, R_X26, R_X27 = 8, 22, 26, 27


def sh(cmd, timeout=60):
    return subprocess.run(["adb", "shell", f"su -c '{cmd}'"],
                          capture_output=True, text=True, timeout=timeout).stdout.strip()


def read_mem(pid, addr, n):
    """Read n bytes from the game.

    The size must keep its 0x prefix: procread parses it with strtoul(.., 0), so
    a bare "b0" reads as invalid decimal, becomes 0, and yields an empty read that
    looks exactly like a block of zeros. That masquerade cost real time here.
    """
    subprocess.run(
        ["adb", "shell", f"su -c '/data/local/tmp/procread {pid} {addr:x} 0x{n:x} "
         f"/data/local/tmp/ps.bin'"], capture_output=True)
    subprocess.run(["adb", "pull", "/data/local/tmp/ps.bin", "/tmp/ps.bin"],
                   capture_output=True)
    data = open("/tmp/ps.bin", "rb").read()
    if len(data) != n:
        raise RuntimeError(f"short read at {addr:#x}: wanted {n}, got {len(data)}")
    return data


def write_mem(pid, addr, data):
    subprocess.run(
        ["adb", "shell", f"su -c '/data/local/tmp/procwrite {pid} {addr:x} {data.hex()}'"],
        capture_output=True, check=True)


def parse_ball(blob):
    px, py = struct.unpack_from("<dd", blob, BALL_POS)
    vx, vy = struct.unpack_from("<dd", blob, BALL_VEL)
    return {
        "halfw": struct.unpack_from("<d", blob, BALL_HALFWIDTH)[0],
        "x": px, "y": py, "vx": vx, "vy": vy,
        "r": struct.unpack_from("<d", blob, BALL_RADIUS)[0],
        "id": struct.unpack_from("<i", blob, BALL_ID)[0],
        "state": struct.unpack_from("<i", blob, BALL_STATE)[0],
    }


def is_ball(b):
    return abs(b["halfw"] - 136.0) < 1e-6 and 3.0 < b["r"] < 4.5


def engine_base(pid):
    maps = sh(f"cat /proc/{pid}/maps | grep -i VHx1KJM | head -1")
    return int(maps.split("-")[0], 16)


def find_step_and_fetch(pid, base):
    """Locate the step and the ball loop that actually walks the rack.

    There are TWO indexed ball loads in the step, not one, and the difference
    matters:

      step+0x17c  ldr x26, [x8, x27, lsl #3]   <- the loop that runs
      step+0x3e8  ldr x28, [x8, x25, lsl #3]   <- never reached

    The step opens with

      ldr d0, [x22, #8]
      b.le #substep_tail

    so the whole body -- both loops -- is skipped whenever the timestep has not
    advanced. The second load sits behind a path that only runs once the earlier
    work has produced a new state, and against a live table it stays at exactly
    zero traps while the first one gives hundreds. Probing the dead one was the
    single reason this reported "no trap at the ball fetch" for hours.

    Both are found by scanning rather than by trusting a fixed offset, because
    the step moves between builds.
    """
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    body = read_mem(pid, base + STEP_OFF, 0x600)
    step = None
    for off in range(0, len(body) - 4, 4):
        # A prologue that spills x28/x27 pairs plus the frame pointers.
        if body[off:off + 4] == bytes.fromhex("fd7bbda9"):
            step = base + STEP_OFF + off
            break
    if step is None:
        step = base + STEP_OFF

    body = read_mem(pid, step, 0x600)
    fetch = None
    for ins in md.disasm(body, step):
        if (ins.mnemonic == "ldr" and "x26" in ins.op_str.split(",")[0]
                and "x8" in ins.op_str and "x27" in ins.op_str
                and "lsl #3" in ins.op_str):
            fetch = ins.address
            break
    return step, fetch


def physics_tid(pid):
    """Which thread runs the physics.

    Found by hit count rather than by name: two threads are called MCRenderer and
    only one of them ever reaches the step, and which one changes between
    launches. Anything scoring zero across several candidate addresses is not it.
    """
    cands = []
    for t in sh(f"ls /proc/{pid}/task").split():
        comm = sh(f"cat /proc/{pid}/task/{t}/comm")
        if comm in ("MCRenderer", "RenderThread", "GLThread"):
            cands.append(t)
    return cands


def pick_physics_tid(pid, base, step):
    """hbscan every candidate thread and keep the one that hits the step entry."""
    for tid in physics_tid(pid):
        out = sh(f"timeout 20 /data/local/tmp/hbscan {tid} {step:x} 1 2 2>&1", timeout=40)
        for line in out.splitlines():
            if "hits" in line:
                hits = int(line.split("hits")[1].strip())
                if hits > 0:
                    return tid, hits
    return None, 0


def capture_array(pid, fetch_addr, secs, gesture):
    """Trap the live ball loop once and return the ball-pointer array address.

    x8 holds the array base for the whole loop, so any sample will do; x22 is the
    timestep struct and x27 the running ball index, kept for diagnostics.

    The step early-outs unless the timestep advances, so the loop is only reachable
    while balls are moving -- hence the gesture.

    The trailing `1` is rdwatch's n_want: disarm after one sample. The fetch runs
    ~700/s, so staying armed for the whole window would put thousands of traps on the
    render thread and kill the game in a vendor GL teardown race.
    """
    mask = (1 << R_X8) | (1 << R_X22) | (1 << R_X26) | (1 << R_X27)
    # Fire first, probe second. A backgrounded pipeline forked inside the same
    # script as the probe is torn down by the adb shell before its swipes run, so
    # arming first and firing underneath silently produces zero hits at an address
    # that is provably busy.
    if gesture:
        sh("sh /data/local/tmp/fire_shot.sh 0 >/dev/null 2>&1 & sleep 0.2")
    cmd = (f"timeout {secs + 10} /data/local/tmp/rdwatch {PHYS_TID} "
           f"{fetch_addr:x} {mask:#x} {secs} 1 2>&1")
    return sh(cmd, timeout=secs + 30)


def parse_probe(out):
    """Pull the first x8 and x22 out of the probe's sample lines.

    x8 is the ball array; x22 is the timestep struct whose accumulator at +8 is what
    the step's gate branches on. x2 is not in the capture mask at all -- asking for it
    here made `dt` None on every run, quietly, because a missing key and a captured
    register are the same `.get()` result.
    """
    arr = dt = None
    for line in out.splitlines():
        if "x8=" not in line:
            continue
        d = {}
        for part in line.split():
            if "=" in part and part.startswith("x"):
                k, v = part.split("=", 1)
                try:
                    d[k] = int(v, 16)
                except ValueError:
                    pass
        if "x8" in d and arr is None:
            arr, dt = d["x8"], d.get(f"x{R_X22}")
    return arr, dt


def wait_rest(pid, array, timeout=60.0):
    """Block until every ball is stationary.

    Used for both ends of the comparison. The array can only be captured while the
    table is moving -- the step's gate skips the loop at rest -- so the shot that
    opened the window is still in flight when the first snapshot would otherwise be
    taken, and a fixed --settle sleep leaves the last snapshot mid-flight too.
    Snapshotting either end mid-motion makes every reported delta a blend of that
    break and the injected impulse, and the cue appears to start 74 units from the
    rack for no reason. Poll instead.
    """
    deadline = time.time() + timeout
    balls = []
    while True:
        balls = snapshot(pid, array)
        if balls and all(abs(b["vx"]) < 1e-3 and abs(b["vy"]) < 1e-3
                         for _, _, b in balls):
            return balls
        if time.time() >= deadline:
            return balls
        time.sleep(1.0)


def snapshot(pid, array):
    """Read every ball out of the pointer array, validating each as a ball.

    The array is 16 slots, one per ball, and each pointer targets a 0x180-byte
    struct. Validation is on values rather than on count: tableHalfWidth reads
    136.0 and the radius 3.800 for a real ball, which nothing else in the heap
    does by accident.
    """
    raw = read_mem(pid, array, BALL_SIZE)
    ptrs = [struct.unpack_from("<Q", raw, i)[0] for i in range(0, len(raw), 8)]
    balls = []
    for p in ptrs:
        if not (MIN_POS <= p <= MAX_POS):
            continue
        blob = read_mem(pid, p, BALL_SIZE)
        b = parse_ball(blob)
        if is_ball(b):
            balls.append((p, blob, b))
    return balls


def wait_for_break(pid, fetch_addr, timeout=10.0):
    """Block until the physics thread has actually entered the gated ball loop.

    This replaces the fixed sleep that used to sit between the shot gesture and the
    impulse injection, and it is what makes the prediction reproducible.

    Measured: with no impulse at all, a fixed rack fired by the same gesture settles
    bit-for-bit identically run to run -- 16/16 balls, worst divergence 0.000000. The
    engine is deterministic. But injecting the impulse after a wall-clock sleep gives
    2/16 balls identical and the rest scattered up to 165 units apart, with several
    agreeing to 1e-5. That pattern is not chaos: it is a deterministic engine whose
    collision outcome is seeded by frame timing. The balls that agreed are the ones the
    cue never reached; everything downstream of the first collision split because the
    impulse landed a fraction of a tick earlier or later and the cue met a different
    ball. Chaos cannot produce exact agreement on some balls and 165-unit disagreement
    on others.

    So the impulse has to go in at a position the engine defines, not the clock. The
    physics thread entering this loop IS that position: it is the loop's own entry, it
    fires once per break, and it is what `capture_array` already arms. Probing it with
    rdwatch and injecting on its first sample puts the write at a repeatable point in
    the break.

    One sample is all this needs, so rdwatch is told `n_want=1` and disarms itself the
    moment the loop is reached. Leaving it armed was not free: the fetch runs ~700/s,
    so an armed-for-the-window probe put thousands of traps on MCRenderer, which is the
    game's render thread, and starving that thread is what killed the process on 19:36
    -- see docs/CALLING-GAME-PHYSICS.md "Trap #7".

    Returns True if the loop was entered, False on timeout (the gesture may have
    missed, in which case the caller must not inject).
    """
    if PHYS_TID is None:
        return False
    out = sh(f"timeout {int(timeout) + 5} /data/local/tmp/rdwatch {PHYS_TID} "
             f"{fetch_addr:x} {1 << R_X8:#x} {int(timeout)} 1 2>&1", timeout=timeout + 20)
    return "x8=" in out


def main():
    global PHYS_TID
    ap = argparse.ArgumentParser()
    ap.add_argument("--cue", type=int, default=0,
                    help="ball id to launch: 0 = white cue, 1..15 = object balls")
    ap.add_argument("--vx", type=float, default=0.0, help="cue velocity x")
    ap.add_argument("--vy", type=float, default=0.0, help="cue velocity y")
    ap.add_argument("--settle", type=float, default=4.0,
                    help="seconds to let the real physics run after the impulse")
    ap.add_argument("--no-gesture", action="store_true")
    ap.add_argument("--no-restore", action="store_true")
    args = ap.parse_args()

    # pidof prints nothing when the game is not running, so guard before indexing.
    pids = sh(f"pidof {PKG}").split()
    if not pids:
        print("game is not running")
        return 1
    pid = pids[0]

    base = engine_base(pid)
    step, fetch = find_step_and_fetch(pid, base)
    print(f"pid={pid} base={base:#x}\n  step={step:#x}  ball_fetch={fetch:#x}")

    PHYS_TID, hits = pick_physics_tid(pid, base, step)
    if PHYS_TID is None:
        print("no thread reaches the physics step")
        return 1
    print(f"  physics thread {PHYS_TID} ({hits} hits)")

    out = capture_array(pid, fetch, 30, not args.no_gesture)
    array, dt = parse_probe(out)
    if not array:
        print("no trap at the ball fetch -- the shot window may have been missed\n"
              + out)
        return 1
    print(f"  ball array={array:#x}  dt={dt and hex(dt)}")

    before = wait_rest(pid, array)
    print(f"\nBEFORE  {len(before)} balls (at rest)")
    for i, (p, blob, b) in enumerate(before):
        print(f"  id={b['id']:2d} {p:#018x} pos=({b['x']:9.3f},{b['y']:9.3f}) "
              f"vel=({b['vx']:7.3f},{b['vy']:7.3f}) state={b['state']}")

    # The cue is picked by ball id, not by "first resting ball": that heuristic was
    # picking an arbitrary object ball whenever the cue had been pocketed, and a
    # prediction aimed from the wrong ball is worse than no prediction.
    cue = None
    for i, (p, blob, b) in enumerate(before):
        if b["id"] == args.cue and b["state"] == STATE_ONTABLE:
            cue = i
            break
    if cue is None:
        ids = sorted(b["id"] for _, _, b in before if b["state"] == STATE_ONTABLE)
        print(f"\nno ball with id {args.cue} on the table; on-table ids: {ids}\n"
              "pass --cue <id>")
        return 1

    save = {p: blob for p, blob, _ in before}
    cue_addr = before[cue][0]
    print(f"\nimpulse: ball id {args.cue} at {cue_addr:#x} -> "
          f"v=({args.vx:.3f},{args.vy:.3f})")

    try:
        if not args.no_gesture:
            # Order matters and it is the opposite of the obvious one. The loop is
            # gated on the timestep advancing, so a ball only integrates while the
            # table is moving -- but the game also rewrites every ball's velocity
            # as it consumes the shot. So: start the shot first, let it get going,
            # and only then inject. Writing before the swipe is silently discarded
            # by the game, which then reports "0 balls moved" against a perfectly
            # healthy engine.
            sh("sh /data/local/tmp/fire_shot.sh 0 >/dev/null 2>&1 & sleep 0.2")
            # Wait for the engine's own signal, not the clock. The wall-clock sleep
            # that used to sit here is what made the prediction irreproducible;
            # see wait_for_break for the measurement.
            if not wait_for_break(pid, fetch, 10.0):
                print("\nthe break never entered the ball loop -- not injecting")
                return 1

        write_mem(pid, cue_addr + BALL_VEL,
                  struct.pack("<dd", args.vx, args.vy))
        # Read it straight back. A write into a struct field the integrator does
        # not consume is silently discarded the next time the game touches the
        # ball, and the prediction then reports "0 balls moved" against a
        # perfectly healthy engine -- so the round trip is checked, not assumed.
        back = parse_ball(read_mem(pid, cue_addr, BALL_SIZE))
        print(f"  readback vel=({back['vx']:.3f},{back['vy']:.3f})")

        time.sleep(args.settle)
        after = wait_rest(pid, array)
        print(f"\nAFTER   {len(after)} balls (at rest)")
        for i, (p, blob, b) in enumerate(after):
            print(f"  id={b['id']:2d} {p:#018x} pos=({b['x']:9.3f},{b['y']:9.3f}) "
                  f"vel=({b['vx']:7.3f},{b['vy']:7.3f}) state={b['state']}")

        moved = [(b0["id"], b0, b1) for (_, _, b0), (_, _, b1) in zip(before, after)
                 if abs(b0["x"] - b1["x"]) > 1e-6 or abs(b0["y"] - b1["y"]) > 1e-6]
        print(f"\nPREDICTED MOVEMENT  ({len(moved)} balls)")
        for bid, b0, b1 in sorted(moved):
            print(f"  id={bid:2d} ({b0['x']:9.3f},{b0['y']:9.3f}) -> "
                  f"({b1['x']:9.3f},{b1['y']:9.3f})  "
                  f"d=({b1['x'] - b0['x']:8.3f},{b1['y'] - b0['y']:8.3f})")
    finally:
        if not args.no_restore:
            for p, blob, _ in before:
                write_mem(pid, p, blob)
            print(f"\nrestored {len(before)} balls byte for byte")
    return 0


if __name__ == "__main__":
    sys.exit(main())