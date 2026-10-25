#!/usr/bin/env python3
"""Aim at a pocket with the ghost-ball construction, simulate it, draw it.

    python3 aim_predict.py --target 7 --pocket TR --power 600

The direction is `ghost = 2*target - pocket`, the point the cue's centre must reach
for the target to leave along the pocket line.  That is the whole geometry; the
engine does the rest, and the trajectory is the engine's own answer, not a model.
"""
import argparse
import json
import math
import os
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

HL, HW = 127.0, 63.5
R_BALL = 3.80048

# AIM POINT, not pocket vertex.  The vertex of a corner pocket is below the line
# the ball's CENTRE can reach: a centre whose y is under -(HW - R) has already
# struck the cushion.  A ball aimed at (-127, -63.5) therefore bounces off the
# bottom rail a few units short of the corner -- measured, not assumed: ball 2 at
# (-90.67,-50.92) aimed at the BL vertex crossed the touch line y=-59.7 at
# x=-117.4 and bounced, and the jaw starts at about x=-117.
#
# The reachable aim point is the vertex pulled in by one radius on each rail.
# Names follow the rendered table: +y is screen-up, so "top" pockets have y > 0.
POCKETS = {"TL": (-HL + R_BALL, HW - R_BALL), "TR": (HL - R_BALL, HW - R_BALL),
           "BL": (-HL + R_BALL, -HW + R_BALL), "BR": (HL - R_BALL, -HW + R_BALL),
           "TM": (0.0, HW - R_BALL), "BM": (0.0, -HW + R_BALL)}


def line_clear(rack, x0, y0, x1, y1, skip):
    """(ok, blocker id) -- is the straight line free of other balls?

    A ghost-ball aim says where to hit; it says nothing about whether the cue
    can REACH that point or whether the object ball can reach the pocket.
    Returning the blocker rather than a bare False keeps a "no clear shot"
    answer distinguishable from a broken geometry -- both print as zero rows.

    The TARGET is not skipped for the cue's leg.  The ghost point sits exactly
    2R from the target by construction, so a cue travelling to a ghost on the
    far side of the target strikes the target on the way and arrives with the
    wrong line of centres.  Skipping the target there is what let a shot at a
    pocket behind the ball pass as "clear" and then be fired.

    THE EPSILON IS NOT COSMETIC.  The target sits EXACTLY 2R from the ghost by
    construction, so the closest approach is 2R to within floating point -- and
    the computed value lands one ULP BELOW 2R about half the time.  A strict
    `< R2` therefore reports the target as blocking its OWN ghost line, and the
    scan silently drops the shot.  Measured over 200,000 random ball/pocket
    pairs: 84,733 of them -- 42% -- were rejected that way.  The epsilon is far
    below any real separation (a ball's centre is either within a ball diameter
    of the line or it is not) and it keeps every intended rejection: a cue on
    the far side of the target is still blocked.

    It lives at module level, not inside main(), because test_aim_geometry.py
    used to carry a COPY of this body -- which is how the 17% false rejection
    survived in the test and the code at the same time.

    `skip_cue` is NOT a parameter, on purpose.  The cue ball blocks the OBJECT leg
    when it lies between the object ball and the pocket, and it must be counted
    there; but on the cue's own leg the cue is the segment's start, so counting it
    would report the cue as blocking itself.  The old code skipped the cue
    unconditionally, which was wrong for the object leg: with the cue placed on
    the object ball's line to the pocket, the shot came out CLEAR in 199,017 of
    199,017 such cases -- every one.

    Deciding it AT THE CALL SITE is how that mistake survived a second time: the
    first fix passed `skip_cue=False` for the object leg, and a test that called
    `line_clear` directly could not see the call site at all.  So the decision is
    made HERE, from the geometry: the cue is the segment's own start point, and
    only then is it skipped.
    """
    dx, dy = x1 - x0, y1 - y0
    L2 = dx * dx + dy * dy
    if L2 <= 0:
        return True, None
    R2 = 2 * R_BALL
    cue_is_start = (abs(x0 - rack[0]["x"]) < 1e-9 and abs(y0 - rack[0]["y"]) < 1e-9)
    for bid, b in rack.items():
        if bid == 0 and cue_is_start:
            continue
        if b["state"] != 1:
            continue
        if bid == skip:
            continue
        f = ((b["x"] - x0) * dx + (b["y"] - y0) * dy) / L2
        if f <= 0.0 or f >= 1.0:
            continue
        px, py = x0 + dx * f, y0 + dy * f
        if math.hypot(b["x"] - px, b["y"] - py) < R2 - 1e-9:
            return False, bid
    return True, None


def run_sim(cue, vx, vy, target, out_path, spin=(0.0, 0.0), attempts=3, zero_write=False,
            forked=False, array=None, pid=None, tid=None, step=None, fetch=None,
            engine=None, verdict_only=False, no_draw=False):
    """Simulate the shot on the clone and draw it. Returns the exit code.

    Split out of main() so the one thing that matters here -- whether sample_traj's
    exit code is honoured -- can be tested without a device. It is not a tidy-up:
    main() used to call both subprocesses with no check on either, so a run that
    simulated NOTHING still produced a trajectory file and a drawing.

    THE EXIT CODE IS THE ANSWER. sample_traj exits 4 when the engine never stepped
    the clones, and in that case its output file is a well-formed table of balls that
    never moved -- the cue still holding the written velocity, and every already-potted
    ball still sitting on the pocket line at state 4. Reading "target potted: yes" off
    that file is how a shot that was never simulated was reported as a pot, fired, and
    missed.

    `spin` is a real input and the game loop had no way to ask about it: +0x48 bends
    the path, +0x50 changes the distance (device-verified). A shot that a power sweep
    refuses is exactly the case where spin is worth trying.

    RETRIED ON A NO SHOT. Measured at roughly one run in four under memory pressure:
    the gate reads 1 but the engine never integrates the clones, and sample_traj exits
    4. That is a lost race, not an answer about the shot, so retrying is correct --
    and cheap, since the run that failed did no useful work. `attempts` exists so the
    retry cannot become an unbounded loop: a persistent no-shot means something is
    wrong with the table, not with the timing.

    `array`/`pid`/`tid`/`step`/`fetch` are the caller's known addresses, passed
    through so the verifier skips discovery. `engine` is step()'s x0, the Table:
    it is per-RACK, so it is passed live rather than re-used from a pid-keyed
    cache. `verdict_only`/`no_draw` skip the snapshot transfer, the cross-check
    and the PNG when only the pot verdict matters.
    """
    cmd = [sys.executable, os.path.join(HERE, "sample_traj.py"),
           "--shooter", "%.4f,%.4f" % (cue["x"], cue["y"]),
           "--target", str(target), "--quick",
           "--vx", "%.4f" % vx, "--vy", "%.4f" % vy,
           "--timeout", "8", "--out", out_path]
    if tuple(spin) != (0.0, 0.0):
        cmd += ["--spin", "%.4f,%.4f" % (spin[0], spin[1])]
    if zero_write:
        cmd += ["--zero-write"]
    elif forked:
        cmd += ["--forked"]
    # Known addresses skip the verifier's pidof, disassembly, thread scan and
    # gate/array probes. They are re-verified there, so a stale one is a fallback,
    # not a wrong answer.
    if array is not None:
        cmd += ["--array", hex(array)]
    if pid is not None:
        cmd += ["--pid", str(pid)]
    if tid is not None:
        cmd += ["--tid", str(tid)]
    if step is not None:
        cmd += ["--step", hex(step)]
    if fetch is not None:
        cmd += ["--fetch", hex(fetch)]
    if engine is not None:
        cmd += ["--engine", hex(engine)]
    if verdict_only:
        cmd += ["--verdict-only"]

    sim = None
    for attempt in range(1, attempts + 1):
        sim = subprocess.run(cmd, capture_output=True, text=True)
        if sim.returncode != 4:
            break
        if attempt < attempts:
            print("no shot (the engine did not step the clones) -- retry %d/%d"
                  % (attempt, attempts - 1))
            time.sleep(0.6)
    if sim.returncode == 4:
        print("NO SHOT after %d attempt(s): the engine did not step the clones -- this "
              "is not a pot answer. Re-run before firing." % attempts)
        return 4
    if sim.returncode != 0:
        print("the simulation failed (exit %d):" % sim.returncode)
        print((sim.stdout + sim.stderr)[-1200:])
        return sim.returncode
    # RE-EMIT the sim's own report. sample_traj prints "target potted: yes|no" and the
    # callers decide whether to fire from it -- play_game greps this process's stdout
    # for exactly that line. Capturing the sim (needed to check its exit code) swallowed
    # it, so every pot read as a miss and the loop fell through to a safety every round.
    # A regression that looks like "the clone got worse at potting" and is really
    # "the clone's verdict never reached the caller".
    out = sim.stdout or ""
    if out:
        print(out.rstrip())
    if not (verdict_only or no_draw or forked):
        # The fork loop reports final states, not a path; a PNG of one sample
        # would look like a trajectory without being one.
        subprocess.run([sys.executable, os.path.join(HERE, "probes", "draw_paths.py"),
                        out_path, "-o", out_path.replace(".json", ".png")])
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", type=int, required=True, help="ball id to pot")
    ap.add_argument("--pocket", default="TR", choices=sorted(POCKETS))
    ap.add_argument("--power", type=float, default=600.0)
    ap.add_argument("--spin", default="0,0",
                    help="cue spin SX,SY at ball+0x48 (default 0,0). +0x48 bends the "
                         "path, +0x50 changes the distance -- both are real inputs")
    ap.add_argument("--out", default="/tmp/aim.json")
    ap.add_argument("--dry", action="store_true", help="print the aim, do not fire")
    ap.add_argument("--scan", action="store_true",
                    help="list every pocket/ball pair with a clear line and exit")
    ap.add_argument("--why", action="store_true",
                    help="with --scan, print the reason each pair was rejected")
    ap.add_argument("--rack-out", default=None,
                    help="with --scan, also write the rack as JSON")
    ap.add_argument("--forked", action="store_true",
                    help="run the engine's step() loop on clones in a forked "
                         "copy-on-write child (exact, ~1 s per shot)")
    ap.add_argument("--zero-write", action="store_true",
                    help="fallback: use the zero-write ptrace loop")
    ap.add_argument("--array", type=lambda s: int(s, 0), default=None,
                    help="known ball-pointer array; verified, then passed to the "
                         "verifier so it skips the gate probe and discovery")
    ap.add_argument("--engine", type=lambda s: int(s, 0), default=None,
                    help="known step() x0 (the Table); the HUD supplies its live one, "
                         "so the verifier never reuses a Table from a previous rack")
    ap.add_argument("--pid", type=int, default=None,
                    help="known target pid; skips the pidof")
    ap.add_argument("--tid", type=int, default=None,
                    help="known physics tid; skips the thread scan")
    ap.add_argument("--step", type=lambda s: int(s, 0), default=None,
                    help="known step address; skips the disassembly scan")
    ap.add_argument("--fetch", type=lambda s: int(s, 0), default=None,
                    help="known ball-fetch address; skips the disassembly scan")
    ap.add_argument("--no-draw", action="store_true",
                    help="do not render the trajectory PNG")
    ap.add_argument("--verdict-only", action="store_true",
                    help="pot verdict only: skip the PNG, the cross-check and the "
                         "snapshot transfer (with --forked/--zero-write)")
    args = ap.parse_args()

    # a dry rack read needs no gate: sample_traj's own snapshot is the expensive
    # part, so read the array directly instead
    sys.path.insert(0, HERE)
    import predict_shot as P
    import sample_traj as ST
    import hooker
    import tempfile
    ST._scratch = tempfile.mkdtemp(prefix="aim_")

    hook = hooker.Hook(P.PKG)
    dev = hook.device
    pid = int(args.pid) if args.pid else int(hook.pid)
    base = None
    if args.step is not None and args.fetch is not None:
        step, fetch = args.step, args.fetch
    else:
        base = P.engine_base(pid)
        step, fetch = P.find_step_and_fetch(pid, base)
    if args.tid:
        tid = int(args.tid)
    else:
        if base is None:
            base = P.engine_base(pid)
        tid, _ = P.pick_physics_tid(pid, base, step)
    if not tid:
        raise SystemExit("no physics thread -- not at a table")

    def verified_array(addr):
        if not addr:
            return False
        raw = P.read_mem(pid, addr, 16 * 8)
        if not raw or len(raw) != 16 * 8:
            return False
        probe = ST.mem_read_many(pid, dev, list(struct.unpack("<16Q", raw)))
        return (sum(b is not None for b in probe) == 16 and
                all(abs(struct.unpack_from("<d", b, P.BALL_HALFWIDTH)[0] - 136.0) < 1e-6
                    for b in probe))

    array = None
    if args.array and verified_array(args.array):
        array = args.array
    cand = P.cached_array(pid, step) if array is None else None
    if cand and verified_array(cand):
        array = cand
    if array is None:
        o = P.sh("timeout 20 /data/local/tmp/rdwatch %d %x %x 8 1 2>&1"
                 % (tid, step + 0x40, 1 << 22))
        x22 = next((int(l.split("x22=")[1].split()[0], 16)
                    for l in o.splitlines() if "x22=" in l), None)
        if x22:
            P.root("nohup /data/local/tmp/holdbyte %s %X 01 900 >/dev/null 2>&1 &" % (pid, x22))
            import time
            time.sleep(1.2)
        for _ in range(12):
            o = P.sh("timeout 25 /data/local/tmp/rdwatch %d %x %x 12 1 2>&1"
                     % (tid, fetch, 1 << 8))
            a, _, _ = P.parse_probe(o)
            if a:
                array = a
                break
            time.sleep(0.8)
        if array:
            P.cache_array(pid, step, array)
        P.sh("pkill -9 -f holdbyte; true")
    if not array:
        raise SystemExit("no ball array")

    # Coalesced hookerd reads: the pointer array plus all sixteen structs is ~0.1 s.
    # The tar/procread path this replaced measured 1.9 s per rack.
    raw = P.read_mem(pid, array, 16 * 8)
    ptrs = struct.unpack("<16Q", raw)
    blobs = ST.mem_read_many(pid, dev, list(ptrs))
    # The ids on a valid rack are exactly 0..15, one per slot.  That is asserted
    # rather than assumed: a leaked clone block, or an array left pointing at one,
    # reads as sixteen structs with REPEATED ids (six balls read id=1 while it was
    # live).  Keying on id would then silently collapse the rack to a handful of
    # balls and every aim would be computed against a table that does not exist.
    idblobs = []
    for i, blob in enumerate(blobs):
        if blob is None:
            continue
        b = ST.parse_ball(blob)
        if not ST.sane(b):
            continue
        idblobs.append((i, b))
    ids = sorted(b["id"] for _, b in idblobs)
    if ids != list(range(len(idblobs))) or len(idblobs) != 16:
        raise SystemExit(
            "the ball array does not hold one ball per slot 0..15 (ids %s). "
            "The array is probably still pointing at an old clone block -- "
            "restart the game." % (ids,))
    rack = {i: b for i, b in idblobs}
    if not rack or 0 not in rack or args.target not in rack:
        raise SystemExit("rack incomplete: slots %s, asked for %d"
                         % (sorted(rack), args.target))
    cue = rack[0]
    tgt = rack[args.target]

    def clear(x0, y0, x1, y1, skip):
        return line_clear(rack, x0, y0, x1, y1, skip)

    if args.scan:
        print("cue (%.2f, %.2f)" % (cue["x"], cue["y"]))
        if args.why:
            for bid, b in sorted(rack.items()):
                print("  ball %2d  (%7.2f,%7.2f)  state %d"
                      % (bid, b["x"], b["y"], b["state"]))
        rows = []
        for bid, b in sorted(rack.items()):
            if bid == 0 or b["state"] != 1:
                continue
            for name, (px, py) in POCKETS.items():
                ux, uy = px - b["x"], py - b["y"]
                ul = math.hypot(ux, uy)
                R = 3.80048
                gx, gy = b["x"] - 2 * R * ux / ul, b["y"] - 2 * R * uy / ul
                if abs(gx) > HL or abs(gy) > HW:
                    if args.why:
                        print("  ball %2d -> %-2s  ghost off table (%7.2f,%7.2f)"
                              % (bid, name, gx, gy))
                    continue
                ok, why = clear(cue["x"], cue["y"], gx, gy, -1)
                if not ok:
                    if args.why:
                        print("  ball %2d -> %-2s  cue line blocked by %d"
                              % (bid, name, why))
                    continue
                # The OBJECT leg does not start at the cue, so the cue counts
                # as a blocker: a cut shot where the cue sits between the object
                # ball and the pocket is a blocked shot.
                ok, why = clear(b["x"], b["y"], px, py, bid)
                if not ok:
                    if args.why:
                        print("  ball %2d -> %-2s  object line blocked by %d"
                              % (bid, name, why))
                    continue
                rows.append((bid, name, gx, gy, b))
        print("clear ghost-ball shots: %d" % len(rows))
        for bid, name, gx, gy, b in rows:
            print("  ball %2d -> %s  ghost (%7.2f,%7.2f)  from (%7.2f,%7.2f)"
                  % (bid, name, gx, gy, b["x"], b["y"]))
        if args.rack_out:
            json.dump({str(k): {"x": v["x"], "y": v["y"], "state": v["state"]}
                       for k, v in rack.items()}, open(args.rack_out, "w"))
        return
    px, py = POCKETS[args.pocket]
    # GHOST BALL: the cue's CENTRE must arrive one ball-diameter short of the
    # target, directly behind it on the pocket line.  `2*target - pocket` is the
    # reflection of the pocket about the target -- a point on the same line but
    # |pocket - target| away, which is only right when the pocket happens to be
    # two radiuses off.  This carried a wrong shot for a whole round.
    ux, uy = px - tgt["x"], py - tgt["y"]
    ul = math.hypot(ux, uy)
    if ul < 1e-9:
        raise SystemExit("target sits in the pocket")
    gx = tgt["x"] - 2 * R_BALL * ux / ul
    gy = tgt["y"] - 2 * R_BALL * uy / ul
    dx, dy = gx - cue["x"], gy - cue["y"]
    L = math.hypot(dx, dy)
    print("cue  (%.2f, %.2f)" % (cue["x"], cue["y"]))
    print("ball %d (%.2f, %.2f)   pocket %s (%.1f, %.1f)"
          % (args.target, tgt["x"], tgt["y"], args.pocket, px, py))
    print("ghost (%.2f, %.2f)   direction (%.4f, %.4f)  dist %.2f"
          % (gx, gy, dx / L, dy / L, L))
    vx, vy = args.power * dx / L, args.power * dy / L
    print("velocity (%.2f, %.2f)" % (vx, vy))
    if args.dry:
        return

    # The cue's REAL position has to travel with the velocity: sample_traj moves
    # the shooter to its --shooter default (-63.5, 0.0), so a direction computed
    # from the cue's actual spot arrives at the clone displaced by the whole gap.
    try:
        sx, sy = [float(p) for p in args.spin.replace(",", " ").split()]
    except ValueError:
        raise SystemExit("--spin wants two numbers, e.g. --spin 40,-15")
    return run_sim(cue, vx, vy, args.target, args.out, spin=(sx, sy),
                   zero_write=args.zero_write, forked=args.forked, array=array,
                   pid=pid, tid=tid, step=step, fetch=fetch, engine=args.engine,
                   verdict_only=args.verdict_only, no_draw=args.no_draw)


if __name__ == "__main__":
    main()
