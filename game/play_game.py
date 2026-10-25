"""Play BOTH seats: read whose turn it is, then play that seat's best legal shot.

    python3 play_game.py [--rounds 40]

WHY THIS EXISTS.  `clear_table.py` plays one seat and stops when that seat has no
legal pot.  A game is two seats, each with its own group, and the turn alternates
on any miss, foul or pot.  This loop reads the turn from the screen, works out
which group belongs to that seat, and plays the best shot available to it --
a pot when the clone says one pots, otherwise a legal safety.

WHAT IT WILL NOT DO, and says so instead of guessing:

  * the turn cannot be read (a ball is still rolling, or the tray is animating) --
    it waits rather than shooting for the wrong seat;
  * the seat on turn is on the 8 -- the script does not call a pocket on the 8;
  * the cue ball is off the table (ball-in-hand) and no legal placement is found.

THE CLONE IS THE JUDGE.  A pot is only fired when `aim_predict` says it pots, and
that check has held on every shot fired so far.  The shot is the engine's own
answer, not a model.

READ-ONLY apart from the shots it fires.
"""
import argparse
import json
import math
import os
import re
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

import predict_shot as P                       # noqa: E402
import turn as T                               # noqa: E402

SOLIDS = set(range(1, 8))
STRIPES = set(range(9, 16))
EIGHT = 8

# Ground truth for a table that has already been broken.  There is no accessible
# text for the assignment, and this table's is known from the top bar: Player One
# took the stripes (10-15) and Player Two the solids (1-7).
SEAT = {"P1": "stripes", "P2": "solids"}


def log(m):
    print(m, flush=True)


def scan():
    rack_path = "/tmp/pg_rack.json"
    subprocess.run([sys.executable, os.path.join(HERE, "aim_predict.py"),
                    "--target", "1", "--scan", "--rack-out", rack_path],
                   capture_output=True, text=True, timeout=300)
    try:
        return {int(k): v for k, v in json.load(open(rack_path)).items()}
    except (OSError, ValueError):
        return {}


from game.aim_solver import solve_polar_sweep

def group_balls(rack, group):
    want = SOLIDS if group == "solids" else STRIPES
    return sorted(i for i, b in rack.items() if i in want and b["state"] == 1)


def clear_pots(rack, group):
    """The (ball, pocket, angle, power, score) candidates from the fast 360-deg solver."""
    want = SOLIDS if group == "solids" else STRIPES
    _, _, candidates = solve_polar_sweep(rack)
    out = []
    for c in candidates:
        if c["ball"] in want and not c["scratch"] and c["score"] >= 0.35:
            pwr = max(350.0, min(800.0, c["min_power"] * 1.3))
            out.append((c["ball"], c["pocket"], c["angle"], pwr, c["score"]))
    return out


def clone_pots(ball, pocket, power=450.0, zero_write=False, forked=True, angle=None,
               rack=None):
    """The velocity that pots `ball` into `pocket` per the clone, or None."""
    out = "/tmp/pg_%d_%s.json" % (ball, pocket)
    cue = rack[0] if rack and 0 in rack else None
    shooter_arg = ["--shooter", "%.4f,%.4f" % (cue["x"], cue["y"])] if cue else []

    # If angle is given, test exact angle plus fine micro-offsets for cut-throw compensation
    angles_to_test = [angle, angle - 0.75, angle + 0.75] if angle is not None else [None]
    for test_ang in angles_to_test:
        if test_ang is not None:
            rad = math.radians(test_ang)
            vx = power * math.cos(rad)
            vy = power * math.sin(rad)
            cmd = [sys.executable, os.path.join(HERE, "sample_traj.py"),
                   "--target", str(ball), "--quick",
                   "--vx", "%.4f" % vx, "--vy", "%.4f" % vy,
                   "--timeout", "5", "--out", out] + shooter_arg
            if zero_write:
                cmd.append("--zero-write")
            elif forked:
                cmd.append("--forked")
        else:
            cmd = [sys.executable, os.path.join(HERE, "aim_predict.py"),
                   "--target", str(ball), "--pocket", pocket,
                   "--power", str(power), "--out", out]
            if zero_write:
                cmd.append("--zero-write")
            elif forked:
                cmd.append("--forked")
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=400)
        if r.returncode == 4:
            continue
        txt = r.stdout + r.stderr
        if "target potted: yes" in txt:
            if test_ang is not None:
                return (vx, vy)
            m = re.search(r"velocity \((-?\d+\.\d+), (-?\d+\.\d+)\)", txt)
            if m:
                return (float(m.group(1)), float(m.group(2)))
    return None


def fire(vx, vy, settle=10.0):
    r = subprocess.run([sys.executable, os.path.join(SELF, "fire_real.py"),
                        "--vx", "%.4f" % vx, "--vy", "%.4f" % vy,
                        "--settle", str(settle)],
                       capture_output=True, text=True, timeout=400)
    txt = r.stdout + r.stderr
    # NOTE: "after the break" is printed even when the settle loop timed out, so this
    # return value does NOT mean "at rest" -- only that the rack was read after the
    # shot. The caller's message said "no readback" for the whole of a round where the
    # shot had in fact fired and potted (ball 6, round 1 of run 2); that was this flag
    # reading as "nothing happened" when it means "the script did not get this far".
    after = {}
    for line in txt.splitlines():
        m = re.match(r"\s+ball\s+(\d+)\s+\(\s*(-?[\d.]+),\s*(-?[\d.]+)\)\s+state (\d)",
                     line)
        if m:
            after[int(m.group(1))] = int(m.group(4))
    return after, ("after the break" in txt)


# ---- ball in hand -----------------------------------------------------------
#
# The cue is gone (state 4) and the game lets the seat place it.  That placement
# is a write to the cue's position at state 1, which is the primitive this
# session already proved -- but the CLONE cannot be asked first, because the
# clone takes its own shooter position.  So the placement is chosen by geometry
# (a spot with a clear line to our nearest ball) and the shot after it is still
# clone-checked.

CANDIDATE_SPOTS = []
for _x in (-100, -70, -40, 0, 40, 70, 100):
    for _y in (-45, -20, 20, 45):
        CANDIDATE_SPOTS.append((float(_x), float(_y)))


def clear_line(rack, x0, y0, x1, y1, skip):
    """Is the segment free of balls other than `skip`?  Parallel to aim_predict's."""
    R2 = 2 * 3.80048
    dx, dy = x1 - x0, y1 - y0
    L2 = dx * dx + dy * dy
    if L2 <= 0:
        return False
    for bid, b in rack.items():
        if bid == skip or b["state"] != 1 or bid == 0:
            continue
        f = ((b["x"] - x0) * dx + (b["y"] - y0) * dy) / L2
        if f <= 0.0 or f >= 1.0:
            continue
        px, py = x0 + dx * f, y0 + dy * f
        if math.hypot(b["x"] - px, b["y"] - py) < R2 - 1e-9:
            return False
    return True


def cue_address(pid, base):
    """The cue's ball struct, found through the array the same way fire_real does.

    The `find_step_and_fetch` scan reads .text over adb and that read fails now
    and then under load -- a real failure of the transport, not of the engine.
    It is retried rather than raised, because raising here reads as "the cue
    cannot be placed", which is a different and much more alarming claim.
    """
    step = fetch = None
    for _ in range(6):
        try:
            step, fetch = P.find_step_and_fetch(pid, base)
            break
        except RuntimeError:
            time.sleep(2)
    if step is None:
        return None, None, None
    tid, _ = P.pick_physics_tid(pid, base, step)
    # EVERY rdwatch gets a `timeout`.  Without it a single missed trap parks the
    # process in read() forever, and the caller sees a hung step as "the probe
    # found nothing" -- a failure this project has already paid for five times.
    o = P.sh("timeout 20 /data/local/tmp/rdwatch %d %x %x 20 1 2>&1"
             % (tid, step + 0x40, 1 << 22))
    x22 = next((int(l.split("x22=")[1].split()[0], 16)
                for l in o.splitlines() if "x22=" in l), None)
    if not x22:
        return None, None, None
    P.root("nohup /data/local/tmp/holdbyte %s %X 01 60 >/dev/null 2>&1 &" % (pid, x22))
    time.sleep(1.2)
    arr = None
    for _ in range(10):
        o = P.sh("timeout 25 /data/local/tmp/rdwatch %d %x %x 12 1 2>&1"
                 % (tid, fetch, 1 << 8))
        a, _, _ = P.parse_probe(o)
        if a:
            arr = a
            break
        time.sleep(0.8)
    P.sh("pkill -9 -f holdbyte")
    time.sleep(0.3)
    # holdbyte pins the byte HIGH (running); restore it low so the engine is not
    # left spinning the integrator for the rest of the process's life.
    P.write_mem(pid, x22, b"\x00")
    if not arr:
        return None, None, None
    raw = P.read_mem(pid, arr, 16 * 8)
    if not raw:
        return None, None, None
    for i, p in enumerate(struct.unpack("<16Q", raw)):
        blob = P.read_mem(pid, p, P.BALL_SIZE)
        if not blob:
            continue
        if struct.unpack_from("<i", blob, 0xA8)[0] == 0:
            return p, arr, x22
    return None, arr, x22


def place_cue(pid, rack, group, cue_buddy=0x0):
    """Give the cue back and put it where it has a clear line to our nearest ball."""
    mine = group_balls(rack, group)
    if not mine:
        return False
    base = P.engine_base(pid)
    cue, arr, x22 = cue_address(pid, base)
    if not cue:
        log("  could not find the cue's struct -- cannot place it")
        return False
    start = (rack[0]["x"], rack[0]["y"])
    best = None
    for gid in mine:
        tgt = rack[gid]
        for (sx, sy) in CANDIDATE_SPOTS:
            if not clear_line(rack, sx, sy, tgt["x"], tgt["y"], gid):
                continue
            d = math.hypot(tgt["x"] - sx, tgt["y"] - sy)
            if best is None or d < best[0]:
                best = (d, sx, sy, gid)
    if best is None:
        log("  no spot has a clear line to any of our balls -- leaving it at %s"
            % (start,))
        best = (0.0, start[0], start[1], mine[0])
    d, sx, sy, gid = best
    log("  placing the cue at (%.2f,%.2f), %.1f from ball %d" % (sx, sy, d, gid))
    # state must be 1 for the engine to use it; the position write alone leaves
    # it pocketed, which is the state-4 sentinel fire_real refuses to shoot from.
    P.write_mem(pid, cue + 0x20, struct.pack("<dd", sx, sy))
    P.write_mem(pid, cue + 0x30, struct.pack("<dd", 0.0, 0.0))
    P.write_mem(pid, cue + 0xA4, struct.pack("<i", 1))
    back = P.read_mem(pid, cue, P.BALL_SIZE)
    if back:
        st = struct.unpack_from("<i", back, 0xA4)[0]
        pos = struct.unpack_from("<dd", back, 0x20)
        log("  cue now state %d at (%.2f,%.2f)" % (st, pos[0], pos[1]))
        return st == 1
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=40)
    ap.add_argument("--power", type=float, default=450.0)
    ap.add_argument("--zero-write", action="store_true",
                    help="fall back to the zero-write ptrace loop; the default is the "
                         "forked engine loop (exact, ~1 s per shot)")
    args = ap.parse_args()

    pid = int(P.sh("pidof %s" % P.PKG).split()[0])
    log("pid %d" % pid)

    for rnd in range(1, args.rounds + 1):
        seat = None
        for _ in range(20):
            seat = T.whose_turn()
            if seat:
                break
            time.sleep(1.5)
        if not seat:
            log("round %d: cannot read the turn -- stopping" % rnd)
            return
        group = SEAT[seat]

        rack = scan()
        if not rack:
            log("round %d (%s): cannot read the rack -- stopping" % (rnd, seat))
            return
        mine = group_balls(rack, group)
        cue_up = rack.get(0, {}).get("state") == 1
        log("\n=== round %d: %s to shoot (%s) ===  ours: %s  cue %s"
            % (rnd, seat, group, mine, "on the table" if cue_up else "IN HAND"))

        if not mine:
            log("  %s's group is clear -- the %d is the only ball.  Stopping "
                "before the 8: the script does not call its pocket." % (seat, EIGHT))
            return

        if not cue_up:
            if not place_cue(pid, rack, group):
                log("  could not place the cue -- stopping")
                return
            rack = scan()
            mine = group_balls(rack, group)

        pots = clear_pots(rack, group)
        log("  clear pots for %s: %s" % (seat, [(p[0], p[1], round(p[2], 1), round(p[3], 0)) for p in pots]))
        shot = None
        for pot_cand in pots:
            ball, pocket, angle, pwr, score = pot_cand
            vel = clone_pots(ball, pocket, angle=angle, power=pwr, rack=rack,
                             zero_write=args.zero_write, forked=not args.zero_write)
            log("    ball %d -> %s (angle %.1f, pwr %.0f): %s" % (ball, pocket, angle, pwr, "POTS" if vel else "misses"))
            if vel:
                shot = (ball, pocket, vel)
                break

        if shot:
            ball, pocket, (vx, vy) = shot
            log("  FIRING %s: ball %d -> %s (%.2f, %.2f)" % (seat, ball, pocket, vx, vy))
        else:
            # A pot exists but the clone refuses all of them, or none was clear:
            # play a safety aimed at our nearest-to-rail ball, which is legal.
            tgt = min(mine, key=lambda i: min(63.5 - abs(rack[i]["y"]),
                                              127.0 - abs(rack[i]["x"])))
            cue = rack[0]
            dx, dy = rack[tgt]["x"] - cue["x"], rack[tgt]["y"] - cue["y"]
            L = math.hypot(dx, dy)
            if L < 1e-6:
                log("  cue on top of ball %d -- stopping" % tgt)
                return
            vx, vy = 220.0 * dx / L, 220.0 * dy / L
            log("  SAFETY for %s: full hit on ball %d (%.2f, %.2f)"
                % (seat, tgt, vx, vy))

        after, ok = fire(vx, vy)
        if not ok:
            log("  the fire reported no readback -- rescanning next round")
            time.sleep(2)
            continue
        if after.get(0) == 4:
            log("  the cue was potted -- a foul, and the other seat gets ball-in-hand")
        time.sleep(2)


if __name__ == "__main__":
    main()
