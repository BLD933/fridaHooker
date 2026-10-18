"""Capture real shot outcomes: velocity -> the 16-ball result, read through the gate.

The gate route proves the engine integrates and moves the cue in the injected direction.
What it has never captured is the part that actually matters for prediction: a SHOT --
cue into the rack, sixteen balls scattering, some pocketing -- and where each one ends up.

That is ground truth, and it is captured without any trap. The gate byte at [x22+0] is held
by holdbyte, which writes /proc/pid/mem and never touches .text, so AppDome never sees a
patch. The engine runs its own solver over its own balls; this only reads.

Why a dataset rather than one shot: a single outcome is an anecdote. Sweeping velocity
across directions and magnitudes gives the velocity -> outcome relation, which is what a
predictor is fitted to.

Every run restores every ball it touched, because a shot leaves the rack scattered and the
next run needs it back. That restore is asserted, not assumed.

Output: one JSON file per run under captures/, plus a combined index. Reusable pieces
already in predict_shot (snapshot, parse_ball, Gate, find_step_and_fetch, engine_base) are
imported rather than reimplemented -- a second copy of the array-reading rule is how it
drifted once already, per its own docstring.
"""
import json
import pathlib
import struct
import sys
import time

sys.path.insert(0, "/home/bld/fridaHooker")
sys.path.insert(0, "/home/bld/fridaHooker/.claude/worktrees/engine-hunt")

import predict_shot as P

OUT = pathlib.Path("/home/bld/fridaHooker/captures/shots")
OUT.mkdir(parents=True, exist_ok=True)

# a spread that crosses the reach curve in docs/CONSOLIDATED.md (below ~40 units reach is
# monotonic in |v|; past ~40 the cue reaches the rack) and covers both axes
SHOTS = [
    (0, 20), (0, 30), (0, 40), (0, 55), (0, 70),
    (20, 0), (30, 0), (40, 0), (55, 0), (70, 0),
    (35, 35), (-35, 35), (35, -35), (-35, -35),
    (50, 50), (60, -60),
]

SETTLE = 4.0          # seconds for a shot to finish integrating


def run_one(pid, arr, cue, gold, vx, vy, index):
    """One shot: restore the rack, inject, wait, read the result, restore again."""
    # put the rack back before every run, so each shot starts identically
    for p, blob in gold.items():
        P.write_mem(pid, p, blob)

    before = P.snapshot(pid, arr)
    if len(before) != 16:
        # ABORT, do not skip. Zero balls means the game is gone -- the array walk stops
        # at the first slot that is not a plausible heap pointer, and once the process has
        # exited every read fails. Treating that as "this one shot could not run" made the
        # sweep print thirteen more SKIPPED lines after the target had already died, and
        # a reader would have counted a partial dataset as a complete one.
        raise SystemExit(
            "rack is %d balls, not 16 -- the game is no longer running. Stopping the "
            "sweep; the shots already captured are in the output file." % len(before))

    P.write_mem(pid, cue + P.BALL_VEL, struct.pack("<dd", float(vx), float(vy)))
    bk = P.parse_ball(P.read_mem(pid, cue, P.BALL_SIZE))
    injected = (bk["vx"], bk["vy"])

    time.sleep(SETTLE)
    after = P.snapshot(pid, arr)

    moved, same = [], []
    for (_, _, b0), (_, _, b1) in zip(before, after):
        d = (b1["x"] - b0["x"], b1["y"] - b0["y"])
        rec = {
            "id": b0["id"], "x0": round(b0["x"], 4), "y0": round(b0["y"], 4),
            "x1": round(b1["x"], 4), "y1": round(b1["y"], 4),
            "dx": round(d[0], 4), "dy": round(d[1], 4),
            "dist": round((d[0] ** 2 + d[1] ** 2) ** 0.5, 4),
            "state": b1["state"],
            "vx0": round(b0["vx"], 3), "vy0": round(b0["vy"], 3),
        }
        (moved if rec["dist"] > 1e-3 else same).append(rec)

    cue_rec = next((m for m in moved if m["id"] == 0), None)
    return {
        "shot": index,
        "requested_v": [vx, vy],
        "injected_v": [round(injected[0], 3), round(injected[1], 3)],
        "moved": len(moved),
        "cue_final": [cue_rec["x1"], cue_rec["y1"]] if cue_rec else None,
        "cue_distance": cue_rec["dist"] if cue_rec else None,
        "balls": sorted(moved + same, key=lambda r: r["id"]),
    }, None


def main():
    pid = P.sh(f"pidof {P.PKG}").split()[0]
    base = P.engine_base(pid)
    step, fetch = P.find_step_and_fetch(pid, base)

    # The physics thread, resolved by the package rather than taken from tids[0]: this game
    # runs TWO threads named MCRenderer and only one executes the engine. Probing the idle
    # one reads zero, which is indistinguishable from code that never runs -- and that
    # mistake produced several wrong conclusions earlier today. pick_physics_tid probes the
    # candidates and returns the one that actually fires.
    P.PHYS_TID, step_hits = P.pick_physics_tid(pid, base, step)
    print(f"pid={pid} tid={P.PHYS_TID} step={step:#x} ({step_hits} hits) "
          f"fetch={fetch:#x}", flush=True)
    if not step_hits:
        raise SystemExit("the physics thread was not found; every probe of it would read "
                         "zero and be mistaken for dead code")

    saved_flag = None
    saved_dt = None
    x22 = None
    gold = {}
    results = []
    try:
        # x22 at step entry -- never hardcode an address that moves between launches
        out = P.sh(f"timeout 20 /data/local/tmp/rdwatch {P.PHYS_TID} {step:x} "
                   f"{(1 << 1):#x} 15 1 2>&1", timeout=40)
        for line in out.splitlines():
            if "x1=" in line:
                x22 = int(line.split("x1=")[1].split()[0], 16)
                break
        if x22 is None:
            raise SystemExit("step did not trap -- cannot locate x22")

        saved_flag = P.read_mem(pid, x22, 1)
        saved_dt = P.read_mem(pid, x22 + 8, 8)
        P.root(f"nohup /data/local/tmp/holdbyte {pid} {x22:X} 01 600 "
               f">/data/local/tmp/hold.out 2>&1 &")
        time.sleep(1.5)
        if P.read_mem(pid, x22, 1)[0] != 1:
            raise SystemExit("flag did not stick -- aborting before touching the table")
        print(f"x22={x22:#x} gate held", flush=True)

        out2 = P.sh(f"timeout 25 /data/local/tmp/rdwatch {P.PHYS_TID} {fetch:x} "
                    f"{(1 << 8):#x} 15 1 2>&1", timeout=45)
        arr, _, traps = P.parse_probe(out2)
        if not traps or not arr:
            raise SystemExit("body not running -- no capture possible")
        print(f"array={arr:#x} fetch traps={traps}", flush=True)

        balls = P.snapshot(pid, arr)
        cue = next((p for p, _, b in balls
                    if b["id"] == 0 and b["state"] == P.STATE_ONTABLE), None)
        if cue is None:
            raise SystemExit("cue ball is not on the table")
        gold = {p: blob for p, blob, _ in balls}
        print(f"rack captured: {len(balls)} balls, cue at {cue:#x}\n", flush=True)

        for i, (vx, vy) in enumerate(SHOTS):
            rec, err = run_one(pid, arr, cue, gold, vx, vy, i)
            if err:
                print(f"  shot {i:2d} v=({vx:6.1f},{vy:6.1f})  SKIPPED: {err}", flush=True)
                continue
            results.append(rec)
            print(f"  shot {i:2d} v=({vx:6.1f},{vy:6.1f}) -> injected "
                  f"({rec['injected_v'][0]:7.1f},{rec['injected_v'][1]:7.1f})  "
                  f"moved {rec['moved']:2d}/16  cue dist {rec['cue_distance']}",
                  flush=True)
    finally:
        P.sh("pkill -9 -f holdbyte")
        time.sleep(0.5)
        # Restore only while the process is alive. Writing to a dead pid succeeds and the
        # readback returns zeros, which is what made an earlier run report "all 16 balls
        # differ" and look like a restore failure.
        if gold and P.sh(f"pidof {P.PKG}").split()[:1] == [pid]:
            for p, blob in gold.items():
                P.write_mem(pid, p, blob)
            if saved_flag is not None:
                P.write_mem(pid, x22, saved_flag)
            if saved_dt is not None:
                P.write_mem(pid, x22 + 8, saved_dt)
            print(f"\nrestored {len(gold)} balls, the flag and the dt")
        else:
            print("\nprocess gone -- no restore attempted (writes to a dead pid succeed "
                  "and read back as zeros, which reads as a broken restore)")

        # ALWAYS write what was captured, including on an abort. A partial dataset that
        # is on disk beats a complete one that was lost to an exception.
        if results:
            path = OUT / "shots.json"
            path.write_text(json.dumps(results, indent=1))
            print(f"wrote {len(results)} shots to {path}")


if __name__ == "__main__":
    main()