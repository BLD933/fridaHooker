"""Drive the engine's own step() loop INSIDE the game, on clones, in one call.

    python3 probes/inproc_step.py                 # break shot: cue at (-63.5,0), v=(600,0)
    python3 probes/inproc_step.py --vx 320 --vy -110 --ticks 160
    python3 probes/inproc_step.py --skip-build

WHY.  sample_traj's --zero-write mode is exact but spends one ptrace stop and a
register restore per physics tick; a full shot is ~140 ticks and ~8 s.  The
payload in src/step_loop_payload.c runs the same loop inside the target, so the
ptrace cost is paid once.  This probe measures it and prints the final clone
states.

THE SETUP IS sample_traj's, deliberately: copy the live rack into a malloc'd
block, park already-potted balls outside the right rail, place the cue clone at
--shooter with velocity (--vx,--vy), and let the engine integrate.  The real
ball structs are never written.

WHAT IS WRITTEN.  The payload swaps the 16 pointers in the game's ball array for
the clone pointers and puts the real ones back before returning.  This is the
one thing the zero-write mode avoids (it swaps x8 at the fetch via ptrace
instead).  The host also restores the array in a finally, because a timed-out
call stops the payload mid-loop.  The real rack is unchanged either way.

SAFETY.  Runs on the physics thread (never the UI thread); the engine's own step
cannot run while the array is swapped; the swap lasts one in-process loop
(~0.1 s expected).  Refuses to clone a rack with a dead engine instance, the
documented MCRenderer crash (docs/CRASH-LOCATED.md).
"""
import argparse
import json
import os
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root
SELF = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, SELF)

import predict_shot as P                       # noqa: E402
import sample_traj as S                        # noqa: E402
from hooker import Call, Hook                  # noqa: E402

PKG = "com.miniclip.eightballpool"
NDK = "/home/bld/android-ndk-r27c/toolchains/llvm/prebuilt/linux-x86_64/bin"
CC = f"{NDK}/aarch64-linux-android33-clang"
SRC = os.path.join(HERE, "src", "step_loop_payload.c")
SO = "/tmp/step_loop_payload.so"

N = S.N
BALL = S.BALL
BLOCK = S.BLOCK
SHOT_OFF = BLOCK + N * 8         # 0x1880, same layout as sample_traj's block
ALLOC = SHOT_OFF + 0x20


def log(m):
    print(m, flush=True)


def build():
    r = subprocess.run([CC, "-O2", "-g", "-Wall", "-fPIC", "-shared",
                        "-fno-stack-protector", "-ffreestanding", "-fno-builtin",
                        "-nostdlib", "-o", SO, SRC],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit("the payload did not build:\n" + r.stderr[-1200:])
    if r.stderr.strip():
        log("  (build warnings: %s)" % r.stderr.strip()[:200])
    return SO


def table_address(pid, dev, base):
    """step() x0: the per-rack Table, validated against the Table class chain."""
    cands = []
    try:
        d = json.load(open("/tmp/shot_state_cache.json"))
        gm = int(d["%d:%x" % (pid, base)], 16)
        blob = P.read_mem(pid, gm + 0x400, 8)
        if blob:
            cands.append(struct.unpack("<Q", blob)[0])
    except (OSError, KeyError, ValueError, TypeError):
        pass
    step, _ = P.find_step_and_fetch(pid, base)
    cached = P.cached_engine(pid, step, None)
    if cached:
        cands.append(cached)
    for addr in cands:
        if addr and S.engine_is_table(pid, dev, base, addr):
            return addr
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--shooter", type=S.two_floats, default=(-63.5, 0.0))
    ap.add_argument("--power", type=float, default=600.0)
    ap.add_argument("--vx", type=float, default=None)
    ap.add_argument("--vy", type=float, default=None)
    ap.add_argument("--spin", type=S.two_floats, default=(0.0, 0.0))
    ap.add_argument("--ticks", type=int, default=160)
    ap.add_argument("--dt", type=float, default=0.05)
    ap.add_argument("--timeout", type=float, default=20.0,
                    help="host-side cap on the in-process call")
    ap.add_argument("--array", type=lambda s: int(s, 0), default=None)
    ap.add_argument("--engine", type=lambda s: int(s, 0), default=None)
    ap.add_argument("--skip-build", action="store_true")
    ap.add_argument("--forked", action="store_true",
                    help="run the loop in a forked CoW child (default now)")
    ap.add_argument("--in-process", dest="forked", action="store_false",
                    help="run the loop in this process (old behavior)")
    ap.set_defaults(forked=True)
    args = ap.parse_args()

    hook = Hook(PKG)
    dev = hook.device
    pid = int(P.sh(f"pidof {PKG}").split()[0])
    base = dev.engine_base(pid)
    step, fetch = P.find_step_and_fetch(pid, base)
    log(f"pid={pid}  base={base:#x}  step={step:#x}  fetch={fetch:#x}")

    tid, hits = P.pick_physics_tid(pid, base, step)
    if not tid:
        raise SystemExit("no thread reaches step -- not on a table")
    log(f"physics tid={tid}  ({hits} hits)")

    array = args.array or P.cached_array(pid, step)
    if not array:
        raise SystemExit("no verified ball array: run sample_traj once or pass --array")
    raw = S.mem_read(pid, dev, array, 8 * N)
    if raw is None:
        raise SystemExit(f"cannot read the ball array at {array:#x}")
    real_ptrs = list(struct.unpack("<%dQ" % N, raw))
    pristine = S.mem_read_many(pid, dev, real_ptrs)
    if any(b is None for b in pristine):
        raise SystemExit("a ball struct did not read")
    balls = [S.parse_ball(b) for b in pristine]
    if not all(S.sane(b) for b in balls):
        raise SystemExit("the rack does not parse as 16 sane balls")
    log(f"ball array {array:#x} (verified: 16 live pointers)")

    dead = [i for i, b in enumerate(balls) if not S.instance_alive(b)]
    if dead:
        raise SystemExit("ball(s) %s have a freed engine instance -- restart the "
                         "table; a clone would fault the physics thread" % (dead,))
    cue_i = next((i for i, b in enumerate(balls) if b["id"] == 0), None)
    if cue_i is None:
        raise SystemExit("no cue ball (id 0) in the rack")

    table = args.engine or table_address(pid, dev, base)
    if not table:
        table, _ = S.live_step_args(pid, tid, step)
    if not table or not S.engine_is_table(pid, dev, base, table):
        raise SystemExit("could not find a Table that step() can be run on")
    log(f"step x0 (Table) {table:#x} (class-chain verified)")

    if not args.skip_build:
        log("building the payload ...")
    so = SO if args.skip_build else build()
    log(f"payload {so}")

    vel = ((args.vx or 0.0, args.vy or 0.0)
           if args.vx is not None or args.vy is not None else (args.power, 0.0))

    parked = []
    blobs = []
    for i, b in enumerate(balls):
        blob = bytearray(pristine[i])
        if b["state"] == 1:
            px, py = b["x"], b["y"]
        else:
            px = S.HL + 12.0
            py = -60.0 + 10.0 * len(parked)
            parked.append(b["id"])
        struct.pack_into("<dd", blob, P.BALL_POS, px, py)
        struct.pack_into("<dd", blob, P.BALL_VEL, 0.0, 0.0)
        struct.pack_into("<i", blob, P.BALL_STATE, 1)
        blobs.append(blob)
    struct.pack_into("<dd", blobs[cue_i], P.BALL_POS, *args.shooter)
    struct.pack_into("<dd", blobs[cue_i], P.BALL_VEL, *vel)
    if args.spin != (0.0, 0.0):
        struct.pack_into("<dd", blobs[cue_i], P.BALL_SPIN, *args.spin)

    dt_bits = struct.unpack("<Q", struct.pack("<d", args.dt))[0]
    restored = False
    ran = None
    elapsed = None
    final = None
    with Call(dev, pid, tid) as c:
        c.gadget_in(region=(base, base + 0x42F2000))
        malloc_addr = S.resolve_export(dev, pid, "libc.so", "malloc")
        if not malloc_addr:
            raise SystemExit("libc malloc not found")
        blk = c.call(malloc_addr, [ALLOC])
        if not blk:
            raise SystemExit("malloc returned NULL")
        log(f"clone block {blk:#x} ({ALLOC} bytes)")

        writes = [(blk + i * BALL, blobs[i].hex()) for i in range(N)]
        writes.append((blk + SHOT_OFF,
                       struct.pack("<B7xdd", 1, args.dt, 0.0).hex()))
        P.root("/data/local/tmp/procwrite %d %s"
               % (pid, " ".join("%x %s" % w for w in writes)))
        if parked:
            log(f"{len(parked)} already-potted ball(s) parked outside the right "
                f"rail: {parked}")
        log(f"shooter ({args.shooter[0]:.3f}, {args.shooter[1]:.3f})  "
            f"velocity ({vel[0]:.3f}, {vel[1]:.3f})  "
            f"spin ({args.spin[0]:.3f}, {args.spin[1]:.3f})")

        cb = S.mem_read(pid, dev, blk + cue_i * BALL, BALL)
        if cb is None:
            raise SystemExit("the clone block is unreadable")
        pb = S.parse_ball(cb)
        if abs(pb["vx"] - vel[0]) > 1e-6 or abs(pb["vy"] - vel[1]) > 1e-6:
            raise SystemExit("the velocity did not land on the clone -- refusing")

        addrs = c.load_so(so)
        name = "step_loop_forked" if args.forked else "step_loop"
        sym = addrs.get(name)
        if not sym:
            raise SystemExit(f"{name} is not exported by {so}: {sorted(addrs)}")

        node_pre = {}
        for i, b in enumerate(balls):
            nb = S.mem_read(pid, dev, b["instance"], 0x358)
            if nb is not None:
                node_pre[b["id"]] = (struct.unpack_from("<Q", nb, 0x2E0)[0],
                                     struct.unpack_from("<q", nb, 0x308)[0],
                                     nb[0x357])
        log(f"{name} @ {sym:#x}  driving {args.ticks} tick(s), dt={args.dt} ...")
        cargs = [table, step, blk + SHOT_OFF, blk, array, args.ticks, dt_bits]
        if args.forked:
            cargs.append(blk)          # child writes final clones back here
        try:
            t0 = time.time()
            ran = c.call(sym, cargs, timeout=args.timeout)
            elapsed = time.time() - t0
        finally:
            if not args.forked:
                # The payload restores the array itself; this covers a timeout
                # that stopped it mid-loop, and is idempotent on the normal path.
                P.root("/data/local/tmp/procwrite %d %s"
                       % (pid, " ".join("%x %s" % (array + i * 8,
                                                   struct.pack("<Q", p).hex())
                                        for i, p in enumerate(real_ptrs))))
            rback = S.mem_read(pid, dev, array, 8 * N)
            restored = (rback is not None and
                        struct.unpack("<%dQ" % N, rback) == tuple(real_ptrs))

        data = S.mem_read(pid, dev, blk, BLOCK)
        if data is not None:
            final = [S.parse_ball(data, i * BALL) for i in range(N)]

    after = S.mem_read_many(pid, dev, real_ptrs)
    struct_same = all(a is not None and a == pristine[i]
                      for i, a in enumerate(after))
    node_same = 0
    node_total = 0
    for i, b in enumerate(balls):
        nb = S.mem_read(pid, dev, b["instance"], 0x358)
        if nb is None or b["id"] not in node_pre:
            continue
        node_total += 1
        now = (struct.unpack_from("<Q", nb, 0x2E0)[0],
               struct.unpack_from("<q", nb, 0x308)[0], nb[0x357])
        if now == node_pre[b["id"]]:
            node_same += 1

    log("")
    if ran is None:
        raise SystemExit("the payload did not return")
    if ran == -4:
        raise SystemExit("the forked child never finished; the game is untouched")
    if ran == -5:
        raise SystemExit("the child exited without writing its result")
    if ran <= -100:
        raise SystemExit(f"the forked child died on signal {(-ran) - 100}; the "
                         "game is untouched")
    if ran < 0:
        raise SystemExit(f"the payload refused: {ran} (null array entry or bad args)")
    log(f"payload returned {ran} tick(s) in {elapsed:.3f} s "
        f"({elapsed / max(ran, 1) * 1000.0:.2f} ms/tick)")
    log(f"real ball array restored: {'YES' if restored else 'NO -- check the game'}")
    log(f"real ball structs byte-identical: {'YES' if struct_same else 'NO'}")
    log(f"render nodes (parent/z/visible) unchanged: {node_same}/{node_total}")

    if final is None:
        raise SystemExit("could not read the clone block back")
    log("\n=== final clone states ===")
    for i, b in enumerate(final):
        v = (b["vx"] ** 2 + b["vy"] ** 2) ** 0.5
        log(f"  slot {i:2d} id={b['id']:2d} state={b['state']} "
            f"pos=({b['x']:9.3f},{b['y']:9.3f}) |v|={v:8.3f}")
    potted = [b["id"] for b in final if b["state"] == 4]
    moving = [b["id"] for b in final if b["state"] != 4
              and (abs(b["vx"]) > 0.5 or abs(b["vy"]) > 0.5)]
    log(f"\npotted ids: {potted if potted else 'none'}")
    log(f"still moving: {moving if moving else 'none'}")
    cue = final[cue_i]
    log("cue moved %.3f units" % ((cue["x"] - args.shooter[0]) ** 2
                                  + (cue["y"] - args.shooter[1]) ** 2) ** 0.5)
    return 0


if __name__ == "__main__":
    sys.exit(main())
