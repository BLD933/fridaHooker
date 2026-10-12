#!/usr/bin/env python3
"""wait_and_predict.py — arm the probe, then predict as soon as the balls move.

This is the operational half of predict_shot.py. Everything needed to make a
prediction is measured and working; the only thing that cannot be done from a shell
is *start the shot*, so this script does the other side of the handshake:

  1. locate the step and the gated ball fetch by scanning (no fixed offsets),
  2. find the physics thread by hit count, not by name,
  3. arm the fetch for x8/x22/x26 and WAIT -- up to --wait seconds,
  4. the moment the loop runs, take the array, snapshot every ball,
  5. write the impulse, let the engine integrate, report where everything lands,
  6. restore every ball byte for byte.

Fire the shot by hand any time after it prints "armed".

Usage:
  wait_and_predict.py [--vx X] [--vy Y] [--cue N] [--wait S] [--settle S]

Why the impulse is written rather than the gesture replayed: a velocity write into
an already-moving table IS consumed and integrated (measured), and it sidesteps
every part of the input problem -- the game only has to be mid-shot, not mid-drag.
"""
import argparse
import struct
import sys
import time

sys.path.insert(0, "/home/bld/fridaHooker")
import predict_shot as P


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vx", type=float, default=250.0, help="cue velocity x")
    ap.add_argument("--vy", type=float, default=120.0, help="cue velocity y")
    ap.add_argument("--cue", type=int, default=0, help="ball id to launch (0 = white cue)")
    ap.add_argument("--wait", type=float, default=180.0, help="seconds to wait for the shot")
    ap.add_argument("--settle", type=float, default=5.0, help="seconds before reading the result")
    ap.add_argument("--no-restore", action="store_true")
    args = ap.parse_args()

    pids = P.sh(f"pidof {P.PKG}").split()
    if not pids:
        print("game is not running")
        return 1
    pid = pids[0]

    base = P.engine_base(pid)
    step, fetch = P.find_step_and_fetch(pid, base)
    print(f"pid={pid}  step={step:#x}  ball_fetch={fetch:#x}")

    P.PHYS_TID, hits = P.pick_physics_tid(pid, base, step)
    if P.PHYS_TID is None:
        print("no thread reaches the physics step")
        return 1
    print(f"physics thread {P.PHYS_TID} ({hits} hits)")

    mask = (1 << P.R_X8) | (1 << P.R_X22) | (1 << P.R_X26)
    print(f"\narmed for {args.wait:.0f}s on x8/x22/x26 (mask {mask:#x}).")
    print(">>> FIRE THE SHOT NOW <<<\n")

    # rdwatch buffers samples and prints them only when it exits, so a long wait
    # returns everything at once -- long after the shot has finished and the engine
    # has recycled the array. Salvaging that is impossible: the slots then hold stale
    # integers and the ball structs read as garbage. So wait in short slices and keep
    # the first slice that traps. Each slice is its own rdwatch run, which also means
    # the hardware breakpoint is only armed briefly -- one trap is all that is needed
    # and a breakpoint left on a thread that is also the render thread costs for
    # nothing.
    #
    # The slice length matters more than it looks: a shot runs for a few seconds, so a
    # slice must be short enough to land inside it and long enough to catch it.
    slice_secs = max(4.0, min(15.0, args.wait / 20))
    out, deadline = "", time.time() + args.wait
    while time.time() < deadline:
        out = P.sh(f"timeout {int(slice_secs) + 5} /data/local/tmp/rdwatch "
                   f"{P.PHYS_TID} {fetch:x} {mask:#x} {int(slice_secs)} 1 2>&1",
                   timeout=slice_secs + 25)
        if P.parse_probe(out)[2]:
            break
        out = ""
        left = deadline - time.time()
        print(f"  no shot yet ({left:.0f}s left)", flush=True)
        if left > 0:
            time.sleep(min(3.0, left))
    if not out:
        print(f"no shot fired within {args.wait:.0f}s")
        return 1

    # The probe prints `slot order:` before any sample. Read it: a mask that does not
    # match what was asked for is how x8 silently comes back empty.
    for line in out.splitlines():
        if line.startswith("slot order"):
            print(" ", line.strip())
            break

    array, dt, traps = P.parse_probe(out)
    if not traps:
        print(f"traps=0 in {args.wait:.0f}s -- the ball loop never ran, so no shot "
              "was taken. This is the normal resting state, not a fault.\n"
              "Fire and re-run.")
        return 1
    if not array:
        print(f"{traps} traps but no usable x8 -- check the slot order line above")
        return 1
    print(f"traps={traps}  ball array={array:#x}  timestep={dt and hex(dt)}")

    # x22 was captured at the same trap that yielded x8, and step's gate is
    # `d0 = [x22+8]; fcmp d0, d8; b.le` -- so x22's layout decides what the gate
    # actually compares. Two readings have to be told apart by the live values, not
    # by the labels they were given:
    #
    #   timestep struct  [+0]=0, [+8]=small dt, [+0x10]=1, [+0x18]=ptr, [+0x20]=8
    #   hash map         [+0]=buckets ptr, [+8]=bucket count, [+0x18]=node count
    #
    # The vcall that produces the object the drivers pass as x1 is an open-addressing
    # map (buckets/mask/count, linear probe, grow path), so it is worth printing the
    # whole struct rather than trusting either label. The qword at +8 is the one the
    # gate compares, so it is also the only one worth acting on.
    x22 = None
    for line in out.splitlines():
        if "x22=" in line:
            x22 = int(line.split("x22=")[1].split()[0], 16)
            break
    if x22 is not None:
        blob = P.read_mem(pid, x22, 0x28)
        print(f"\nx22 = {x22:#x}   (step reads [x22+8] as the gate's double)")
        for i in range(5):
            off = i * 8
            q = struct.unpack_from("<Q", blob, off)[0]
            d = struct.unpack_from("<d", blob, off)[0]
            mark = "   <-- compared against the threshold" if off == 8 else ""
            print(f"  +{off:#04x}  q={q:#018x}  f64={d:.9g}{mark}")

    before = P.wait_rest(pid, array, timeout=90.0)
    print(f"\nBEFORE  {len(before)} balls at rest")
    for _, _, b in before:
        print(f"  id={b['id']:2d} pos=({b['x']:9.3f},{b['y']:9.3f}) "
              f"vel=({b['vx']:8.3f},{b['vy']:8.3f}) state={b['state']}")

    cue_addr = next((p for p, _, b in before
                     if b["id"] == args.cue and b["state"] == P.STATE_ONTABLE), None)
    if cue_addr is None:
        ids = sorted(b["id"] for _, _, b in before if b["state"] == P.STATE_ONTABLE)
        print(f"\nno ball with id {args.cue} on the table; on-table ids: {ids}")
        return 1

    save = {p: blob for p, blob, _ in before}
    print(f"\nimpulse: ball id {args.cue} at {cue_addr:#x} -> "
          f"v=({args.vx:.3f},{args.vy:.3f})")

    try:
        P.write_mem(pid, cue_addr + P.BALL_VEL, struct.pack("<dd", args.vx, args.vy))
        back = P.parse_ball(P.read_mem(pid, cue_addr, P.BALL_SIZE))
        print(f"  readback vel=({back['vx']:.3f},{back['vy']:.3f})")

        time.sleep(args.settle)
        after = P.wait_rest(pid, array, timeout=90.0)
        print(f"\nAFTER   {len(after)} balls at rest")
        for _, _, b in after:
            print(f"  id={b['id']:2d} pos=({b['x']:9.3f},{b['y']:9.3f}) "
                  f"vel=({b['vx']:8.3f},{b['vy']:8.3f}) state={b['state']}")

        moved = [(b0["id"], b0, b1) for (_, _, b0), (_, _, b1) in zip(before, after)
                 if abs(b0["x"] - b1["x"]) > 1e-6 or abs(b0["y"] - b1["y"]) > 1e-6]
        print(f"\nPREDICTED MOVEMENT  ({len(moved)} balls)")
        for bid, b0, b1 in sorted(moved):
            print(f"  id={bid:2d} ({b0['x']:9.3f},{b0['y']:9.3f}) -> "
                  f"({b1['x']:9.3f},{b1['y']:9.3f})  "
                  f"d=({b1['x'] - b0['x']:8.3f},{b1['y'] - b0['y']:8.3f})")
        if not moved:
            print("  nothing moved -- the impulse did not integrate. With the probe "
                  "reporting traps, the loop was running, so a read-back mismatch "
                  "means the write lost a race with the integrator.")
    finally:
        if not args.no_restore:
            for p, blob in save.items():
                P.write_mem(pid, p, blob)
            print(f"\nrestored {len(save)} balls byte for byte")
    return 0


if __name__ == "__main__":
    sys.exit(main())
