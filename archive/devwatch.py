"""Run the device-side shot watcher: fire any time, it catches the shot.

The polling version failed because adb latency is longer than the event. This pushes the
watch loop onto the device, where reading /proc/PID/mem costs a syscall rather than a
round trip, so it samples fast enough to see a shot whole.

shotwatch.c prints one line per (snapshot, offset, double). This collects them and then
does the analysis that matters: which offsets changed across snapshots, and which of those
decay like a velocity under drag.

That is the open question. Twelve `ldr d0, [x?, #0x30]` sites were probed during a real
shot and all twelve were silent while the control fired, so +0x30 is not the velocity
field -- every velocity write this project has made went to some other double. The diff
settles which one, without guessing an offset again.
"""
import struct
import subprocess
import sys
import time

sys.path.insert(0, "/home/bld/fridaHooker")
import predict_shot as P

WATCH = int(sys.argv[1]) if len(sys.argv) > 1 else 180
REC = int(sys.argv[2]) if len(sys.argv) > 2 else 3
# The physics tid, if known. Picking it costs ~2 minutes -- it probes 280 threads one at
# a time -- and that delay has twice made a real shot land before the watcher existed.
# Pass it and the watcher is armed almost immediately.
TID = int(sys.argv[3]) if len(sys.argv) > 3 else None

pid = P.sh(f"pidof {P.PKG}").split()[0]
base = P.engine_base(pid)
step, _ = P.find_step_and_fetch(pid, base)

if TID:
    P.PHYS_TID = TID
    if not P.sh(f"ls /proc/{pid}/task/{TID}").strip():
        raise SystemExit(f"tid {TID} is not in pid {pid} -- the game relaunched. "
                         "Omit the tid argument to rediscover it.")
else:
    P.PHYS_TID, _ = P.pick_physics_tid(pid, base, step)
print(f"pid={pid} tid={P.PHYS_TID}", flush=True)

with P.Gate(pid, secs=WATCH + 200, verbose=False, tid=P.PHYS_TID) as g:
    addrs = sorted(g._gold)
    ids = {p: P.parse_ball(g._gold[p])["id"] for p in addrs}
    cue = min(addrs, key=lambda p: P.parse_ball(g._gold[p])["x"])
    cb = P.parse_ball(g._gold[cue])
    print(f"gate open, array {g.arr:#x}, {len(addrs)} balls", flush=True)
    print(f"cue is id {cb['id']} at ({cb['x']:.2f},{cb['y']:.2f}) @{cue:#x}", flush=True)
    print(f"\n>>> FIRE A SHOT ANY TIME -- watching {WATCH}s <<<\n", flush=True)

    addr_args = " ".join(hex(a) for a in addrs)
    P.root(f"/data/local/tmp/shotwatch {pid} {len(addrs)} {WATCH} {REC} {addr_args} "
           f"> /data/local/tmp/sw.out 2> /data/local/tmp/sw.err")
    err = P.sh("cat /data/local/tmp/sw.err 2>/dev/null").strip()
    out = P.sh("cat /data/local/tmp/sw.out 2>/dev/null")

    print("\n=== device log ===")
    print(err)

    if "no movement" in err:
        print("The watcher ran and saw nothing move. If a shot definitely happened,")
        print("that is worth knowing -- it would mean the gate was not reaching physics")
        print("during your shot, i.e. the game ran its own physics on its own terms.")
        raise SystemExit(0)

    # Parse: SNAP <snapshot_index> <offset> <double>
    snaps = {}
    for line in out.splitlines():
        p = line.split()
        if len(p) == 4 and p[0] == "SNAP":
            k = int(p[1])
            snaps.setdefault(k, {})[int(p[2])] = float(p[3])

    if len(snaps) < 2:
        print("fewer than two snapshots recorded -- cannot diff")
        raise SystemExit(0)

    keys = sorted(snaps)
    print(f"{len(keys)} snapshots recorded\n")

    # Ball index -> offset, assuming all balls are laid out contiguously in the stream.
    # The device emits every ball per snapshot in address order, so recover the per-ball
    # grouping by counting offsets.
    offs = sorted(snaps[keys[0]])
    nb = len(offs)
    print(f"{nb} offsets per snapshot\n")

    changed = []
    for o in offs:
        vals = [snaps[k].get(o) for k in keys]
        if any(v is None for v in vals):
            continue
        if len({round(v, 12) for v in vals}) > 1:
            changed.append(o)

    print(f"{len(changed)} offsets changed at least once across the recording:\n")
    print(f"  {'offset':>8}  {'first':>13} {'peak':>13} {'last':>13}")
    for o in changed[:20]:
        vals = [snaps[k].get(o, 0.0) for k in keys]
        peak = vals[0]
        for v in vals:
            if abs(v) > abs(peak):
                peak = v
        tag = ""
        if o in (P.BALL_POS, P.BALL_POS + 8):
            tag = "  <- BALL_POS"
        if o in (P.BALL_VEL, P.BALL_VEL + 8):
            tag = "  <- the assumed BALL_VEL"
        print(f"  +{o:#06x}  {vals[0]:13.6g} {peak:13.6g} {vals[-1]:13.6g}{tag}")

    print("\noffsets whose magnitude PEAKS then falls -- the signature of a velocity")
    print("being integrated against drag:")
    for o in changed:
        vals = [abs(snaps[k].get(o, 0.0)) for k in keys]
        imax = vals.index(max(vals))
        if imax == 0 or max(vals) == 0:
            continue
        if vals[-1] < vals[imax] * 0.98:
            vs = "  ".join(f"{v:.4g}" for v in vals[:10])
            tag = "  <- assumed BALL_VEL" if o in (P.BALL_VEL, P.BALL_VEL + 8) else ""
            print(f"  +{o:#06x}: {vs}{tag}")

print("\nrestored by the Gate harness")