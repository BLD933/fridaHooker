"""Put ghosted live balls back on the ball layer.

A simulated pot re-parents the shared render node (ball+0x18) to the Table with
zOrder -12 and vertexZ -radius.  The ball itself never left the table, so it
renders as a shadow.  The forked simulator no longer does this; this probe
repairs the nodes a previous in-process run already moved.

    python3 probes/repair_node.py            # dry run: print the plan
    python3 probes/repair_node.py --apply    # perform it (physics thread paused)

Only balls whose state is not 4 (not pocketed) are touched.  Before any write
the node's bytes are saved to /tmp/node_repair_backup.json.
"""
import argparse
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import predict_shot as P                       # noqa: E402
import sample_traj as S                        # noqa: E402
from hooker import Call, Hook                  # noqa: E402

PKG = "com.miniclip.eightballpool"
# IMPs are engine-relative and take (self, SEL, args...); the SEL is ignored by
# both, so x1 is passed as 0.
REMOVE_IMP = 0x3DA5174          # -removeFromParentAndCleanup:
ADDZ_IMP = 0x3DA501C            # -addChild:z:
BACKUP = "/tmp/node_repair_backup.json"


def log(m):
    print(m, flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args()

    hook = Hook(PKG)
    dev = hook.device
    pid = int(P.sh(f"pidof {PKG}").split()[0])
    base = dev.engine_base(pid)
    step, _ = P.find_step_and_fetch(pid, base)
    tid, _ = P.pick_physics_tid(pid, base, step)
    if not tid:
        raise SystemExit("no physics thread")

    array = P.cached_array(pid, step)
    raw = S.mem_read(pid, dev, array, 8 * S.N)
    ptrs = list(struct.unpack("<%dQ" % S.N, raw))
    blobs = S.mem_read_many(pid, dev, ptrs)
    balls = [S.parse_ball(b) for b in blobs]
    if any(b["state"] == 2 for b in balls):
        raise SystemExit("a ball is moving -- try again when the table is at rest")

    targets = []
    for i, b in enumerate(balls):
        if b["state"] == 4:
            continue
        layer = struct.unpack_from("<Q", blobs[i], 0x90)[0]
        table = struct.unpack_from("<Q", blobs[i], 0x98)[0]
        node = b["instance"]
        nb = S.mem_read(pid, dev, node, 0x358)
        parent = struct.unpack_from("<Q", nb, 0x2E0)[0]
        if parent != table:
            continue
        targets.append({"slot": i, "id": b["id"], "node": node,
                        "layer": layer, "table": table,
                        "backup": nb.hex(),
                        "z": struct.unpack_from("<q", nb, 0x308)[0],
                        "vz": struct.unpack_from("<f", nb, 0x348)[0]})
    if not targets:
        log("no ghosted balls -- nothing to do")
        return 0

    for t in targets:
        log("ball %d: node %#x  parent %#x (Table)  z=%d  vertexZ=%.3f  -> layer %#x"
            % (t["id"], t["node"], t["table"], t["z"], t["vz"], t["layer"]))
    if not args.apply:
        log("\ndry run: pass --apply to repair")
        return 0

    old = {}
    try:
        old = json.load(open(BACKUP))
    except (OSError, ValueError):
        old = {}
    key = "%d:%x" % (pid, base)
    old[key] = targets
    json.dump(old, open(BACKUP, "w"), indent=1)
    log("backup written to %s" % BACKUP)

    remove = base + REMOVE_IMP
    addz = base + ADDZ_IMP
    with Call(dev, pid, tid) as c:
        c.gadget_in(region=(base, base + 0x42F2000))
        for t in targets:
            c.call(remove, [t["node"], 0, 1])
            c.call(addz, [t["layer"], 0, t["node"], 0])
            P.root("/data/local/tmp/procwrite %d %x %s %x %s"
                   % (pid, t["node"] + 0x348,
                      struct.pack("<f", 0.0).hex(),
                      t["node"] + 0x308, struct.pack("<Q", 0).hex()))
            nb = S.mem_read(pid, dev, t["node"], 0x358)
            par = struct.unpack_from("<Q", nb, 0x2E0)[0]
            z = struct.unpack_from("<q", nb, 0x308)[0]
            vz = struct.unpack_from("<f", nb, 0x348)[0]
            ok = par == t["layer"] and z == 0 and vz == 0.0
            log("ball %d: parent %#x  z=%d  vertexZ=%.3f  %s"
                % (t["id"], par, z, vz, "OK" if ok else "STILL WRONG"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
