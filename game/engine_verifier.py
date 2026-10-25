#!/usr/bin/env python3
"""Persistent forked-engine verifier for the live table.

One process keeps the expensive, one-time pieces -- engine base, physics tid,
step/fetch, the verified ball array and Table, the clone block, the
branch-to-self gadget and the loaded step-loop payload -- and then answers one
question per request: run this shot on the copies and say what the engine pots.

The fork is the DETACHED one (src/step_loop_payload.c:
step_loop_forked_detached), so the physics thread is stopped only while the
child is cloned (~90 ms), not for the ~1 s the child spends integrating.  The
child reports through a MAP_SHARED page that is polled from here; the next
request reaps the previous child, and close() releases the last one.

Wire protocol: one JSON object per line over a unix socket.

    {"op":"verify", "vx":600, "vy":0, "spin":[0,0],
     "pid":4534, "array":"0x...", "engine":"0x...",
     "rack":{...}, "angle":252.0, "power":450.0}
    -> {"ok":true, "potted":[11], "scratch":false, "moved":[0,11],
        "ticks":128, "call_ms":87, "wait_ms":905, "total_ms":1100}

`rack` is the HUD's current {id: {x,y,state}} map and is a cache hint: when its
digest matches the structs already cloned into the block, the per-ball structs
are not re-read (they cannot have changed); a mismatch re-reads them from the
verified array.  Every request rewrites only the cue's position, velocity and
spin, because the child's integration never writes back into our block.

    {"op":"ping"}      -> {"ok":true, ...}
    {"op":"shutdown"}  -> replies, then exits
"""
import argparse
import hashlib
import json
import os
import socket
import struct
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import hooker                                   # noqa: E402
import predict_shot as P                        # noqa: E402
import sample_traj as ST                        # noqa: E402

BALL, N, BLOCK = ST.BALL, ST.N, ST.BLOCK        # 0x180, 16, 0x1800
PTRS_OFF = BLOCK                                # unused in native mode
SHOT_OFF = PTRS_OFF + N * 8                     # 0x1880
TOTAL = SHOT_OFF + 0x20                         # 0x18a0
HDR_OFF = PTRS_OFF                              # [shm, child pid]
MOVE_EPS = ST.MOVE_EPS
DT = 0.05

DEFAULT_SOCKET = "/tmp/fridahooker_verify.sock"


class VerifyError(RuntimeError):
    """A request that could not be answered, with the reason."""


def log(msg):
    sys.stderr.write("verifier: %s\n" % msg)
    sys.stderr.flush()


def rack_digest(rows):
    """Canonical digest of [(id, x, y, state)], shared with the HUD.

    Only fields that change a clone matter, and they are packed the same way on
    both sides, so a HUD digest that matches ours is a promise that re-reading
    the structs would return the same numbers.
    """
    h = hashlib.sha1()
    for bid, x, y, state in sorted(rows):
        h.update(struct.pack("<ii dd", int(bid), int(state), float(x), float(y)))
    return h.hexdigest()


def blobs_digest(blobs):
    rows = []
    for b in blobs:
        p = ST.parse_ball(b)
        rows.append((p["id"], p["x"], p["y"], p["state"]))
    return rack_digest(rows)


def velocity_from(req):
    """The shot velocity: explicit vx/vy, or the stick angle and solver power."""
    if req.get("vx") is not None or req.get("vy") is not None:
        return float(req.get("vx") or 0.0), float(req.get("vy") or 0.0)
    angle = req.get("angle")
    power = req.get("power")
    if angle is None or power is None:
        raise VerifyError("request needs vx/vy or angle/power")
    import math
    a = math.radians(float(angle))
    p = float(power)
    return p * math.cos(a), p * math.sin(a)


def verdict_from(pre, finals):
    """Pots, scratch and motion, comparing the live rack with the final clones.

    `pre` and `finals` are {id: {"x","y","state"}}.  A ball already off the
    table before the shot (state 4, parked outside the rail in the clone) can
    never count as potted by this shot.
    """
    potted = sorted(bid for bid, b in finals.items()
                    if pre.get(bid, {}).get("state") != 4 and b["state"] == 4)
    moved = sorted(bid for bid, b in finals.items()
                   if bid not in potted
                   and pre.get(bid, {}).get("state") != 4
                   and (abs(b["x"] - pre[bid]["x"]) > MOVE_EPS
                        or abs(b["y"] - pre[bid]["y"]) > MOVE_EPS))
    return {"potted": potted,
            "scratch": 0 in potted,
            "moved": moved,
            "no_shot": not potted and not moved}


class Verifier:
    """Everything discovered once, plus one shot at a time on the copies."""

    def __init__(self, pid, tid, step, fetch, array, engine, dev=None,
                 timeout_s=8.0):
        self.pid = int(pid)
        self.tid = int(tid)
        self.step = int(step)
        self.fetch = int(fetch)
        self.array = int(array)
        self.engine = int(engine)
        self.timeout_s = float(timeout_s)
        self.dev = dev or hooker.Device()

        self.base = P.engine_base(self.pid)
        if not self.base:
            raise VerifyError("could not read the engine base")
        if not ST.engine_is_table(self.pid, self.dev, self.base, self.engine):
            raise VerifyError("engine %#x is not the live Table" % self.engine)

        # One Call for the process lifetime: gadget and payload are found and
        # loaded once, and every request reuses them.  No thread is held
        # stopped between calls.
        self.call = hooker.Call(self.dev, self.pid, self.tid)
        self.call.gadget_in(region=(self.base, self.base + 0x42F2000))
        self.syms = self.call.load_so(ST.build_step_loop())
        for name in ("step_loop_forked_detached", "step_loop_release"):
            if name not in self.syms:
                raise VerifyError("%s is not exported by the payload" % name)

        malloc_addr = ST.resolve_export(self.dev, self.pid, "libc.so", "malloc")
        if not malloc_addr:
            raise VerifyError("could not resolve malloc in the target")
        blk = self.call.call(malloc_addr, [TOTAL])
        if not blk:
            raise VerifyError("malloc returned NULL")
        self.blk = blk
        self._write([(self.blk + SHOT_OFF,
                      struct.pack("<B7xdd", 1, DT, 0.0).hex())])

        self.blobs = None
        self.digest = None
        self.parked = []
        log("ready: pid %d tid %d step %#x array %#x table %#x block %#x"
            % (self.pid, self.tid, self.step, self.array, self.engine, self.blk))

    # ---------------------------------------------------------------- target

    def _write(self, writes):
        P.root("/data/local/tmp/procwrite %d %s"
               % (self.pid, " ".join("%x %s" % w for w in writes)))

    def _read_blobs(self):
        raw = ST.mem_read(self.pid, self.dev, self.array, 8 * N)
        if raw is None or len(raw) != 8 * N:
            raise VerifyError("could not read the ball-pointer array")
        ptrs = struct.unpack("<%dQ" % N, raw)
        blobs = ST.mem_read_many(self.pid, self.dev, list(ptrs))
        if any(b is None for b in blobs):
            raise VerifyError("a ball struct did not come back from the array")
        bad = [i for i, b in enumerate(blobs)
               if abs(struct.unpack_from("<d", b, P.BALL_HALFWIDTH)[0] - 136.0) > 1e-6]
        if bad:
            raise VerifyError("array slots %s do not hold balls -- stale array" % bad)
        return blobs

    def _build_clones(self, blobs):
        """Copy every ball into the block: at rest where it stands, or parked.

        A ball already off the table is put outside the right rail, one slot
        per ball, so it cannot influence the shot.  A clone whose +0x18 engine
        instance is freed is refused: it would crash the physics thread.
        """
        writes = []
        parked = []
        for i, blob in enumerate(blobs):
            b = ST.parse_ball(blob)
            if not ST.instance_alive(b):
                raise VerifyError(
                    "ball %d has a freed engine instance (+0x18 is NULL); restart "
                    "the table" % b["id"])
            blob = bytearray(blob)
            if b["state"] == 1:
                px, py = b["x"], b["y"]
            else:
                px, py = (ST.HL + 12.0, -60.0 + 10.0 * len(parked))
                parked.append(b["id"])
            struct.pack_into("<dd", blob, P.BALL_POS, px, py)
            struct.pack_into("<dd", blob, P.BALL_VEL, 0.0, 0.0)
            struct.pack_into("<i", blob, P.BALL_STATE, 1)
            writes.append((self.blk + i * BALL, bytes(blob).hex()))
        self._write(writes)
        self.parked = parked

    # ---------------------------------------------------------------- one shot

    def verify(self, req):
        t0 = time.time()
        if req.get("pid") and int(req["pid"]) != self.pid:
            raise VerifyError("pid changed (%s -> %d); restart the verifier"
                              % (req.get("pid"), self.pid))

        arr = req.get("array")
        if arr is not None:
            arr = int(arr, 0) if isinstance(arr, str) else int(arr)
            if arr != self.array:
                self.array = arr
                self.blobs = None
                self.digest = None
        eng = req.get("engine")
        if eng is not None:
            eng = int(eng, 0) if isinstance(eng, str) else int(eng)
            if eng != self.engine:
                if not ST.engine_is_table(self.pid, self.dev, self.base, eng):
                    raise VerifyError("engine %#x is not the live Table" % eng)
                self.engine = eng

        # The rack is the one thing that can change between requests.  The HUD
        # sends its digest; a match means the clones already in the block are
        # the live rack, and only the cue's shot fields need writing.
        want = None
        if req.get("rack"):
            want = rack_digest((int(bid), b["x"], b["y"], b["state"])
                               for bid, b in req["rack"].items())
        rack_changed = False
        if self.blobs is None or (want is not None and want != self.digest):
            blobs = self._read_blobs()
            digest = blobs_digest(blobs)
            if digest != self.digest or self.blobs is None:
                self._build_clones(blobs)
                rack_changed = True
            self.blobs, self.digest = blobs, digest

        parsed = [ST.parse_ball(b) for b in self.blobs]
        by_id = {b["id"]: b for b in parsed}
        cue = by_id.get(0)
        if not cue or cue["state"] != 1:
            raise VerifyError("the cue ball is not on the table")
        cue_slot = next(i for i, b in enumerate(parsed) if b["id"] == 0)

        vx, vy = velocity_from(req)
        spin = req.get("spin") or (0.0, 0.0)
        writes = [
            (self.blk + cue_slot * BALL + P.BALL_POS,
             struct.pack("<dd", cue["x"], cue["y"]).hex()),
            (self.blk + cue_slot * BALL + P.BALL_VEL,
             struct.pack("<dd", vx, vy).hex()),
        ]
        if spin[0] or spin[1]:
            writes.append((self.blk + cue_slot * BALL + P.BALL_SPIN,
                           struct.pack("<dd", float(spin[0]), float(spin[1])).hex()))
        self._write(writes)

        ticks = int(self.timeout_s / DT)
        dt_bits = struct.unpack("<Q", struct.pack("<d", DT))[0]
        hdr = self.blk + HDR_OFF
        t1 = time.time()
        ran = self.call.call(
            self.syms["step_loop_forked_detached"],
            [self.engine, self.step, self.blk + SHOT_OFF, self.blk, self.array,
             ticks, dt_bits, hdr],
            timeout=10.0)
        call_s = time.time() - t1
        if ran >= 1 << 63:                          # x0 is reported unsigned
            ran -= 1 << 64
        if ran != 0:
            raise VerifyError("the detached fork refused: %r" % (ran,))

        hb = ST.mem_read(self.pid, self.dev, hdr, 16)
        if hb is None:
            raise VerifyError("could not read the detached header")
        shm, cpid = struct.unpack("<QQ", hb)
        if not shm or not cpid:
            raise VerifyError("the detached header is empty")

        t2 = time.time()
        deadline = t2 + self.timeout_s + 10.0
        state = -1
        while time.time() < deadline:
            blob = ST.mem_read(self.pid, self.dev, shm, 4)
            if blob:
                state = struct.unpack("<i", blob)[0]
            if state != -1:
                break
            time.sleep(0.025)
        wait_s = time.time() - t2
        if state <= 0:
            raise VerifyError("the detached child produced no result in %.1f s"
                              % (wait_s,))

        data = ST.mem_read(self.pid, self.dev, shm + 16, BLOCK)
        if data is None or len(data) != BLOCK:
            raise VerifyError("could not read the final clones")
        finals = {}
        for i in range(N):
            b = ST.parse_ball(data, i * BALL)
            finals[b["id"]] = {"x": b["x"], "y": b["y"], "state": b["state"]}

        pre = {b["id"]: {"x": b["x"], "y": b["y"], "state": b["state"]}
               for b in parsed}
        out = verdict_from(pre, finals)
        out.update({
            "ok": True,
            "ticks": state,
            "call_ms": round(call_s * 1000.0, 1),
            "wait_ms": round(wait_s * 1000.0, 1),
            "total_ms": round((time.time() - t0) * 1000.0, 1),
            "rack_changed": rack_changed,
            "parked": self.parked,
            "shooter": [cue["x"], cue["y"]],
            "velocity": [vx, vy],
        })
        return out

    # ---------------------------------------------------------------- lifetime

    def close(self):
        """Release the last child and unmap every page this verifier put in."""
        try:
            hdr = self.blk + HDR_OFF
            hb = ST.mem_read(self.pid, self.dev, hdr, 16)
            if hb and any(struct.unpack("<QQ", hb)):
                self.call.call(self.syms["step_loop_release"], [hdr], timeout=10.0)
        except Exception as exc:            # noqa: BLE001 - shutdown must not hang
            log("release on close failed: %s" % (exc,))
        try:
            freed = self.call.free()
            log("closed; %d page(s) released" % freed)
        except Exception as exc:            # noqa: BLE001
            log("free on close failed: %s" % (exc,))


def serve(path, verifier):
    try:
        os.unlink(path)
    except OSError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(4)
    log("listening on %s" % path)
    print("READY %s" % path, flush=True)
    try:
        while True:
            conn, _ = srv.accept()
            with conn:
                try:
                    buf = b""
                    while not buf.endswith(b"\n"):
                        chunk = conn.recv(8192)
                        if not chunk:
                            break
                        buf += chunk
                    req = json.loads(buf.decode() or "{}")
                    op = req.get("op", "verify")
                    if op == "ping":
                        resp = {"ok": True, "pid": verifier.pid,
                                "array": hex(verifier.array),
                                "engine": hex(verifier.engine)}
                    elif op == "shutdown":
                        resp = {"ok": True, "bye": True}
                    elif op == "verify":
                        resp = verifier.verify(req)
                    else:
                        resp = {"ok": False, "error": "unknown op %r" % (op,)}
                except Exception as exc:    # noqa: BLE001 - one bad request, not the daemon
                    resp = {"ok": False,
                            "error": str(exc) or exc.__class__.__name__}
                conn.sendall((json.dumps(resp) + "\n").encode())
                if resp.get("bye"):
                    break
    finally:
        srv.close()
        try:
            os.unlink(path)
        except OSError:
            pass


def request(path, req, timeout=30.0):
    """Send one request to a running verifier and return its answer."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(path)
        s.sendall((json.dumps(req) + "\n").encode())
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(8192)
            if not chunk:
                break
            buf += chunk
    finally:
        s.close()
    return json.loads(buf.decode() or "{}")


def main():
    ap = argparse.ArgumentParser(
        description="Persistent forked-engine verifier for the live table")
    ap.add_argument("--pid", type=int, default=None)
    ap.add_argument("--tid", type=int, default=None)
    ap.add_argument("--step", type=lambda s: int(s, 0), default=None)
    ap.add_argument("--fetch", type=lambda s: int(s, 0), default=None)
    ap.add_argument("--array", type=lambda s: int(s, 0), default=None)
    ap.add_argument("--engine", type=lambda s: int(s, 0), default=None)
    ap.add_argument("--socket", default=DEFAULT_SOCKET)
    ap.add_argument("--timeout", type=float, default=8.0,
                    help="simulation cap, seconds (the loop stops at rest)")
    ap.add_argument("--request", default=None,
                    help="one-shot JSON request, print the answer and exit")
    args = ap.parse_args()

    dev = hooker.Device()
    pid = args.pid or int(hooker.Hook(P.PKG).pid)
    base = P.engine_base(pid)
    if not base:
        raise SystemExit("could not read the engine base for pid %d" % pid)
    if args.step is not None and args.fetch is not None:
        step, fetch = args.step, args.fetch
    else:
        step, fetch = P.find_step_and_fetch(pid, base)
    tid = args.tid
    if not tid:
        tid, _ = P.pick_physics_tid(pid, base, step)
    if not tid:
        raise SystemExit("no physics thread -- is the game at a table?")
    array = args.array or P.cached_array(pid, step)
    if not array:
        raise SystemExit("no verified ball array; pass --array")
    engine = args.engine
    if not engine:
        engine, _ = ST.live_step_args(pid, tid, step)
    if not engine:
        raise SystemExit("no Table (step x0); pass --engine")

    v = Verifier(pid, tid, step, fetch, array, engine, dev=dev,
                 timeout_s=args.timeout)
    try:
        if args.request:
            try:
                req = json.loads(args.request)
            except ValueError as exc:
                raise SystemExit("--request is not JSON: %s" % exc)
            print(json.dumps(v.verify(req)))
        else:
            serve(args.socket, v)
    except KeyboardInterrupt:
        pass
    finally:
        v.close()


if __name__ == "__main__":
    main()
