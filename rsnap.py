"""Parse a readsnap capture file into ball trajectories.

readsnap writes, repeatedly and until EOF:
    uint64  t_us      CLOCK_MONOTONIC microseconds
    uint32  len       payload length
    uint8   data[len]

The payload is the clone block: 16 ball structs of 0x180 bytes, contiguous, so ball i
starts at payload offset i*0x180.  Each struct holds, little endian:
    +0x20 double x        +0x28 double y
    +0x30 double vx       +0x38 double vy
    +0xA0 uint64 type     (low 32 bits = type index, high 32 bits = 1)
    +0xA4 int32  state    (1 = on table, 4 = pocketed)
    +0xA8 int32  id
"""
import struct

BALL_SIZE = 0x180
N_BALLS = 16
HEADER = 12  # uint64 + uint32


def parse(path, nballs=N_BALLS):
    """-> (list_of_frames, meta)

    frames: [{"t_ms": float, "balls": [ {x,y,vx,vy,state,id,type}, ... ]}, ...]
    meta:   {"records": n, "bad": n, "first_us": t, "last_us": t, "rate_hz": float}
    """
    frames = []
    bad = 0
    first_us = last_us = None
    rec = struct.Struct("<QI")
    with open(path, "rb") as f:
        blob = f.read()
    off = 0
    n = len(blob)
    while off + HEADER <= n:
        t_us, ln = rec.unpack_from(blob, off)
        off += HEADER
        if off + ln > n:
            bad += 1
            break
        payload = blob[off:off + ln]
        off += ln
        if first_us is None:
            first_us = t_us
        last_us = t_us
        balls = []
        for i in range(nballs):
            o = i * BALL_SIZE
            if o + 0xAC > len(payload):
                balls.append(None)
                continue
            x, y = struct.unpack_from("<dd", payload, o + 0x20)
            vx, vy = struct.unpack_from("<dd", payload, o + 0x30)
            typ = struct.unpack_from("<Q", payload, o + 0xA0)[0] & 0xFFFFFFFF
            state = struct.unpack_from("<i", payload, o + 0xA4)[0]
            bid = struct.unpack_from("<i", payload, o + 0xA8)[0]
            balls.append({"x": x, "y": y, "vx": vx, "vy": vy,
                          "state": state, "id": bid, "type": typ})
        frames.append({"t_ms": (t_us - first_us) / 1000.0, "balls": balls})
    meta = {"records": len(frames), "bad": bad,
            "first_us": first_us, "last_us": last_us}
    if first_us is not None and last_us is not None and last_us > first_us:
        meta["rate_hz"] = len(frames) / ((last_us - first_us) / 1e6)
    else:
        meta["rate_hz"] = 0.0
    return frames, meta


def to_json(frames, meta, balls_meta):
    """balls_meta: list of {id, type} in array order -> the draw_paths.py JSON schema."""
    out = []
    for i, m in enumerate(balls_meta):
        samples = []
        for f in frames:
            b = f["balls"][i] if i < len(f["balls"]) else None
            if not b:
                continue
            samples.append([round(f["t_ms"], 2), round(b["x"], 4), round(b["y"], 4),
                            round(b["vx"], 4), round(b["vy"], 4), b["state"]])
        out.append({"id": m["id"], "type": m["type"], "start": samples[0][1:3] if samples else [0, 0],
                    "samples": samples})
    return {
        "table": {"xmin": -127.0, "xmax": 127.0, "ymin": -63.5, "ymax": 63.5,
                  "pockets": [[-127.0, -63.5], [127.0, -63.5], [-127.0, 63.5], [127.0, 63.5],
                              [0.0, -63.5], [0.0, 63.5]]},
        "duration_ms": round(frames[-1]["t_ms"], 1) if frames else 0.0,
        "balls": out,
    }
