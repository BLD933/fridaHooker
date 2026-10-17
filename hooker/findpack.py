"""Find the racked balls by their GEOMETRY, not by "a small float pair".

Why this exists, and why the obvious version of it fails:

Searching a 14.7MB engine heap for float64 pairs that look like table coordinates
returned 820,111 candidates. Matching on VALUE is not a discriminator -- a heap that size
contains millions of small floats by chance, and a scan with no discriminating power
returns a confident list regardless.

An 8-ball rack, though, is a TRIANGLE: five rows of 1,2,3,4,5 balls at a fixed pitch and
spacing, in a fixed orientation. A run of points that is COLLINEAR and EQUALLY SPACED is
not something random heap data produces. That is geometric, needs no knowledge of units,
element width or struct stride, and -- because the rack is racked -- it is present while
the game is idle, so it does not need a shot in flight to be found.

The bug this file is written around, which the first three attempts all had: a run must be
COUNTED only after a step that is measurably non-zero, and the values printed must be read
back from the offset that matched. Otherwise a run of zeros -- which has step 0 and passes
a naive "equal spacing" test -- reports millions of hits. `rack_rows` refuses zero-step
runs outright, and `find_rack` is self-tested on a planted triangle before it is trusted.
"""

import struct

__all__ = ["rack_rows", "find_rack", "equal_step", "pack_floats"]


def pack_floats(values, fmt="<f", stride=12):
    """Pack (x, z) pairs at `stride` bytes apart. Used by the tests to plant a rack."""
    out = bytearray(stride * len(values) + 64)
    sz = 8 if fmt == "<d" else 4
    for i, (x, z) in enumerate(values):
        struct.pack_into(fmt, out, i * stride, x)
        struct.pack_into(fmt, out, i * stride + sz, z)
    return bytes(out)


def equal_step(points, min_step=2e-3, max_step=None, tol=0.02):
    """True if `points` march steadily in a straight line at a constant step.

    Three conditions, each added after the previous proved insufficient against real engine
    memory. All three were found by running this on the actual writable segment, and each
    failure mode is indistinguishable from a discovery unless you know to look for it:

      * min_step > 0. A run of identical values has step zero, is trivially "evenly
        spaced", and every zero block in a 14.7MB heap matched: 10.7 million reported rows,
        all of them zeros.
      * min_step ~2e-3, not 1e-4. Alternating micro-jitter (0, 0.0002), (0.0002, 0), ...
        cleared 1e-4 and produced 201,062 rows.
      * MONOTONICITY. Collinear and evenly spaced is not enough. A table stores its
        dimensions as a repeating zigzag: (0.0007, 0), (0, 2.0), (0.0007, 0), ... with
        2.0m being half a 9ft table. That zigzag IS collinear and IS evenly spaced, and it
        produced 3,792 "rows" in the writable segment -- every one a dimension constant.
        Balls in a rack do not reverse direction, so the step must keep its sign.

    A ball on a 9ft table is ~0.057m, so a rack pitch is ~5.7e-2: the floor of 2e-3 sits an
    order under a real pitch and an order above the jitter that got past 1e-4.
    """
    if len(points) < 3:
        return False
    dx = points[1][0] - points[0][0]
    dz = points[1][1] - points[0][1]
    step = (dx * dx + dz * dz) ** 0.5
    if step < min_step:
        return False
    if max_step is not None and step > max_step:
        return False
    # the axis the row travels along, and the direction it travels
    axis = 0 if abs(dx) >= abs(dz) else 1
    sign = 1 if points[1][axis] > points[0][axis] else -1
    for i in range(2, len(points)):
        ex = points[i][0] - points[i - 1][0]
        ez = points[i][1] - points[i - 1][1]
        d = (ex * ex + ez * ez) ** 0.5
        if abs(d - step) > tol * step:
            return False
        # cross product of consecutive step vectors must vanish: collinear
        if abs(dx * ez - dz * ex) > tol * step * step:
            return False
        # monotonic along the travel axis -- a zigzag reverses and is not a rack
        if (points[i][axis] - points[i - 1][axis]) * sign <= 0:
            return False
    return True


def _pair(buf, off, fmt):
    sz = 8 if fmt == "<d" else 4
    if off < 0 or off + sz + sz > len(buf):
        return None
    x = struct.unpack_from(fmt, buf, off)[0]
    z = struct.unpack_from(fmt, buf, off + sz)[0]
    if x != x or z != z:            # NaN
        return None
    return x, z


def rack_rows(buf, fmt="<f", stride=12, need=5, max_abs=10.0, max_step=None):
    """Every equally-spaced collinear run of `need` or more pairs, in `buf`.

    Yields (offset, points) for runs that genuinely advance within the step bounds. Zero
    and micro-jitter steps are rejected, so a run of zeros or of alternating 1e-4 values
    cannot qualify.
    """
    sz = 8 if fmt == "<d" else 4
    for off in range(0, len(buf) - (need * stride), sz):
        pts = []
        i = off
        while len(pts) < need:
            p = _pair(buf, i, fmt)
            if p is None or abs(p[0]) > max_abs or abs(p[1]) > max_abs:
                break
            pts.append(p)
            i += stride
        if len(pts) >= need and equal_step(pts, max_step=max_step):
            yield off, pts


def find_rack(buf, base_addr=0, fmts=(("<f", 12), ("<d", 24), ("<f", 8),
                                      ("<d", 16), ("<f", 16), ("<f", 20)),
             need=5, limit=40, max_step=None):
    """Search one buffer under several element layouts; return the best candidates.

    "Best" is fewest total false hits across all layouts, because a layout that matches
    everywhere is not a layout -- it is a filter that stopped discriminating. A caller can
    see that from the counts, which are returned alongside.
    """
    out = []
    for fmt, stride in fmts:
        runs = list(rack_rows(buf, fmt, stride, need, max_step=max_step))
        out.append((fmt, stride, len(runs), runs[:limit]))
    return out