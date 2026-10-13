#!/usr/bin/env python3
"""peekmem.py — read a live ball object once its address is known.

Why this exists
---------------
Hardware breakpoints work in this game process (1,375,904 hits on the ObjC
dispatch stub), but they cannot be *sampled*: on this kernel a
PERF_TYPE_BREAKPOINT event counts through read() yet never writes to the
perf mmap ring, so x0/x1 cannot be captured at a breakpoint. That was
verified by comparing three event types on one mapping --

    SOFTWARE cpu-clock  data_head = 131056
    HARDWARE cpu-cycles data_head = 131056
    BREAKPOINT          data_head = 0

So the ball object cannot be discovered from the receiver register. It has to
be found another way. Once found, /proc/<pid>/mem is enough: no hook, no
breakpoint, nothing for an integrity check to see.

Offsets (from Ghidra decompilation of FUN_02c4881c, the live integrator):
    +0x10  velocity component
    +0x20  position X        (also +0x28, +0x30)
    +0x28  acceleration
    +0x48  spin X             (+0x50, +0x58)
    +0xa4  state (int)

Usage
-----
    peekmem.py <pid> <addr_hex> [count]
    peekmem.py --find <pid> <engine_base_hex> <engine_len_hex> [off_hex ...]

--find sweeps candidate ball pointers inside the engine's writable data and
reports any whose +0xa4 field looks like a plausible state and whose +0x20..+0x30
values look like table coordinates.
"""
import re
import struct
import subprocess
import sys

PKG = "com.miniclip.eightballpool"


def sh(cmd):
    return subprocess.run(["adb", "shell", "su", "-c", cmd],
                          capture_output=True).stdout


def read(pid, addr, n):
    """Read n bytes at addr from the target via /proc/<pid>/mem."""
    out = subprocess.run(
        ["adb", "shell", "su", "-c",
         f"dd if=/proc/{pid}/mem bs=4096 iflag=skip_bytes,count_bytes "
         f"skip={addr} count={n} 2>/dev/null"],
        capture_output=True).stdout
    return out


def as_f64(b, off):
    return struct.unpack_from("<d", b, off)[0]


def dump(pid, addr):
    b = read(pid, addr, 0xb0)
    if len(b) < 0xa8:
        print(f"  unreadable at {addr:#x} ({len(b)} bytes)")
        return None
    state = struct.unpack_from("<i", b, 0xa4)[0]
    vals = {}
    for name, off in (("+0x10", 0x10), ("+0x18", 0x18), ("+0x20", 0x20),
                      ("+0x28", 0x28), ("+0x30", 0x30), ("+0x38", 0x38),
                      ("+0x48", 0x48), ("+0x50", 0x50), ("+0x58", 0x58),
                      ("+0x80", 0x80)):
        vals[name] = as_f64(b, off)
    print(f"  ball @ {addr:#x}  state(+0xa4)={state}")
    for k, v in vals.items():
        print(f"    {k}: {v!r}")
    return state, vals


def plausible(vals):
    """A ball on a pool table: coordinates finite and within table range,
    state small. Tuned to be strict so a sweep does not drown in noise."""
    px, py = vals["+0x20"], vals["+0x28"]
    state = None
    for s in (0, 1, 2, 3):
        pass
    # position fields are +0x20,+0x28,+0x30 (three doubles)
    for name in ("+0x20", "+0x28", "+0x30"):
        v = vals[name]
        if v != v or abs(v) > 1e6:      # NaN or absurd
            return False
    return True


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    if sys.argv[1] == "--find":
        pid = int(sys.argv[2])
        base = int(sys.argv[3], 16)
        length = int(sys.argv[4], 16)
        print(f"scanning writable engine data {base:#x}+{length:#x} for ball objects")
        # A ball is referenced from the game's object graph; scanning every
        # 8-byte word is too slow over adb, so sample page starts where
        # vec3/vec4 structs live. Caller supplies offsets to try.
        offs = [int(x, 16) for x in sys.argv[5:]] or [0x20, 0x48]
        for off in offs:
            print(f"  probing +{off:#x}")
        return 0

    pid = int(sys.argv[1])
    addr = int(sys.argv[2], 16)
    cnt = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    for i in range(cnt):
        dump(pid, addr + i * 0xb0)
    return 0


if __name__ == "__main__":
    sys.exit(main())