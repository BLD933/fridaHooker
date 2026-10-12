#!/usr/bin/env python3
"""memread — read bytes out of a live process, correctly.

Reading /proc/<pid>/mem over `adb shell` is easy to get subtly wrong, and the
wrongness is silent: you get plausible-looking bytes from the wrong address and
conclude the binary "drifted". Two mistakes cost time here and this script exists
to make both impossible.

  * `dd bs=1 skip=N count=1` is correct but the shell mangles binary output.
    Everything here pipes through `base64` so the bytes survive the transport.
  * `dd bs=N skip=A/N count=1` is WRONG when A is not a multiple of N: dd's
    skip is in blocks, so it lands on A - (A % N) and the dump is silently
    offset. Always use a block size that divides the address, or `iflag=skip_bytes`
    with a matching block size.

usage:
  memread.py <pid> <addr_hex> <n_bytes> [base_hex]
  memread.py <pid> <addr_hex> <n_bytes> --dumpfile out.bin

Every read asserts that exactly n_bytes came back; a short read is an error, not
something to pad over.
"""
import base64
import subprocess
import sys


def read(pid, addr, n, block=None):
    """Read n bytes at addr. Returns exactly n bytes or raises."""
    if block is None:
        # Pick a block size that divides the address so dd's block-index skip is
        # exact. 1 always works but is slow for large n; 4096 is fast when the
        # address happens to be page aligned.
        block = 4096 if addr % 4096 == 0 else (256 if addr % 256 == 0 else 4)
    if addr % block:
        block = 4 if addr % 4 == 0 else 1
    assert addr % block == 0, "block %d does not divide %#x" % (block, addr)

    cmd = ("dd if=/proc/%s/mem bs=%d skip=%d count=1 iflag=fullblock 2>/dev/null | base64 -w0"
           % (pid, block, addr // block))
    out = subprocess.run(["adb", "shell", "su", "-c", cmd],
                         capture_output=True).stdout.strip()
    if not out:
        raise RuntimeError("no output reading %#x (%d bytes)" % (addr, n))
    try:
        data = base64.b64decode(out)
    except Exception as e:
        raise RuntimeError("bad base64 at %#x: %s" % (addr, e))
    if len(data) != n:
        raise RuntimeError("short read at %#x: wanted %d, got %d"
                           % (addr, n, len(data)))
    return data


def dump(pid, addr, n, path=None):
    """Read n bytes, optionally to a file, printing a hex summary."""
    data = read(pid, addr, n)
    if path:
        with open(path, "wb") as f:
            f.write(data)
    return data


if __name__ == "__main__":
    pid = sys.argv[1]
    addr = int(sys.argv[2], 16)
    n = int(sys.argv[3])
    if len(sys.argv) > 4 and sys.argv[4] == "--dumpfile":
        dump(pid, addr, n, sys.argv[5])
        print("wrote %d bytes to %s" % (n, sys.argv[5]))
    else:
        print(read(pid, addr, n).hex())