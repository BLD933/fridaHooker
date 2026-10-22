"""Example 1: `Device` -- the adb/su layer, and the rules it enforces.

    python3 examples/01_device_basics.py

Device is the bottom of the stack: everything else talks to a phone through it. It is
worth knowing on its own because three of its methods exist to REFUSE, not to fetch.

THE THREE REFUSALS
------------------
`read_mem` returns None for an unmapped address rather than raising. That is not
leniency -- it is because a caller walking a pointer array needs "unmapped" as a value.

`is_mapped` RAISES when it cannot read the maps at all. A False from it is a claim about
an address space that was actually read; "the process is gone" is a different fact, and
`is_mapped_or_gone` exists for callers who genuinely want the two merged.

`require_tid` refuses a tgid. `perf_event_open`'s pid field wants a TID; a tgid is
accepted and records nothing -- zero traps, no error, indistinguishable from code that
never ran. On a single-threaded process the two are equal, so the mistake is invisible
until it isn't.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hooker import Device, SocketTransport, AdbTransport

PKG = "com.miniclip.eightballpool"


def main():
    # By default, Device uses transport_mode="auto": it attempts to connect to the
    # high-speed `hookerd` daemon over an abstract Unix socket (@hooker_sock). If the
    # daemon is unavailable, it falls back seamlessly to `AdbTransport`.
    dev = Device(transport_mode="auto")
    print(f"active transport: {type(dev.transport).__name__}")
    if isinstance(dev.transport, SocketTransport):
        print(f"  -> hookerd daemon connected on forwarded port {dev.transport.port}")
    else:
        print("  -> using legacy adb subprocess transport fallback")

    # --- shell -------------------------------------------------------------------
    # `sh` runs as ROOT: under SocketTransport, this executes through hookerd in
    # milliseconds without spawning new adb/su subprocesses. Under AdbTransport,
    # the root key is passed over stdin.
    print("uid as root:", dev.sh("id -u"))

    # --- the process -------------------------------------------------------------
    pid = dev.pid_of(PKG)
    if pid is None:
        print(f"{PKG} is not running -- start it, or use a different package")
        return
    pid = int(pid)
    print(f"pid: {pid}")

    # `require_tid` refuses a tgid and SAYS SO. This is the check that keeps a silent
    # zero from being reported as a finding. The PID IS the tgid, so it is refused:
    try:
        dev.require_tid(pid)
        print("(this process has one thread, so its pid is also its tid)")
    except RuntimeError as e:
        print(f"the pid was refused, as it should be:\n  {e}")

    # A real tid comes from the task list.
    tasks = dev.tasks(pid)
    tid = dev.require_tid(tasks[0])
    print(f"\na valid tid: {tid}  (from {len(tasks)} threads)")

    # --- threads -----------------------------------------------------------------
    print(f"\n{len(tasks)} threads")

    # --- addresses ----------------------------------------------------------------
    base = dev.engine_base(pid)
    print(f"engine base: {base:#x}")
    lo, hi = dev.text_range(pid)
    print(f"engine .text: {lo:#x} .. {hi:#x}")

    # --- reads -------------------------------------------------------------------
    b = dev.read_mem(pid, base, 16)
    print(f"\nfirst 16 bytes of the engine: {b.hex() if b else 'UNMAPPED'}")
    print(f"an unmapped address returns None, not an exception: "
          f"{dev.read_mem(pid, 0x1, 4)}")

    # --- mapping questions --------------------------------------------------------
    print(f"\nis_mapped(engine base, 'x'): {dev.is_mapped(pid, base, 'x')}")
    print(f"is_mapped_or_gone(0x1):        {dev.is_mapped_or_gone(pid, 0x1)}")
    near = dev.nearest_mapping(pid, base)
    print(f"nearest_mapping: {near}")

    # --- writes --------------------------------------------------------------------
    # `write_mem` refuses a dict at the call, before any device round trip. A dict here
    # means someone passed a parsed element where the bytes were wanted.
    try:
        dev.write_mem(pid, base, {"x": 1})
    except TypeError as e:
        print(f"\nwrite_mem refused a dict: {e}")

    # --- liveness -----------------------------------------------------------------
    print(f"\nalive_for({pid}): {dev.alive_for(pid)}")


if __name__ == "__main__":
    main()
