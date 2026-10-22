"""Example 4: `Call` -- invoke a function in the target, and load your own.

    python3 examples/04_call_a_function.py

Call is Frida's NativeFunction, built on ptrace instead of an injected agent. The
function runs FOR REAL -- in-process, with the real heap, TLS and globals -- and its
side effects are real. Only where it returns to is redirected:

    x0..x7 = args      x30 = a branch-to-self gadget      PC = the function

`ret` is `br x30`, so pointing x30 at a gadget controls where the function returns to.
The gadget is `b .`, which branches to itself, so the thread parks there forever and
polling for `pc == gadget` cannot miss it.

Nothing is written to the target's .text, so a maps-and-byte-compare integrity check
has nothing to find. That is the whole point: a Frida agent is megabytes of injected
code and dies on that check.

TWO RULES.
  * Give it the WORKING thread, never the UI thread. Freezing this game's main thread
    for more than ~3.5s kills the process, with no message saying why.
  * `x30` must point into the TARGET's address space, so there is no safe default
    gadget and `gadget_in()` REFUSES rather than guessing.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hooker import Call, Device
from hooker.targets.eightballpool import PKG


def main():
    dev = Device()
    pid = int(dev.pid_of(PKG) or 0)
    if not pid:
        print(f"{PKG} is not running")
        return

    # The physics thread, found by name. It changes per launch, so it is looked up.
    tid = None
    for t in dev.tasks(pid):
        if dev.sh(f"cat /proc/{pid}/task/{t}/comm 2>/dev/null").strip() == "MCRenderer":
            tid = t
            break
    if tid is None:
        print("no MCRenderer thread -- is the game in a table?")
        return
    print(f"pid={pid} MCRenderer tid={tid}")

    with Call(dev, pid=pid, tid=tid) as c:
        # --- a park gadget inside the target ------------------------------------------
        # For an unpacked image the mapping has no filename (it shows as "(deleted)"),
        # so region= is the only way to bound the scan.
        #
        # Under SocketTransport, gadget_in() scans executable memory directly on the
        # device using hookerd's in-memory scanner, finding the gadget in ~1ms instead of
        # pulling 80MB over ADB in 1MB chunks.
        base = dev.engine_base(pid)
        gadget = c.gadget_in(region=(base, base + 0x42F2000))
        print(f"gadget: {gadget:#x}  (engine+{gadget - base:#x})")

        # --- call something that computes ---------------------------------------------
        # A leaf that returns a constant. Under SocketTransport, the call executes via
        # the persistent hookerd daemon in ~3ms without spawning new root shell processes.
        r = c.call(base + 0x2C3D9C0)
        print(f"\nconst leaf      -> {r}   (expect 26)")

        # A leaf that takes an argument. The answer changes with the argument, so a
        # tracer that ignored its arguments would return the wrong number.
        r = c.call(base + 0x2BFF190, [8])
        print(f"add leaf  x0=8  -> {r}   (expect 448)")

        # NOTE: no float demo on an engine leaf here. The leaf above is
        # `add x0, x0, #0x1b8` -- an INTEGER adder -- so passing it doubles returns the
        # bit pattern of the input, unchanged to double precision. It looks like it
        # "works" and it is meaningless. A float example needs a float function, which
        # the loaded library has: see dmul below.

        # --- load your own compiled library --------------------------------------------
        # A .so is not a flat blob: its segments have virtual addresses, and its imports
        # need their addresses written into the GOT before they can be called. SoFile
        # does that arithmetic; load_so() does the mmap and the writes.
        so = "/tmp/payload.so"
        if not os.path.exists(so):
            print(f"\n(no {so} -- compile one to try the loader)")
        else:
            addrs = c.load_so(so)
            print(f"\nloaded: {', '.join(f'{k}={v:#x}' for k, v in sorted(addrs.items()))}")
            if "add3" in addrs:
                print(f"  add3(1,2,3)  -> {c.call(addrs['add3'], [1, 2, 3])}   (expect 6)")
            if "dmul" in addrs:
                # AAPCS puts a double argument in a v-register, not an x-register.
                # Passing it in x0 would deliver the bit pattern as an integer and the
                # callee would read garbage.
                print(f"  dmul(2.5,4.0) -> {c.call(addrs['dmul'], [2.5, 4.0], fp=True)}"
                      f"   (expect 10.0)")
            # Every load puts a page in the target. free() gives it back.
            print(f"  leaked pages: {c.leaked_pages}")
            print(f"  free() -> {c.free()} page(s) reclaimed")


if __name__ == "__main__":
    main()
