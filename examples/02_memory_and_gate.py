"""Example 2: `Memory` and `Gate` -- typed reads, and holding a byte.

    python3 examples/02_memory_and_gate.py

Memory is the typed layer over `/proc/<pid>/mem`. Two of its methods exist to prevent a
specific, silent failure:

`save()` refuses to return a snapshot missing an address. A partial snapshot would
restore silently and report success -- the worst combination. `save_partial()` is there
when a partial snapshot is what you actually want.

`read_pointer_array()` stops at the first null and returns what it read. The alternative
is walking into the heap.

Gate holds a byte. It VERIFIES ITS OWN HOLD ON ENTRY, because a holder that silently
failed produces measurements of a closed gate -- which is exactly the confusion this
package exists to prevent. `__exit__` cannot raise, so the mutation is always undone.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hooker import Device, Hook, Memory
from hooker.targets.eightballpool import (BALL_POS, BALL_SIZE, BALL_STATE, PKG,
                                         STATE_ONTABLE, PhysicsGate)


def main():
    dev = Device()
    hook = Hook(PKG, serial=dev._adb[1] if len(dev._adb) > 1 else None)
    pid = hook.pid
    print(f"pid={pid} base={hook.base:#x}")

    # --- bind ---------------------------------------------------------------------
    # `bind()` takes the pointer range from /proc/<pid>/maps. Without it the range is a
    # hardcoded default, and on a launch whose heap sits outside it, a pointer walk
    # returns ZERO elements with no error -- the first pointer read as a null slot and
    # the walk stopped.
    #
    # With SocketTransport, Memory reads bypass the 3-step `rm` -> `procread` -> `adb pull`
    # round trip and stream raw bytes via pread64 in ~1ms directly from hookerd.
    mem = Memory(dev).bind(pid)
    print(f"memory bound to pid {pid} (transport: {type(dev.transport).__name__})")

    # --- the general Gate ------------------------------------------------------------
    # `hook.gate(addr, value)` is the general one: it holds a byte you name. It verifies
    # its own hold on ENTRY, because a holder that silently failed produces measurements
    # of a closed gate.
    with hook.gate(hook.base + 0x3A94F50, 1) as g:
        print(f"gate at {g.addr:#x} held: {g.is_held()}")
        g.require()      # cheap re-check; raises unless still held

    # --- the target-specific PhysicsGate ----------------------------------------------
    # This one knows the game's struct: it finds the gate byte, locates the ball array,
    # and captures every ball. `g.balls` is [(addr, blob, parsed), ...].
    with PhysicsGate(hook) as g:
        print(f"\nPhysicsGate: {len(g.balls)} balls, gate at {g.addr:#x}")
        if not g.balls:
            print("no balls captured -- the array address was not found")
            return
        addr = g.balls[0][0]
        print(f"first ball at {addr:#x}")

        hw = mem.read_float64(addr + 0x10)
        x = mem.read_float64(addr + BALL_POS)
        y = mem.read_float64(addr + BALL_POS + 8)
        st = mem.read_int32(addr + BALL_STATE)
        print(f"  halfwidth = {hw}   (136.0 means this really is a ball)")
        print(f"  position  = ({x}, {y})")
        print(f"  state     = {st}   ({STATE_ONTABLE} = on table)")

        # --- save and restore ---------------------------------------------------------
        # save() REFUSES to return a snapshot missing an address. A partial snapshot
        # would restore silently and report success.
        addrs = [a for a, _, _ in g.balls]
        if addrs:
            gold = mem.save(addrs, size=BALL_SIZE)
            print(f"\nsaved {len(gold)} balls, {BALL_SIZE} bytes each")

            # Change one, then put it back.
            mem.write_float64(addr + BALL_POS, 999.0)
            print(f"  wrote 999.0 -> readback {mem.read_float64(addr + BALL_POS)}")

            n = mem.restore(gold)
            print(f"  restored {n} balls -> {mem.read_float64(addr + BALL_POS)}")

            still = mem.verify(gold)
            print(f"  verify() says {len(still)} addresses still differ "
                  f"({'clean' if not still else still})")


if __name__ == "__main__":
    main()
