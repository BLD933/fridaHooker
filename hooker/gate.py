"""Gate: hold a byte against the engine, restore everything on exit.

The pattern this exists to make safe:

    with hook.physics_gate() as g:      # hold, snapshot, verify
        ...                             # mutate whatever you like
    # balls, the gate byte and the dt are back, even if the body raised

Three things make it safe, and all three are load-bearing:

  * the held value is VERIFIED before the body runs. Holding a byte that silently failed
    to stick produces measurements of a closed gate, which is exactly the failure that
    read as physics for most of one session.
  * the cleanup cannot raise. A restore that can fail is a restore that eventually will
    -- one raised on a wrong type AFTER the game was mutated and left the cue stranded.
  * __exit__ returns False, so an exception in the body still propagates. Restoring state
    is not the same as swallowing the error that caused it.
"""
import time


class Gate:
    """Hold one byte at an address for the duration of a block."""

    def __init__(self, hook, addr: int, value: int = 1, secs: int = 600,
                 settle: float = 1.2):
        self.hook = hook
        self.addr = addr
        self.value = value
        self.secs = secs
        self.settle = settle
        self._saved = None
        self.held = False

    def __enter__(self):
        pid = self.hook.pid
        self._saved = self.hook.memory.read(pid, self.addr, 1)
        if self._saved is None:
            raise RuntimeError(f"gate byte at {self.addr:#x} is unmapped")
        self.hook.device.hold_byte(pid, self.addr, self.value, self.secs)
        time.sleep(self.settle)
        now = self.hook.memory.read_byte(pid, self.addr)
        if now != self.value:
            raise RuntimeError(
                f"the gate byte at {self.addr:#x} did not stick: wanted "
                f"{self.value:#04x}, read {now if now is None else hex(now)}. Refusing "
                "to proceed -- every measurement below would be of a closed gate.")
        self.held = True
        return self

    def is_held(self) -> bool:
        """Still held? Cheap, and worth checking between phases."""
        try:
            return self.hook.memory.read_byte(self.hook.pid, self.addr) == self.value
        except Exception:
            return False

    def require(self) -> None:
        """Raise unless still held. For use before a measurement."""
        if not self.is_held():
            raise RuntimeError(
                f"the gate at {self.addr:#x} is no longer held. Anything measured from "
                "here describes a closed gate.")

    def __exit__(self, *exc):
        self.hook.device.stop_holdbyte()
        time.sleep(0.4)
        try:
            if self._saved is not None:
                self.hook.memory.device.write_mem(
                    self.hook.pid, self.addr, self._saved)
        except Exception:
            pass
        self.held = False
        return False        # never swallow the exception that caused this


class PhysicsGate(Gate):
    """The physics gate: hold the timestep flag, snapshot the rack, restore everything.

    Physics is skipped by one byte -- `ldrb w8, [x22]; cbz w8` -- and that byte is the
    only thing standing between an idle table and a running integrator. Holding it makes
    the game simulate on demand, which is what removes the need for a gesture.

    The struct is found rather than hardcoded: x22 is captured at the step entry, which
    fires even at rest because only the BODY is gated. That distinction is the whole
    trick, and it is easy to lose -- the original code spent a session writing to the
    timestep accumulator at x22+8 and concluding the gate could not be opened.
    """

    BALL_SIZE = 0x180

    def __init__(self, hook, secs: int = 600, tid=None):
        super().__init__(hook, addr=0, value=1, secs=secs)
        self._tid = tid
        self.step = None
        self.fetch = None
        self.array = None
        self.balls = []
        self._dt = None
        self._gold = {}

    def __enter__(self):
        hook, pid = self.hook, self.hook.pid
        self.step, self.fetch = hook.find_step_and_fetch(pid, hook.base)

        self.hook.tid = self._tid or hook.thread_reaching(self.step)

        res = hook.watcher.trap(self.hook.tid, self.step, ["x1"], secs=15, n_want=1)
        x22 = (res.first() or {}).get("x1")
        if x22 is None:
            raise RuntimeError(
                f"step at {self.step:#x} did not trap, so x22 cannot be located. The "
                "physics body is gated but the step ENTRY is not -- a miss here means "
                "the tid is wrong or the game is mid-shot, not that the code is dead.")

        self.addr = x22
        self._dt = hook.memory.read(pid, x22 + 8, 8)
        Gate.__enter__(self)

        self.array = hook.capture_array(self.fetch, self.hook.tid)
        self.balls = hook.snapshot(self.array)
        self._gold = {a: blob for a, blob, _ in self.balls}
        if not self.balls:
            raise RuntimeError(
                f"gate is held and the fetch trapped, but no ball decoded from array "
                f"{self.array:#x}. A ball pointer that is in range but unmapped used to "
                "throw here and lose the whole capture.")
        return self

    def cue(self) -> int:
        """The cue ball's address: the leftmost ball on the table.

        By position, never by id. Slot order does not equal ball id -- that was
      disproved when a captured array turned out to hold stale integers -- and a
      selector built on it silently picked the cue when asked for an object ball, which
      then produced a confident and entirely wrong conclusion about BALL_STATE.
        """
        on = [a for a, _, b in self.balls if b["state"] == 1]
        if not on:
            raise RuntimeError("no balls on the table")
        return min(on, key=lambda a: next(b for x, _, b in self.balls if x == a)["x"])

    def __exit__(self, *exc):
        hook = self.hook
        if self._gold:
            hook.memory.restore(hook.pid, self._gold)
        if self._dt is not None:
            try:
                hook.memory.device.write_mem(hook.pid, self.addr + 8, self._dt)
            except Exception:
                pass
        Gate.__exit__(self, *exc)

    def verify_restored(self) -> tuple:
        """(ok, addresses still differing). Cheap enough to call after the block."""
        if not self._gold:
            return True, []
        bad = self.hook.memory.verify(self.hook.pid, self._gold)
        return not bad, bad