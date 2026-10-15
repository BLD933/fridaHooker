"""8 Ball Pool: the physics gate, and the ball helpers.

Everything game-specific lives here rather than in hooker/, which is otherwise general.
A PoolPredictor-style aiming layer, if one is ever built, belongs beside this.

    from hooker import Hook
    from hooker.targets.eightballpool import PhysicsGate

    hook = Hook("com.miniclip.eightballpool")
    with PhysicsGate(hook) as g:
        g.cue()          # the leftmost ball on the table
"""
import predict_shot as P

from ..gate import Gate

PKG = "com.miniclip.eightballpool"

# The ball struct, 0x180 bytes. halfwidth reads 136.0 for a real ball and nothing else
# in the heap does, which is what makes it usable as a validator.
BALL_SIZE = 0x180
BALL_HALFWIDTH = 0x10
BALL_POS = 0x20
BALL_VEL = 0x30
BALL_STATE = 0xA4   # validated: reads 1 on-table, 4 parked
# UNVERIFIED. Nothing measures this offset. A review noted it came from a method-record
# index rather than from disassembly, and that challenge is still open. It is marked
# here rather than deleted because it is the most likely place an index WOULD be, but
# nothing depends on it today -- cue() picks by position -- and a predictor must not
# lean on it until someone reads it across a rack and sees 0..N-1. See BALL in
# hooker/types.py for how to verify.
BALL_ID = 0xA8       # UNVERIFIED
STATE_ONTABLE = 1


class PhysicsGate(Gate):
    """Hold the physics gate, snapshot the rack, restore everything.

    Physics is skipped by one byte -- `ldrb w8, [x22]; cbz w8` -- and that byte is the
    only thing between an idle table and a running integrator. Holding it makes the game
    simulate on demand, which is what removes the need for a gesture.

    The byte is FOUND, not hardcoded: x22 is captured at the step entry, which fires even
    at rest because only the BODY is gated. That distinction is the whole trick and it is
    easy to lose -- an earlier version spent a session writing to the timestep
    accumulator at x22+8 and concluding the gate could not be opened at all.
    """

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
        hook = self.hook
        self.step, self.fetch = find_step_and_fetch(hook)

        self.hook.tid = self._tid or hook.thread_reaching(self.step)

        res = hook.watcher.trap(self.hook.tid, self.step, ["x1"], secs=15, n_want=1)
        x22 = (res.first() or {}).get("x1")
        if x22 is None:
            raise RuntimeError(
                f"step at {self.step:#x} did not trap, so x22 cannot be located. The "
                "physics body is gated but the step ENTRY is not -- a miss here means "
                "the tid is wrong or the game is mid-shot, not that the code is dead.")

        self.addr = x22
        self._dt = hook.memory.read(x22 + 8, 8)
        Gate.__enter__(self)

        self.array = self._capture_array()
        self.balls = P.snapshot(hook.pid, self.array)
        self._gold = {a: blob for a, blob, _ in self.balls}
        if not self.balls:
            raise RuntimeError(
                f"gate is held and the fetch trapped, but no ball decoded from array "
                f"{self.array:#x}. A ball pointer that is in range but unmapped used to "
                "throw here and lose the whole capture.")
        return self

    def _capture_array(self) -> int:
        """The ball-pointer array, from a trap at the fetch.

        x8 at the fetch is the array base and x27 is the slot index, which starts at 0 --
        so the array is 8 bytes per slot, not BALL_SIZE. Reading BALL_SIZE bytes and
        unpacking every qword walks 48 slots to find 16 balls and discards the rest only
        because they fail the validator, which makes the count a side effect of the
        filter rather than a known fact.
        """
        res = self.hook.watcher.trap(self.hook.tid, self.fetch, ["x8"],
                                     secs=15, n_want=1)
        arr = (res.first() or {}).get("x8")
        if not arr:
            raise RuntimeError(
                f"the fetch at {self.fetch:#x} trapped {res.traps} times but no x8 came "
                "back. If traps is 0 the body never ran -- is the gate held?")
        return arr

    def ball(self, addr: int) -> dict:
        """Parse one ball struct."""
        b = self.hook.memory.read(addr, BALL_SIZE)
        if b is None:
            raise RuntimeError(f"ball at {addr:#x} is unmapped")
        return P.parse_ball(b)

    def cue(self) -> int:
        """The cue ball's address: the leftmost ball on the table.

        By POSITION, never by id. Slot order does not equal ball id -- disproved when a
        captured array turned out to hold stale integers -- and a selector built on it
        silently picked the cue when asked for an object ball, which then produced a
        confident and entirely wrong conclusion about BALL_STATE.
        """
        on = [a for a, _, b in self.balls if b["state"] == STATE_ONTABLE]
        if not on:
            raise RuntimeError("no balls on the table")
        # Build the lookup once. Scanning self.balls per candidate made this O(n^2) for
        # no reason, and the naive form is easy to get subtly wrong.
        x = {a: b["x"] for a, _, b in self.balls}
        return min(on, key=lambda a: x[a])

    def objects(self) -> list:
        """Every on-table ball that is not the cue, in ARRAY order.

        NOT by `id`, and that is a correction rather than a style choice. `id` is the
        field at +0xA8, which nothing measures -- it came from a method-record index
        and a review challenged it, so it is named `ball_id?` in the struct precisely
        because it is unverified. Sorting by an unverified field means a wrong ball
        order, which propagates into every shot predicted from it, and nothing in the
        result would look wrong.

        Array order is what the engine itself walks, so it is at least the engine's
        order. If `ball_id?` is ever verified -- read across a rack and seen to run
        0..N-1 -- sorting by it becomes defensible, and that change should be made with
        the measurement in hand rather than in advance of it.
        """
        cue = self.cue()
        return [b for a, _, b in self.balls
                if b["state"] == STATE_ONTABLE and a != cue]

    def __exit__(self, *exc):
        # Stop the holder FIRST. Restoring 16 balls is 16 adb round-trips -- several
        # seconds -- and every one of them runs with the gate still held, so the engine
        # is simulating a table that is half-restored underneath it. Dropping the gate
        # closes that window; balls are inert data when nothing is simulating.
        #
        # The flip side, and the reason the flag byte goes back LAST: restoring it while
        # a holder is still alive just gets overwritten by the next write.
        self.hook.device.stop_holdbyte()
        try:
            if self._gold:
                self.hook.memory.restore(self._gold)
            if self._dt is not None:
                self.hook.memory.device.write_mem(
                    self.hook.pid, self.addr + 8, self._dt)
        except Exception:
            pass
        Gate.__exit__(self, *exc)

    def verify_restored(self) -> tuple:
        """(ok, addresses still differing). Cheap enough to call after the block."""
        if not self._gold:
            return True, []
        bad = self.hook.memory.verify(self._gold)
        return not bad, bad


def find_step_and_fetch(hook):
    """The physics step and its ball-array fetch, for this game."""
    return P.find_step_and_fetch(hook.pid, hook.base)


def snapshot(hook, array: int):
    """Decode every ball out of the pointer array."""
    return P.snapshot(hook.pid, array)


def inject(hook, ball_addr: int, vx: float, vy: float) -> None:
    """Write a velocity into a ball struct."""
    import struct as _struct
    hook.memory.device.write_mem(hook.pid, ball_addr + BALL_VEL,
                                _struct.pack("<dd", vx, vy))