"""Gate: hold a byte against a running process, restore everything on exit.

General. It knows nothing about what the byte means -- only that the target will reset it
if left alone, and that a mutation must be undone afterwards.

The pattern this exists to make safe:

    with hook.gate(addr, 1) as g:      # hold, verify
        ...                            # mutate whatever you like
    # the byte is back, even if the body raised

Three things make it safe, and all three are load-bearing:

  * the held value is VERIFIED before the body runs. Holding a byte that silently failed
    to stick produces measurements of a closed gate, which is exactly the failure that
    read as physics for most of one session.
  * the cleanup cannot raise. A restore that can fail is a restore that eventually will
    -- one raised on a wrong type AFTER the target was mutated.
  * __exit__ returns False, so an exception in the body still propagates. Restoring state
    is not the same as swallowing the error that caused it.
"""
import time


class Gate:
    """Hold one byte at an address for the duration of a block.

    Needs a device-side writer that can outrun the target. A forked write-per-call helper
    loses the race against a ~700 Hz engine; a tight in-process pwrite loop at ~460k/s
    wins it. The API supplies that as holdbyte; the caller deploys it.
    """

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
        self._saved = self.hook.memory.read(self.addr, 1)
        if self._saved is None:
            raise RuntimeError(f"gate byte at {self.addr:#x} is unmapped")
        self.hook.device.hold_byte(pid, self.addr, self.value, self.secs)
        try:
            time.sleep(self.settle)
            now = self.hook.memory.read_byte(self.addr)
            if now != self.value:
                raise RuntimeError(
                    f"the gate byte at {self.addr:#x} did not stick: wanted "
                    f"{self.value:#04x}, read {now if now is None else hex(now)}. "
                    "Refusing to proceed -- every measurement below would be of a "
                    "closed gate.")
        except BaseException:
            # __exit__ IS NOT CALLED WHEN __enter__ RAISES. Python's protocol only calls
            # it if __enter__ returned successfully. So without this, a gate that failed
            # to stick -- the exact case the raise above exists to catch -- would leave
            # the holder rewriting the target's memory at ~460k writes/s until its own
            # SIGALRM fires (secs, default 600), with the original byte never restored.
            # And the UI-thread watchdog kills the game when it is frozen for more than
            # ~3.5 s.
            self._release()
            raise
        self.held = True
        return self

    def _release(self):
        """Stop the holder and put the byte back. Used by __exit__ and by __enter__'s
        failure path, because __exit__ does not run when __enter__ raises."""
        self.hook.device.stop_holdbyte()
        time.sleep(0.4)
        try:
            if self._saved is not None:
                self.hook.memory.device.write_mem(self.hook.pid, self.addr, self._saved)
        except Exception:
            # CORRECT, and the counterpart to the one removed from is_held(): a restore
            # that raises is a restore that gets interrupted, and interrupting it is how
            # a live game is left holding a byte it did not ask for.
            pass
        self.held = False

    def is_held(self) -> bool:
        """Still held? Cheap, and worth checking between phases.

        NO `except Exception: return False`. That branch made a CRASH and a DROPPED GATE
        the same answer, and this method's job is to be the check that tells them apart.
        A read that fails raises; the caller sees why. A read that succeeds and finds the
        old value back says the gate dropped, which is a completely different problem
        with a completely different fix.

        The one exception swallowed is a read of an UNMAPPED address, because
        Memory.read_byte returns None for that and `None == self.value` is already False
        -- so it needs no branch and cannot be mistaken for a measurement.
        """
        return self.hook.memory.read_byte(self.addr) == self.value

    def require(self) -> None:
        """Raise unless still held. For use before a measurement.

        A gate is a signal, not a constant: the holder is bounded and can be killed, and
        a silent gate produces results that describe a closed gate while looking fine.
        """
        if not self.is_held():
            raise RuntimeError(
                f"the gate at {self.addr:#x} is no longer held. Anything measured from "
                "here describes a closed gate.")

    def __exit__(self, *exc):
        # The same work as Gate._release(), which is also what __enter__'s failure path
        # calls -- because __exit__ is NOT called when __enter__ raises, and a gate that
        # failed to stick must not leave a holder running.
        #
        # The restore is allowed to fail silently, and that is the counterpart to the
        # one removed from is_held(): a restore that raises is a restore that gets
        # interrupted, and interrupting it is how a live game is left holding a byte it
        # did not ask for. The gate is the last thing standing between a failed
        # experiment and a mutated target, so this path may fail silently and nowhere
        # else may.
        #
        # The asymmetry is the point: is_held() exists to answer a question and a wrong
        # answer there misleads; __exit__ exists to put the world back and a raised
        # error there prevents that. Same exception, opposite requirement.
        self._release()
        return False        # never swallow the exception that caused this