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
        time.sleep(self.settle)
        now = self.hook.memory.read_byte(self.addr)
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
            return self.hook.memory.read_byte(self.addr) == self.value
        except Exception:
            return False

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
        self.hook.device.stop_holdbyte()
        time.sleep(0.4)
        try:
            if self._saved is not None:
                self.hook.memory.device.write_mem(self.hook.pid, self.addr, self._saved)
        except Exception:
            pass
        self.held = False
        return False        # never swallow the exception that caused this