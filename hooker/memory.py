"""Memory: typed reads and writes on top of Device.

The point of this layer is that a caller should not hand-pack a struct for the common
case. `<dd` at ball+0x20 has been written by hand in more scripts than is worth
admitting, and one of those hand-packings passed a dict where bytes were expected and
left the live game altered.

Every read returns None rather than raising when the address is unmapped, matching
Device.read_mem. Pointer walking depends on that: a null slot in the middle of an array
is normal, and an exception there loses the whole walk.
"""
import struct

from .device import Device

# Plausible heap range on this device. Used to tell "a null terminator" from "a pointer
# that happens to be small", which matters when walking pointer arrays.
MIN_POS = 0x7000000000
MAX_POS = 0x8000000000


class Memory:
    def __init__(self, device: Device):
        self.device = device
        # When set, every method below may be called without an explicit pid. A Memory
        # bound to a live target stops threading `pid` through every line of a script,
        # which is pure friction -- but it is bound, so `bind()` makes the target explicit
        # once instead of implicit everywhere.
        self.pid = None

    def bind(self, pid) -> "Memory":
        """Bind to a target process, so calls need no pid argument."""
        self.pid = str(pid)
        return self

    def _pid(self, pid):
        p = self.pid if pid is None else pid
        if p is None:
            raise RuntimeError(
                "no target process: call hook.memory.bind(hook.pid), or pass pid= "
                "explicitly to this call.")
        return p

    # ------------------------------------------------------------------ read

    def read(self, pid, addr: int, n: int) -> bytes | None:
        return self.device.read_mem(self._pid(pid), addr, n)

    def read_int32(self, pid, addr: int) -> int | None:
        b = self.read(pid, addr, 4)
        return struct.unpack("<i", b)[0] if b else None

    def read_uint32(self, pid, addr: int) -> int | None:
        b = self.read(pid, addr, 4)
        return struct.unpack("<I", b)[0] if b else None

    def read_int64(self, pid, addr: int) -> int | None:
        b = self.read(pid, addr, 8)
        return struct.unpack("<q", b)[0] if b else None

    def read_float64(self, pid, addr: int) -> float | None:
        b = self.read(pid, addr, 8)
        return struct.unpack("<d", b)[0] if b else None

    def read_ptr(self, pid, addr: int) -> int | None:
        """Read a pointer. None if unmapped OR not a plausible heap pointer.

        Both failures return None on purpose. The caller walking an array wants a single
        "stop here" value, and distinguishing them costs a round trip to learn nothing
        useful.
        """
        b = self.read(pid, addr, 8)
        if not b:
            return None
        v = struct.unpack("<Q", b)[0]
        return v if MIN_POS <= v <= MAX_POS else None

    def read_struct(self, pid, addr: int, fmt: str) -> tuple | None:
        """Read a struct with a `struct` format string, e.g. '<dd' for two doubles."""
        n = struct.calcsize(fmt)
        b = self.read(pid, addr, n)
        return struct.unpack(fmt, b) if b else None

    # ----------------------------------------------------------------- write

    def write_int32(self, pid, addr: int, val: int) -> None:
        self.device.write_mem(self._pid(pid), addr, struct.pack("<i", val))

    def write_uint32(self, pid, addr: int, val: int) -> None:
        self.device.write_mem(self._pid(pid), addr, struct.pack("<I", val))

    def write_int64(self, pid, addr: int, val: int) -> None:
        self.device.write_mem(self._pid(pid), addr, struct.pack("<q", val))

    def write_float64(self, pid, addr: int, val: float) -> None:
        self.device.write_mem(self._pid(pid), addr, struct.pack("<d", val))

    def write_struct(self, pid, addr: int, fmt: str, *vals) -> None:
        self.device.write_mem(self._pid(pid), addr, struct.pack(fmt, *vals))

    def write_byte(self, pid, addr: int, val: int) -> None:
        self.device.write_mem(self._pid(pid), addr, bytes([val & 0xFF]))

    def read_byte(self, pid, addr: int) -> int | None:
        b = self.read(pid, addr, 1)
        return b[0] if b else None

    # ------------------------------------------------------------- composites

    def read_pair(self, pid, addr: int) -> tuple | None:
        """Two adjacent doubles, the shape of every position/velocity pair here."""
        return self.read_struct(pid, addr, "<dd")

    def write_pair(self, pid, addr: int, a: float, b: float) -> None:
        self.write_struct(pid, addr, "<dd", a, b)

    def read_pointer_array(self, pid, array: int, limit: int = 64) -> list:
        """Walk an array of 8-byte pointers until one leaves the heap or `limit` is hit.

        The array is 8 bytes per slot. Reading BALL_SIZE bytes and unpacking every qword
        instead -- which is what an early version did -- walks 48 slots to find 16 balls
        and discards the rest only because they fail the caller's validator, so the count
        became a side effect of the filter rather than a known fact.
        """
        out = []
        for i in range(limit):
            p = self.read_ptr(pid, array + i * 8)
            if p is None:
                break
            out.append(p)
        return out

    def save(self, pid, addrs, size: int) -> dict:
        """Snapshot raw bytes at each address, for restore."""
        gold = {}
        for a in addrs:
            b = self.read(pid, a, size)
            if b is not None:
                gold[a] = b
        return gold

    def restore(self, pid, gold: dict) -> int:
        """Write saved bytes back. Never raises -- cleanup that can fail is cleanup that
        will. Returns how many were restored."""
        n = 0
        for a, blob in gold.items():
            try:
                self.device.write_mem(self._pid(pid), a, blob)
                n += 1
            except Exception:
                pass
        return n

    def verify(self, pid, gold: dict) -> list:
        """Addresses whose current bytes differ from what was saved."""
        bad = []
        for a, blob in gold.items():
            if self.read(pid, a, len(blob)) != blob:
                bad.append(a)
        return bad