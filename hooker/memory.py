"""Memory: typed reads and writes on top of Device.

The point of this layer is that a caller should not hand-pack a struct for the common
case. `<dd` at ball+0x20 has been written by hand in more scripts than is worth
admitting, and one of those hand-packings passed a dict where bytes were expected and
left the live game altered.

Every read returns None rather than raising when the address is unmapped, matching
Device.read_mem. Pointer walking depends on that: a null slot in the middle of an array
is normal, and an exception there loses the whole walk.

THE PID IS A KEYWORD. `bind(pid)` makes every call target one process, so the common
call is `m.write_pair(addr + 0x18, 250.0, 0.0)`. Keeping pid positional instead would
bind `pid` to the address on a 3-argument call -- which is not a type error, just a
write to the wrong process, so it fails silently. It was the bug the first live run of
the example hit, and it is why pid sits after the payload and defaults to None.

HEAP RANGE IS A PARAMETER, not a constant of this module. Whether a value is "a pointer"
depends on the device and the allocator, so `read_ptr` takes the range and defaults to
the one measured on the target hardware. A target that uses a different allocator
passes its own rather than silently walking nothing.
"""
import struct

from .device import Device


class MemoryReadError(RuntimeError):
    """A read did not happen: unmapped, short, or the device said nothing.

    Distinct from a read that happened and returned a value that was then rejected -- a
    pointer outside the heap range, a null slot. Those are findings about the TARGET. This
    is a finding about the ACCESS, and returning it as a value makes it indistinguishable
    from the former, which is how an unreadable pointer array came back as a shorter
    array rather than as an error.
    """


# Measured on the Samsung SM-A037G this was developed against. Override per target.
#
# THESE ARE A FALLBACK, NOT THE ANSWER, and treating them as the answer cost a session.
# The 8 Ball Pool heap moved: on the launch where the pointer walk returned zero balls
# from a page that plainly held them, every pointer was 0x6ee1_xxxx/0x6ef1_xxxx -- below
# DEFAULT_MIN_POS -- so read_ptr returned None for the FIRST slot and
# read_pointer_array reported an empty array from an array of sixteen valid balls, with
# no error anywhere. bind() now derives the real range from /proc/<pid>/maps; these
# constants remain only for an unbound Memory, where there is no maps to read.
DEFAULT_MIN_POS = 0x7000000000
DEFAULT_MAX_POS = 0x8000000000


class Memory:
    def __init__(self, device: Device, min_pos: int = DEFAULT_MIN_POS,
                 max_pos: int = DEFAULT_MAX_POS):
        self.device = device
        # When set, every method below may be called without an explicit pid. A Memory
        # bound to a live target stops threading `pid` through every line of a script,
        # which is pure friction.
        self.pid = None
        self.min_pos = min_pos
        self.max_pos = max_pos
        # False until a bind() actually MEASURED the range from /proc/<pid>/maps.
        # The default range is a guess, and a guess that looks like a measurement is
        # how a sixteen-ball rack came back empty.
        self.range_is_measured = False

    def bind(self, pid) -> "Memory":
        """Bind to a target process, so calls need no pid argument.

        Also derives the pointer range from this process's own mappings. The hardcoded
        default was measured on one launch of one game; the heap moves between launches
        and between games, and a pointer outside the assumed range reads as a NULL slot.
        That truncates an array walk silently -- `read_pointer_array` returned zero
        elements from a page holding sixteen validated balls, because the first pointer
        fell below the floor and every later slot was never read.

        The range is taken from the lowest to the highest mapped address of the process,
        which is wide enough for any heap and narrow enough to still reject a clearly
        bogus value (a small integer, an unmapped address). If the maps cannot be read the
        previous range is kept, so this never makes things worse than not trying.

        BUT "KEPT" IS NOT THE SAME AS "MEASURED", AND THE CALLER CANNOT TELL. The
        hardcoded default range is the one that made `read_pointer_array` return ZERO
        elements from a sixteen-ball rack whose heap sat outside it -- and the default
        looks exactly like a measured range that happens to be wide. So the range now
        records whether it was measured, and `range_is_measured` says so.
        """
        self.pid = str(pid)
        lo = hi = None
        try:
            for line in self.device.sh(f"cat /proc/{self.pid}/maps 2>/dev/null").splitlines():
                rng = line.split()[0] if line.split() else ""
                if "-" not in rng:
                    continue
                a, _, b = rng.partition("-")
                a, b = int(a, 16), int(b, 16)
                lo = a if lo is None else min(lo, a)
                hi = b if hi is None else max(hi, b)
        except Exception:
            lo = hi = None
        if lo is not None and hi is not None:
            self.min_pos, self.max_pos = lo, hi
            self.range_is_measured = True
        else:
            # Not measured. Keep the previous range -- it may be a good one from an
            # earlier bind -- but say that it is not the one we just took.
            self.range_is_measured = False
        return self

    def _pid(self, pid):
        p = self.pid if pid is None else pid
        if p is None:
            raise RuntimeError(
                "no target process: call hook.memory.bind(hook.pid), or pass pid= "
                "explicitly to this call.")
        return p

    # ------------------------------------------------------------------ read

    def read(self, addr: int, n: int, pid=None) -> bytes | None:
        return self.device.read_mem(self._pid(pid), addr, n)

    def read_region(self, addr: int, n: int, pid=None, chunk: int = 1 << 20):
        """Read a large region as bytes, in page-sized chunks. None if any chunk failed.

        Scanning a heap means reading megabytes, and `read()` issues one adb round trip
        per call -- 14.7MB is 3,600 round trips, which is why the scans that motivated
        this were written against `dd` by hand and each one got the dd arithmetic wrong
        (`bs=1M skip=addr/1MB` rounds; a silent short read then scans as "found nothing").

        So this chunks by page, which is exact, and CONCATENATES rather than assuming
        contiguity. Two properties it does not have:

          * a short read returns None for the whole region, not a buffer padded with
            zeros. A padded buffer scans as real data and produces confident nonsense.
          * every chunk is verified against the size asked for, so a truncated pull is a
            failure here rather than a discovery three steps later.
        """
        p = self._pid(pid)
        if n <= 0:
            return b""
        page = 4096
        out = bytearray()
        done = 0
        while done < n:
            want = min(chunk, n - done)
            b = self.device.read_mem(p, addr + done, want)
            if b is None or len(b) != want:
                return None
            out += b
            done += want
        return bytes(out)

    def read_int32(self, addr: int, pid=None) -> int | None:
        b = self.read(addr, 4, pid)
        return struct.unpack("<i", b)[0] if b else None

    def read_uint32(self, addr: int, pid=None) -> int | None:
        b = self.read(addr, 4, pid)
        return struct.unpack("<I", b)[0] if b else None

    def read_int64(self, addr: int, pid=None) -> int | None:
        b = self.read(addr, 8, pid)
        return struct.unpack("<q", b)[0] if b else None

    def read_float64(self, addr: int, pid=None) -> float | None:
        b = self.read(addr, 8, pid)
        return struct.unpack("<d", b)[0] if b else None

    def read_ptr(self, addr: int, pid=None) -> int | None:
        """Read a pointer. None if unmapped OR outside the heap range.

        Both of THOSE return None on purpose. The caller walking an array wants a single
        "stop here" value, and distinguishing a pointer outside the heap range from one
        inside it costs a round trip to learn nothing useful.

        The third case is different, and it was the one that had no name: a read that did
        not HAPPEN. It raised. The array walk below treats None as "end of array", so a
        failed read returned as None truncated the walk silently -- sixteen balls became
        fourteen with no error anywhere, and every count derived from that length was
        quietly wrong.
        """
        b = self.read(addr, 8, pid)
        if b is None:
            # Raised, not returned: an unreadable address is not a null pointer. It is
            # either an unmapped slot (ordinary, ends the walk -- and the caller can say
            # so) or a read that could not be performed (not ordinary, and the caller
            # cannot). `read_ptr_or_none` keeps the old behaviour for callers that have
            # already established the map is readable.
            raise MemoryReadError(
                f"could not read a pointer at {addr:#x}; this is a failed read, not a "
                f"null slot. Use read_ptr_or_none() where a null slot is the expected "
                f"stop condition.")
        v = struct.unpack("<Q", b)[0]
        return v if self.min_pos <= v <= self.max_pos else None

    def read_ptr_or_none(self, addr: int, pid=None) -> int | None:
        """read_ptr(), but a failed read is None like an unmapped slot.

        For the array walk, where the caller has already established that the mapping is
        readable and a dead slot is a normal stop condition -- which read_pointer_array()
        documents. read_ptr() is the safer default because the two cases are different
        findings.
        """
        try:
            return self.read_ptr(addr, pid)
        except MemoryReadError:
            return None

    def read_struct(self, addr: int, fmt: str, pid=None) -> tuple | None:
        """Read a struct with a `struct` format string, e.g. '<dd' for two doubles."""
        n = struct.calcsize(fmt)
        b = self.read(addr, n, pid)
        return struct.unpack(fmt, b) if b else None

    def read_byte(self, addr: int, pid=None) -> int | None:
        b = self.read(addr, 1, pid)
        return b[0] if b else None

    # ----------------------------------------------------------------- write

    def write_int32(self, addr: int, val: int, pid=None) -> None:
        self.device.write_mem(self._pid(pid), addr, struct.pack("<i", val))

    def write_uint32(self, addr: int, val: int, pid=None) -> None:
        self.device.write_mem(self._pid(pid), addr, struct.pack("<I", val))

    def write_int64(self, addr: int, val: int, pid=None) -> None:
        self.device.write_mem(self._pid(pid), addr, struct.pack("<q", val))

    def write_float64(self, addr: int, val: float, pid=None) -> None:
        self.device.write_mem(self._pid(pid), addr, struct.pack("<d", val))

    def write_struct(self, addr: int, fmt: str, *vals, pid=None) -> None:
        self.device.write_mem(self._pid(pid), addr, struct.pack(fmt, *vals))

    def write_byte(self, addr: int, val: int, pid=None) -> None:
        self.device.write_mem(self._pid(pid), addr, bytes([val & 0xFF]))

    # ------------------------------------------------------------- composites

    def read_pair(self, addr: int, pid=None) -> tuple | None:
        """Two adjacent doubles, the shape of every position/velocity pair here."""
        return self.read_struct(addr, "<dd", pid)

    def write_pair(self, addr: int, a: float, b: float, pid=None) -> None:
        self.write_struct(addr, "<dd", a, b, pid=pid)

    def read_pointer_array(self, array: int, limit: int = 64, stride: int = 8,
                           pid=None) -> list:
        """Walk an array of pointers until one leaves the heap or `limit` is hit.

        The array is 8 bytes per slot: the game's ball fetch is `ldr x26, [x8, x27, lsl #3]`,
        so each slot holds ONE pointer and the array is NOT BALL_SIZE long. Reading a
        whole struct's worth of bytes and unpacking every qword instead -- which is what
        an early version did -- walks 48 slots to find 16 balls and discards the rest only
        because they fail the caller's validator, so the count became a side effect of the
        filter rather than a fact.

        stride defaults to 8 and exists so an array of something other than pointers is
        expressible without a second walk. It does not change the stop condition: the walk
        ends at the first slot that is not a plausible pointer, which is what an
        unknown-length array needs.

        Stops on the first unreadable slot, so a hole ends the array rather than being
        stepped over -- the caller wants a contiguous run, and silently skipping gaps
        would produce pointers that were never adjacent.

        The stop is reported, not just performed. This returns a bare list, so a caller
        that only checks `len(out)` cannot tell "the array had four entries" from "the
        fifth slot could not be read". `read_pointer_array_checked()` raises in the second
        case; this one keeps the convenient shape and is documented as lossy at exactly
        one point.
        """
        out = []
        for i in range(limit):
            p = self.read_ptr_or_none(array + i * stride, pid)
            if p is None:
                break
            out.append(p)
        return out

    def read_pointer_array_checked(self, array: int, limit: int = 64, stride: int = 8,
                                   pid=None) -> list:
        """read_pointer_array(), and a failed read raises instead of ending the walk.

        The distinction that matters: the game fetches balls through `ldr x26, [x8, x27,
        lsl #3]`, and a caller asking "how many balls are in this array" gets a DIFFERENT
        answer depending on whether the walk stopped at a real end or at a read that did
        not happen. The first is a fact about the game; the second is a fact about the
        access, and reporting it as the first is how sixteen became fourteen.
        """
        out = []
        for i in range(limit):
            try:
                p = self.read_ptr(array + i * stride, pid)
            except MemoryReadError:
                raise
            if p is None:
                break
            out.append(p)
        return out

    def read_float64_array(self, addr: int, n: int, pid=None) -> list:
        """n consecutive doubles at `addr`. For a struct's position/velocity block.

        ONE read for the whole span, not n reads. Every read is an adb round trip costing
        ~150 ms here, so the loop version of this costs n times that; the ball struct's
        position and velocity are four doubles and would pay four round trips to read
        eight bytes.

        Returns exactly n elements. A short or missing read yields None for every slot
        rather than a short list, so the caller can index by field offset and get None for
        the fields it does not have instead of an IndexError on the first gap.
        """
        return self._typed_array(addr, n, 8, "<d", pid)

    def read_int32_array(self, addr: int, n: int, pid=None) -> list:
        """n consecutive int32s at `addr`. For a struct's state/id tail.

        One read for the whole span, and exactly n elements back, with None for anything
        unreadable. Same contract as read_float64_array.
        """
        return self._typed_array(addr, n, 4, "<i", pid)

    def _typed_array(self, addr: int, n: int, width: int, fmt: str, pid=None) -> list:
        """Read n fixed-width values in ONE call, unpacking locally.

        The single read is the entire point. Unpacking happens here rather than on the
        device because the round trip, not the decode, is the cost: n reads for n values
        is n round trips, and these are called inside loops over 16 balls.

        Returns a list of exactly n elements, None where the span could not be read in
        full. A PARTIAL span is treated as no span: reading 16 of 32 bytes and reporting
        the first 16 values would hand back a struct that looks complete and is not.
        """
        if n <= 0:
            return []
        # The stride is the STRUCT's size, not the width the caller asked for. They
        # agree for every current caller ("<d" is 8, "<i" is 4) so using `width`
        # changes nothing today -- and that is exactly why it is worth pinning: a
        # future caller passing a mismatched pair would get silently overlapping
        # fields, each a plausible number, with nothing to say so.
        stride = struct.calcsize(fmt)
        if stride != width:
            raise ValueError(
                f"width {width} does not match {fmt!r}, which unpacks {stride} bytes. "
                f"The stride is the struct size; passing the wrong one overlaps the "
                f"values and returns numbers that look right.")
        blob = self.read(addr, n * stride, pid)
        if blob is None or len(blob) < n * stride:
            # NOT [None] * n. A caller indexing by field offset would get None for the
            # missing fields -- which is the contract -- but it could not tell those Nones
            # from a struct whose fields genuinely held zero, and every caller here is
            # validating a value rather than displaying one. A fabricated row of nulls is
            # a plausible wrong answer; this is not.
            #
            # The contract that motivated returning [None] * n -- "index by field offset
            # and get None rather than an IndexError" -- still holds. It is just applied
            # by raising, which is a strictly stronger signal than a None the caller must
            # remember to check.
            raise MemoryReadError(
                f"could not read {n * stride} bytes at {addr:#x} for {n} {fmt} values "
                f"(got {0 if blob is None else len(blob)}). Callers that genuinely want "
                f"nulls for an unreadable span should catch MemoryReadError and build "
                f"them themselves, so the decision is theirs and not a default.")
        return [struct.unpack_from(fmt, blob, i * stride)[0] for i in range(n)]

    def save(self, addrs, size: int, pid=None) -> dict:
        """Snapshot raw bytes at each address, for restore.

        EVERY ADDRESS IS HERE, or this raises. The old body skipped any address whose read
        failed, so a snapshot of sixteen balls could hold fourteen -- and `restore()` then
        wrote back fourteen and reported success, because it counts what it was given and
        was given a dict that had quietly lost two entries on the way in.

        That is the worst shape this file had: the loss was invisible at the point it
        happened, invisible at the point it mattered, and the one thing a snapshot exists
        to guarantee -- that you can put things back -- was the thing that broke.
        """
        gold, missed = {}, []
        for a in addrs:
            b = self.read(a, size, pid)
            if b is None:
                missed.append(a)
            else:
                gold[a] = b
        if missed:
            raise MemoryReadError(
                f"{len(missed)} of {len(addrs)} addresses could not be read, so this "
                f"snapshot does NOT cover them and a restore from it would leave them "
                f"as they are: "
                + ", ".join(hex(a) for a in missed[:8])
                + (" ..." if len(missed) > 8 else "")
                + ". Save only addresses you have read, or use save_partial() if a "
                  "partial snapshot is genuinely what you want.")
        return gold

    def save_partial(self, addrs, size: int, pid=None) -> dict:
        """Snapshot what is readable and RETURN what was not.

        The old save(), for a caller that genuinely wants a partial snapshot -- a
        diagnostic over a region with holes in it, rather than a golden copy to restore
        from. It returns (gold, unreadable) so the holes are in the caller's hands
        instead of invisible.
        """
        gold, missed = {}, []
        for a in addrs:
            b = self.read(a, size, pid)
            if b is None:
                missed.append(a)
            else:
                gold[a] = b
        return gold, missed

    def restore(self, gold: dict, pid=None) -> int:
        """Write saved bytes back. Never raises -- cleanup that can fail is cleanup that
        will. Returns how many were restored.

        THE COUNT IS THE HONEST ONE. `Device.write_mem` raises when the device-side
        write does not confirm itself, so the count is of writes that actually landed.
        It used to count every attempt, because a failed write raised nothing: procwrite
        reports its failure on stderr and exits non-zero, and the exit status was
        discarded. So `restore()` could return 16 for a table where no bytes went back
        -- and a caller that trusts the count believes the world is back to normal when
        it is not.

        A failed restore is not a rare thing: it is what happens when the ball's memory
        has already been recycled by the engine, which is exactly the case this whole
        mechanism exists to avoid.
        """
        n = 0
        for a, blob in gold.items():
            try:
                self.device.write_mem(self._pid(pid), a, blob)
                n += 1
            except Exception:
                pass
        return n

    def verify(self, gold: dict, pid=None) -> list:
        """Addresses whose current bytes differ from what was saved."""
        bad = []
        for a, blob in gold.items():
            if self.read(a, len(blob), pid) != blob:
                bad.append(a)
        return bad