"""RegionMap: what kind of thing lives at this address?

A hardware breakpoint on this device produced ret=0x3736353433323130. Decoded
little-endian that is the ASCII string "01234567" -- a thread-name buffer whose contents
leaked through the debug-register read and got recorded as a return address. Seven of
eight runs came back with one frame and nothing objected, because nothing COULD object:
the number was well-formed, monotonically plausible, and plainly wrong.

This module is what makes it obvious. Classifying an address against /proc/<pid>/maps is
cheap -- the tool already reads maps for text_range() -- and it separates cases that look
identical as integers:

    a return address   -> exe      (inside a mapped executable range)
    a frame pointer    -> stack    (inside [stack])
    the leaked buffer  -> unk      (in NONE of 4020 mappings)

That last one is the point. "unk" is not an error state to be smoothed over; it is the
answer, and a frame chain made entirely of unknowns is self-evidently not a call stack.

WHAT EACH CATEGORY MEANS, since the names do more work than they look:

    exe    mapped r-x -- code. A return address belongs here.
    data   mapped rw under a real path -- globals, heap-like arenas in a library.
    stack  [stack] -- where a frame pointer points.
    heap   [heap] -- malloc'd.
    lib    a mapped file that is NOT executable and NOT stack/heap. Kept distinct from
           "data" because a stray pointer into a library's data is a different kind of
           wrong from one into the heap.
    anon   mapped rw with no path -- JIT, anonymous mappings, mmap'd regions.
    unk    in no mapping at all. NOT VALID as a return address.

PARSE THE TEXT, NOT THE PID, so this is testable without a device -- the same discipline
as Watch._parse() and SymbolTable.load().
"""
import os
from bisect import bisect_right

EXE, DATA, STACK, HEAP, LIB, ANON, UNK = "exe", "data", "stack", "heap", "lib", "anon", "unk"

# Categories a RETURN ADDRESS may legitimately be. Anything else and the frame is not a
# frame. This is the set the validity check uses, and it is deliberately narrow: the
# failure this exists to catch was an address in NO category at all, and widening the set
# to make a suspicious frame look acceptable would reintroduce exactly that.
CODE = frozenset({EXE})


class Region:
    __slots__ = ("lo", "hi", "perms", "path", "kind")

    def __init__(self, lo, hi, perms, path):
        self.lo = lo
        self.hi = hi
        self.perms = perms
        self.path = path
        self.kind = classify_perms(perms, path)

    def __repr__(self):
        return f"<{self.kind} {self.lo:#x}-{self.hi:#x} {self.perms}>"


def classify_perms(perms: str, path) -> str:
    """One region -> one category. Split out so it is testable without a maps file."""
    if path == "[stack]":
        return STACK
    if path == "[heap]":
        return HEAP
    if path is None or path == "":
        # A path we could not read: an anonymous mapping, or a special file. Distinguished
        # from `unk` -- it IS mapped, which is the fact that matters.
        return ANON
    if path.startswith("["):
        return ANON                       # [anon:...], [vdso], [vvar] and friends
    if "x" in perms:
        return EXE
    # A real file, not executable. "lib" rather than "data" because that is what a
    # library's data segment is, and a pointer into one is a different failure from a
    # pointer into the heap.
    return LIB


class RegionMap:
    """Every mapping in a process, sorted, with a category each."""

    def __init__(self, regions):
        self._r = sorted(regions, key=lambda x: x.lo)
        self._starts = [x.lo for x in self._r]

    @classmethod
    def parse(cls, maps_text: str) -> "RegionMap":
        out = []
        for line in maps_text.splitlines():
            p = line.split()
            if len(p) < 2:
                continue
            rng = p[0].split("-")
            if len(rng) != 2:
                continue
            try:
                lo, hi = int(rng[0], 16), int(rng[1], 16)
            except ValueError:
                continue
            out.append(Region(lo, hi, p[1], p[5] if len(p) > 5 else None))
        return cls(out)

    @classmethod
    def of(cls, pid, device=None) -> "RegionMap":
        if device is not None:
            text = device.sh(f"cat /proc/{pid}/maps")
        else:
            import subprocess
            text = subprocess.run(["adb", "shell", f"cat /proc/{pid}/maps"],
                                  capture_output=True, text=True).stdout
        return cls.parse(text)

    def __len__(self):
        return len(self._r)

    def __iter__(self):
        return iter(self._r)

    def region(self, addr: int):
        """The region containing `addr`, or None.

        Nearest start at or below, then a containment test. The candidate found by the
        search is the nearest region BELOW, and an address can sit in the gap after its
        end -- reporting that one would attribute an address to whatever happens to be
        lowest on the page, which is worse than reporting nothing.
        """
        if addr is None or not self._starts:
            return None
        i = bisect_right(self._starts, addr) - 1
        if i < 0:
            return None
        r = self._r[i]
        return r if r.lo <= addr < r.hi else None

    def classify(self, addr: int) -> str:
        """The category, or `unk`. Never raises -- asking about a nonsense address is a
        reasonable question and the honest answer is "nowhere"."""
        r = self.region(addr)
        return r.kind if r else UNK

    def is_code(self, addr: int) -> bool:
        """Is this address a plausible RETURN ADDRESS?

        The single question the validity check asks. Deliberately not "is it mapped" --
        a return address landing in the heap is mapped and still wrong.
        """
        return self.classify(addr) in CODE

    def annotate(self, values: dict) -> dict:
        """Add a '<name>_kind' entry per value, alongside rather than replacing it.

        Replacing the value would lose the address, and the address is the thing being
        investigated. So x29 stays x29 and gains x29_kind = 'stack'.
        """
        out = dict(values)
        for k, v in values.items():
            if isinstance(v, int):
                out[f"{k}_kind"] = self.classify(v)
        return out

    def label(self, addr: int) -> str:
        """A short human label, for error messages."""
        r = self.region(addr)
        if not r:
            return "unmapped"
        if r.path and not r.path.startswith("["):
            return f"{r.kind}:{os.path.basename(r.path)}"
        return f"{r.kind}:{r.path}" if r.path else r.kind


def looks_like_text(value: int) -> bool:
    """Is this 64-bit value eight printable ASCII bytes?

    A cheap second gate, independent of maps. It catches the specific failure that
    motivated all of this even if the address HAPPENS to fall inside some mapping, and
    it costs one comparison per byte.

    Deliberately lenient about which bytes: a real return address on aarch64 has the top
    byte zero, so it cannot be all-printable in the 0x20..0x7e range. A value that CAN be
    is text.
    """
    for shift in range(0, 64, 8):
        b = (value >> shift) & 0xFF
        if b != 0 and not (0x20 <= b <= 0x7E):
            return False
    return value != 0