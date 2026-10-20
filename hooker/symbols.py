"""SymbolTable: turn a raw return address into a function name.

The frame walk returns runtime addresses. `0x7888BCB7F4` is not an answer;
`RunShotSingleStepCaller` is. This is the step between them, and it is where the
value of a backtrace actually lands.

WHY A CURATED TABLE AND NOT AN ELF SYMBOLIZER. The obvious implementation is to run
`addr2line` or parse `.symtab`. Neither is available here:

  - the engine ELF is truncated, with its section headers past EOF, so `readelf -s`
    and `nm` both fail outright;
  - the dynamic symbol table, even where it parses, holds JNI exports and nothing
    internal -- no physics function is in it;
  - no Ghidra export was ever persisted, so there is no side table to read either.

Every name this project has -- physics_step, IntegrateBall, RunShotSingleStepCaller --
was assigned by a Ghidra session and lives only in prose. So symbols.json is that
prose, made machine-readable. Writing it by hand is not a shortcut; it is the only
route to the names.

CONSEQUENCE, AND IT MATTERS: the table cannot be checked against the binary. A wrong
digit produces a confident wrong name, not an error. That is why every entry here is
sourced (docs/CONSOLIDATED.md section 4), why the build number is recorded, and why a
lookup that cannot place an address confidently returns None instead of the nearest
name it can find.

NEAREST-ENTRY LOOKUP, NOT EXACT MATCH. A return address is the instruction AFTER the
call, so it lands *inside* the caller's body -- never at the caller's entry. Exact
matching would resolve almost nothing. So lookup finds the largest entry at or below
the address, the way addr2line does, and reports the difference as a delta.

THE DELTA CAP IS THE HONESTY BOUNDARY. Without one, the last entry in the table would
claim every address above it, so an address in an unknown function is confidently
labelled with the nearest known one. The gap between real functions is much smaller
than MAX_DELTA, so a small cap cleanly separates "inside a function I have a name
for" from "somewhere I do not".
"""
import json
import os
from bisect import bisect_right

# How far past a known entry an address may sit and still be attributed to it.
#
# Tight on purpose. arm64 functions here run from tens of bytes to a few hundred, and
# the gaps between them are small, so a generous cap would start naming functions we
# have never seen. Returning None is the useful answer: it says the walk went
# somewhere this table does not describe, which is a finding. A plausible wrong name is
# not.
MAX_DELTA = 0x1000

DEFAULT_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "symbols.json")

# Entry offsets the Ghidra database INDEPENDENTLY confirms, from symbols_diff.py against
# a 38,537-function analysis of the same build:
#
#   0x2C48214  rotate:       database FUN_02d48214, EXACT
#   0x3A94DD4  physics_step   database FUN_03b94dd4, EXACT
#
# The other ten annotated entries are NOT function starts in that analysis, so their
# names are unverifiable against the binary -- they rest on live probing alone. That is
# a weaker position than it looks, and it is why the names below carry notes rather than
# being treated as ground truth. The most likely explanation is that Ghidra's function
# discovery, seeded with only six anchors on a blob with no entry point, did not
# rediscover every function the table knows about -- so "not in the database" means the
# analysis missed it, not that the offset is wrong.
CORROBORATED = {0x2C48214, 0x3A94DD4}


class SymbolTable:
    """Address -> function name, for one build of one binary."""

    def __init__(self, symbols=None, sites=None, build=None):
        # Sites merge into the same table, not a side index: a named point inside a
        # function has to resolve through the same nearest-entry search as an entry, or a
        # frame landing on it names the enclosing function instead.
        merged = dict(symbols or {})
        merged.update(sites or {})
        pairs = sorted((int(k, 16) if isinstance(k, str) else int(k), v)
                       for k, v in merged.items())
        self._sites = pairs
        self._build = build
        self.symbols = dict(pairs)
        self._offs = [o for o, _ in pairs]

    @classmethod
    def load(cls, path: str = None) -> "SymbolTable":
        """Read a symbols.json.

        Merges the "sites" map into the main table: a site is just a named point inside
        a function, and resolving one through the same nearest-entry search as an entry
        is what makes a frame that lands on `ball_fetch` say so instead of naming
        whatever function encloses it.

        THE KEY IS "_sites", and it was read as "sites", so the merge was a no-op and
        the one site the file carried -- 0x3A95224 = ball_loop_caller -- was dropped.
        A frame landing there then resolved to the nearest entry BELOW it, which is
        ball_fetch, reported as "ball_fetch+0x2d4": the enclosing function, which is
        the exact wrong-name answer the site was added to prevent. The file's own
        comment key is skipped, because it is a list and `int("_comment", 16)` raises.
        """
        with open(path or DEFAULT_PATH) as f:
            doc = json.load(f)
        merged = dict(doc.get("symbols") or {})
        sites = doc.get("_sites") or doc.get("sites") or {}
        merged.update({k: v for k, v in sites.items()
                       if not str(k).startswith("_")})
        return cls(merged, build=doc.get("build"))

    @property
    def build(self):
        """Which build these names describe. None for a table built in code."""
        return self._build

    def __len__(self):
        return len(self._offs)

    def offsets(self) -> list:
        """The function offsets, ascending. Used by tests and by the device checks."""
        return list(self._offs)

    def lookup(self, addr: int, base: int, max_delta: int = MAX_DELTA):
        """(name, delta) for a runtime address, or (None, None) if not confidently known.

        The address is converted to a file offset by subtracting the engine base, which
        is what makes one table valid for every launch: the base moves with ASLR, the
        offsets do not.
        """
        if base is None or addr is None:
            return None, None
        off = addr - base
        if not self._offs:
            return None, None

        # Largest entry at or below off.
        i = bisect_right(self._offs, off) - 1
        if i < 0:
            return None, None                       # before the first known function
        delta = off - self._offs[i]
        if delta > max_delta:
            # Past the last known function, or in a gap too large to be one function.
            # Returning the previous name here would be a guess wearing a name tag.
            return None, None
        return self._sites[i][1], delta

    def name(self, addr: int, base: int, max_delta: int = MAX_DELTA):
        """A display string: "IntegrateBall" or "IntegrateBall+0x1C", or None.

        The delta is included rather than dropped because it is the part that says
        whether this is the function entry or somewhere inside it -- and a return
        address is essentially always somewhere inside.
        """
        n, delta = self.lookup(addr, base, max_delta)
        if n is None:
            return None
        return n if delta == 0 else f"{n}+{delta:#x}"

    def symbolize_frames(self, frames, base: int, max_delta: int = MAX_DELTA) -> list:
        """Attach a name to each (fp, return_address) pair from a frame walk.

        Returns [(fp, ret, name), ...] innermost first, in the same order the walk
        produced. `name` is None when the address is not confidently attributable, which
        is the common case once the walk leaves the engine -- libc, the linker, and
        the game's own non-engine libraries are all outside this table, and pretending
        otherwise would mislabel them.
        """
        out = []
        for fr in frames or []:
            fp, ret = fr[0], fr[1]
            out.append((fp, ret, self.name(ret, base, max_delta)))
        return out

    def format_chain(self, frames, base: int, max_delta: int = MAX_DELTA,
                     width: int = 14) -> str:
        """A frame walk as readable lines, engine functions named and others not.

        Addresses outside the engine table are shown as their raw offset rather than
        hidden. A chain that goes engine -> libc -> unknown is normal, and knowing where
        it left the engine is most of what makes the rest legible.
        """
        lines = []
        for i, (fp, ret, name) in enumerate(
                self.symbolize_frames(frames, base, max_delta)):
            if name:
                lines.append(f"  #{i:<2d} {name:<34s} ret={ret:#x}")
            else:
                off = ret - base if base is not None else 0
                lines.append(f"  #{i:<2d} {'(outside the engine table)':<34s} "
                             f"ret={ret:#x}  off={off:#x}")
        return "\n".join(lines)


def table(path: str = None) -> SymbolTable:
    """Module-level convenience, matching the one-call style of the rest of hooker."""
    return SymbolTable.load(path)


def corroborated(addr: int, base: int) -> bool:
    """Is this named entry one the Ghidra database independently confirms?

    Two of the twelve are. The rest rest on live probing alone, which is real evidence
    but evidence about EXECUTION rather than about the binary: a trap proves the address
    runs, not that the function starting there is the thing it was named after. Worth
    knowing before a name is treated as ground truth, and cheap to check.
    """
    if base is None or addr is None:
        return False
    return (addr - base) in CORROBORATED