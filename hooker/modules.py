"""ModuleMap: which loaded module does this address belong to?

SymbolTable can only name addresses inside the engine. That is a real limit, not a
cosmetic one: the game has 3297 map lines across 596 file-backed modules, and the frame
walk already produced frames the engine table cannot name. Worse, the documented finding
is that `RunShotSingleStepCaller` has NO caller within the engine -- so if the shot
driver has a caller at all, it is almost certainly in another module, and no amount of
engine symbolization will ever find it.

This is the step that says which module. `libunity.so+0x2C48198` is not an answer about
the shot driver, but it is the difference between a chain that dead-ends at "(outside
the engine table)" and one that names the library to go and pull.

THE FILTER IS THE INTERESTING PART. /proc/<pid>/maps on this device is 3297 lines, and
the overwhelming majority are not libraries: memfd:jit-cache (128 MB), base.apk,
framework.jar, icudt70l.dat. Those are either anonymous, APK containers with no symbol
table, or bulk data. Keeping them would make every lookup slower and every name longer
for no gain, so only real filesystem paths under / with r-xp or rw-p survive.

A path still gets recorded even when it has no symbols -- "this is where the frame went"
is worth knowing even when the name stops at libfoo.so. What is NOT done is guessing:
no demangling, no ELF parsing, no pretending an offset is a function.

WHY BINARY SEARCH. Ranges are sorted and non-overlapping, so the module containing an
address is the last one starting at or before it. Same nearest-entry rule as the symbol
table, for the same reason -- and with the same honesty caveat: an address in a gap
between two modules returns None rather than the module below it, because a gap is not
a module.
"""
import os
from bisect import bisect_right


def _short(path: str) -> str:
    """The basename. libunity.so, not /system/lib/libunity.so.

    Long enough to be unambiguous between libraries, short enough that a 16-frame chain
    stays readable. The full path is kept on the record for anything that needs it.
    """
    return os.path.basename(path) or path


class Module:
    """One loaded file, with every mapping the process made of it."""

    __slots__ = ("path", "name", "base", "ranges", "exec_ranges")

    def __init__(self, path, ranges, base=None):
        self.path = path
        self.name = _short(path)
        # The module base is the LOWEST mapping of the file, not the executable one.
        # A shared library normally maps r-- (headers) then r-x (text) then rw (data),
        # so the executable range starts ABOVE the base. Offsets printed for this tool
        # use the module base, because that is what a file offset would be compared
        # against -- an offset from the text segment instead would be silently wrong for
        # every address, by exactly the header size.
        #
        # `base` is passed in because the caller sees the r--p mappings this constructor
        # never keeps; deriving it from `ranges` alone would put the base at the text
        # segment and shrink every offset.
        self.base = base if base is not None else (
            min(lo for lo, _, _ in ranges) if ranges else 0)
        self.ranges = ranges
        self.exec_ranges = [(lo, hi) for lo, hi, x in ranges if x]

    @property
    def size(self) -> int:
        """Bytes actually mapped, not the span from first mapping to last.

        The span is misleading: an APK is mapped in dozens of scattered segments, so
        last-minus-first reported split_config.arm64_v8a.apk as 3.8 GB -- larger than the
        phone has address space. Summing the ranges gives the real footprint and is what
        makes "the engine is the 85 MB one" a statement someone can check.
        """
        return sum(hi - lo for lo, hi, _ in self.ranges)

    def contains(self, addr: int) -> bool:
        """Is this address inside the module at all?

        Covers the kept ranges AND the gaps between them. A module is mapped in pieces
        with unmapped holes between, and an address in a hole is still in the module's
        address space -- reporting the neighbouring library for it would be wrong in the
        direction that matters, because it sends whoever reads the output to the wrong
        binary.
        """
        if any(lo <= addr < hi for lo, hi, _ in self.ranges):
            return True
        # No kept range, but the file was mapped at all: the address lies between this
        # module's base and its last mapping.
        top = max((hi for _, hi, _ in self.ranges), default=self.base)
        return self.base <= addr < top

    def offset(self, addr: int) -> int:
        """Offset from the module base, not from the text segment."""
        return addr - self.base

    def __repr__(self):
        return f"<Module {self.name} {self.base:#x}+{self.size:#x}>"


class ModuleMap:
    """Every real library mapped into a process, sorted by address.

    Built once. Re-reading /proc/<pid>/maps is 3297 lines over an adb round trip, and
    naming a chain of frames must not re-read it per frame.
    """

    def __init__(self, modules):
        self._mods = sorted(modules, key=lambda m: m.base)
        self._starts = [m.base for m in self._mods]

    @classmethod
    def parse(cls, maps_text: str) -> "ModuleMap":
        """Build from raw /proc/<pid>/maps text.

        Takes the TEXT, not the pid, so it is testable without a device -- the same
        reason _parse() in watch.py takes output rather than a device.

        The base of a module is recorded from EVERY mapping, including the r--p ones that
        are then dropped. That ordering matters and getting it wrong is invisible in the
        output while making every offset wrong: a library maps r-- (headers) then r-x
        (text) then rw (data), so keeping only r-x/rw and taking the minimum afterwards
        yields the TEXT segment, not the module. Every offset printed would then be
        short by the header size -- a few KB here, but a constant, silent, and exactly
        the kind of error that makes a symbol lookup "almost" work.
        """
        ranges_by_path = {}
        base_by_path = {}
        for line in maps_text.splitlines():
            parts = line.split()
            if len(parts) < 6:
                continue
            rng, perms, _off, _dev, _inode, path = parts[:6]

            # Only real files under /. This drops [anon:...], [heap], [stack], and every
            # memfd: mapping -- the jit-cache alone is 128 MB of the address space and
            # has no symbols to contribute.
            if not path.startswith("/"):
                continue

            try:
                lo, hi = (int(x, 16) for x in rng.split("-", 1))
            except ValueError:
                continue

            # Base from ALL mappings, before the executable filter below.
            if path not in base_by_path or lo < base_by_path[path]:
                base_by_path[path] = lo

            # r-xp and rw-p are kept as addressable; r--p is not, because it holds
            # headers and relocations and no frame can land in it.
            if perms in ("r-xp", "rw-p"):
                ranges_by_path.setdefault(path, []).append((lo, hi, perms == "r-xp"))

        mods = []
        for path, base in base_by_path.items():
            # A file whose mappings were ALL r--p has nothing addressable but it is
            # still a module, and an address inside it should say so rather than
            # reporting the neighbouring library.
            mods.append(Module(path, ranges_by_path.get(path, []), base=base))
        return cls(mods)

    @classmethod
    def of(cls, pid, device=None) -> "ModuleMap":
        """Read the maps of a live process.

        `device` is a hooker Device; without it the pid is read through a plain adb
        shell, which cannot see another app's maps on a rooted device.
        """
        if device is not None:
            text = device.sh(f"cat /proc/{pid}/maps")
        else:
            import subprocess
            out = subprocess.run(["adb", "shell", f"cat /proc/{pid}/maps"],
                                 capture_output=True, text=True)
            text = out.stdout
        return cls.parse(text)

    def __len__(self):
        return len(self._mods)

    def __iter__(self):
        return iter(self._mods)

    def modules(self) -> list:
        return list(self._mods)

    def by_name(self, name: str):
        """A module by basename, or by PREFIX of the basename.

        Prefix matching is not a convenience here -- it is what identifies the engine.
        Its mapped name is `VHx1KJMjQ60vXvVVmF6Mcqke656A3gY8jsEjpIUFcJpPY2RMEV`, a
        randomised token, while every tool in this project greps for `VHx1KJM`: that
        six-character prefix is the stable part and the rest changes per build. Looking
        for an exact match therefore finds nothing, and a module map that cannot find the
        engine cannot say whether a frame is inside it -- which is the one question it
        exists to answer.
        """
        for m in self._mods:
            if m.name == name or m.path == name:
                return m
        for m in self._mods:
            if m.name.startswith(name) or m.path.startswith(name):
                return m
        return None

    def __getitem__(self, name: str):
        m = self.by_name(name)
        if m is not None:
            return m
        raise KeyError(name)

    def __getattr__(self, name: str):
        # Dunders are never module names, and forwarding them recurses forever: copy
        # and pickle ask for __deepcopy__ / __getstate__ on a half-built clone whose
        # _mods is not set yet, __getattr__ asks by_name(), by_name reads self._mods,
        # which is missing, which calls __getattr__ again. copy.deepcopy(ModuleMap)
        # was a RecursionError on any real map.
        if name.startswith("__") and name.endswith("__"):
            raise AttributeError(name)
        if "_mods" not in self.__dict__:
            raise AttributeError(name)
        clean = name.replace("_", ".")
        m = self.by_name(clean)
        if m is not None:
            return m
        raise AttributeError(f"ModuleMap has no module {name!r}")

    def __dir__(self):
        # Allow tab-completion on module names in IPython / Ptpython / REPL
        attrs = list(super().__dir__())
        for m in self.__dict__.get("_mods", ()):
            sanitized = m.name.replace(".", "_").replace("-", "_")
            if sanitized.isidentifier():
                attrs.append(sanitized)
        return sorted(set(attrs))

    def module(self, addr: int):
        """The module containing `addr`, or None.

        Nearest base at or below the address, then a containment test -- because the
        candidate found by the search is the nearest module BELOW, and the address may
        sit in the gap after its last mapping. Returning it would put a frame in
        whichever library happens to be lowest on the page, which is worse than saying
        nothing.
        """
        if addr is None or not self._starts:
            return None
        i = bisect_right(self._starts, addr) - 1
        if i < 0:
            return None                      # below every mapped file
        m = self._mods[i]
        return m if m.contains(addr) else None

    def name(self, addr: int):
        """The module's basename, or None."""
        m = self.module(addr)
        return m.name if m else None

    def label(self, addr: int):
        """`libunity.so+0x2c48198`, or None when no module holds the address.

        The offset is from the MODULE base, which is what a file offset would be compared
        against -- an offset from the text segment would be silently wrong for every
        address in the library.
        """
        m = self.module(addr)
        if not m:
            return None
        return f"{m.name}+{m.offset(addr):#x}"

    def annotate(self, frames, engine_base=None, symbols=None):
        """Name a whole frame walk: engine function first, then module.

        Each frame becomes (fp, ret, name, module_label), where `name` comes from the
        engine symbol table when it can and `module_label` from this map. A frame the
        engine table names gets the function; a frame it cannot still gets the library,
        which is the whole point -- the chain leaving the engine is a boundary to
        investigate, not an answer to give up at.
        """
        from .symbols import table as _table
        symbols = symbols or _table()
        out = []
        for fr in frames or []:
            fp, ret = fr[0], fr[1]
            nm = symbols.name(ret, engine_base) if engine_base else None
            mod = self.label(ret)
            out.append((fp, ret, nm, mod))
        return out

    def format_chain(self, frames, engine_base=None, symbols=None) -> str:
        """A frame walk with both the function name and the module."""
        rows = self.annotate(frames, engine_base, symbols)
        lines = []
        for i, (fp, ret, nm, mod) in enumerate(rows):
            if nm:
                lines.append(f"  #{i:<2d} {nm:<32s} {mod or '':<28s} ret={ret:#x}")
            elif mod:
                lines.append(f"  #{i:<2d} {'(no engine symbol)':<32s} {mod:<28s} "
                             f"ret={ret:#x}")
            else:
                lines.append(f"  #{i:<2d} {'(unmapped)':<32s} {'(no module found)':<28s} "
                             f"ret={ret:#x}")
        return "\n".join(lines)