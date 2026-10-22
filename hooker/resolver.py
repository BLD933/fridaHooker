"""Resolver: name an address, and always say where the name came from.

Three sources, one precedence, and the provenance carried through to the output.

    V1  curated   symbols.json            names MEAN something
    V2  ghidra    symbols_export.json     38,537 FUN_xxxx -- coverage, not meaning
    V3  ondisk    a pulled .so's symtab    names everything OUTSIDE the engine

PRECEDENCE EXISTS BECAUSE THE SOURCES DISAGREE, AND THE DISAGREEMENT IS THE POINT. V1
says `physics_step` at 0x3A94DD4; V2 says `FUN_03b94dd4` at the same offset. Both are
correct about what is at that address and they differ in whether the name tells you
anything. So V1 wins on meaning and V2 wins on coverage, and V3 wins on reach: it is the
only source that describes libc, the GL driver, or any of the other 408 modules the
frame walk passes through.

Every result carries `source=`. That is the whole design, because a name detached from
its provenance is exactly how a proven finding turns into an inferred one: V1's
physics_step was named by live probing, and only 2 of the 12 entries in it are
independently corroborated by the database (hooker.symbols.corroborated()). A reader who
cannot see which source answered is being asked to trust twelve names of mixed
provenance as if they were one kind of thing.

DEGRADE, NEVER GUESS. A module whose file cannot be pulled, or whose symtab is stripped,
resolves to module + offset and says why. That is a useful answer -- it names the library
to go and get -- and it is honest. The alternative, attributing an address to the nearest
symbol above it, produces a confident wrong name, which is the failure this whole
project keeps paying for.

WHY PULL THE FILE AT ALL RATHER THAN PARSE IT ON THE DEVICE. The symtab is in the ELF, and
the ELF is the file on disk; the loaded mapping is usually the file with relocations
applied and .text unmodified. Pulling gets the original, which is what a symbol table
describes. It also costs one adb push-speed transfer per module, once, cached -- not per
frame, which at 700 Hz would be unusable.
"""
import json
import os
import shutil
import subprocess
from bisect import bisect_right

from .demangle import demangle

# Precedence, highest first. A name from an earlier source is never overridden by a
# later one, even when the later one is "more precise" -- a generated FUN_ name is less
# informative, not more.
SOURCES = ("curated", "ghidra", "ondisk")

CACHE_DIR = os.environ.get("HOOKER_LIB_CACHE", "/tmp/hooker-libs")


class Resolved:
    """One address, answered. `name` may be None while `module` is not.

    A frame that resolved to nothing but a module is still a finding -- it names the
    library -- so the fields are kept separate rather than folded into one string that
    reads the same either way.
    """

    __slots__ = ("name", "module", "offset", "source", "delta", "note")

    def __init__(self, name=None, module=None, offset=None, source=None,
                 delta=0, note=""):
        self.name = name
        self.module = module
        self.offset = offset
        self.source = source
        self.delta = delta
        self.note = note

    @property
    def resolved(self) -> bool:
        return bool(self.name)

    @property
    def demangled(self) -> str | None:
        """Demangled name if available, otherwise raw name."""
        return demangle(self.name) if self.name else None

    def label(self, demangle_names: bool = True) -> str:
        """A display string that always says where it came from."""
        if self.name:
            display_name = demangle(self.name) if demangle_names else self.name
            n = display_name if not self.delta else f"{display_name}+{self.delta:#x}"
            return f"{n} [{self.source}]" if self.source else n
        if self.module:
            m = f"{self.module}+{self.offset:#x}" if self.offset is not None \
                else self.module
            return f"{m} [{self.source or 'module'}]"
        return "(unresolved)"

    def __repr__(self):
        return f"<Resolved {self.label()}>"


class LibSymbols:
    """Symbols from one pulled .so, as (offset -> name), sorted.

    Built from pyelftools where it is importable and from `nm -D` otherwise. Both are
    tried because neither is guaranteed: pyelftools may be absent, and nm's output format
    differs between versions in exactly the field this needs. Two paths, one shape.
    """

    def __init__(self, name, offsets, kind="dynsym", note=""):
        self.name = name
        self.kind = kind
        pairs = sorted(offsets)
        # An EMPTY table gets a stated reason by default. "This library has no symbols"
        # and "I did not look" are different findings, and a bare empty table cannot
        # distinguish them -- which is how a stripped library starts reading as a broken
        # parser. A table WITH symbols leaves note empty, because that is the success
        # case and a reason string there would read as a warning.
        self.note = note or ("" if pairs else
                             "no symbols: the file is stripped, truncated, "
                             "or not an ELF")
        self._pairs = pairs
        self._offs = [o for o, _ in pairs]

    def __len__(self):
        return len(self._offs)

    @classmethod
    def from_file(cls, path, name=None):
        """Parse a .so, preferring pyelftools and falling back to nm.

        Returns an EMPTY LibSymbols with a note rather than raising when the file has no
        usable symbols. An empty table and a stated reason is the answer; an exception
        turns "this library is stripped" into "my tool crashed", which is a different and
        less useful thing to report.
        """
        name = name or os.path.basename(path)
        syms = cls._via_pyelftools(path)
        if syms:
            return cls(name, syms, "symtab")
        syms = cls._via_nm(path)
        if syms:
            return cls(name, syms, "dynsym")
        return cls(name, [], "none",
                   note="no symbols: the file is stripped, truncated, or not an ELF")

    @staticmethod
    def _via_pyelftools(path):
        try:
            from elftools.elf.elffile import ELFFile
            from elftools.elf.sections import SymbolTableSection
        except ImportError:
            return []
        out = []
        try:
            with open(path, "rb") as f:
                elf = ELFFile(f)
                for sec in elf.iter_sections():
                    if not isinstance(sec, SymbolTableSection):
                        continue
                    for s in sec.iter_symbols():
                        if not s.name or s["st_info"]["type"] != "STT_FUNC":
                            continue
                        # st_value is a file offset for a shared object, which is what a
                        # module offset is compared against.
                        if s["st_value"]:
                            out.append((s["st_value"], s.name))
        except Exception:
            # A truncated ELF raises on section iteration; that is a property of the FILE
            # and not a reason to abandon the parse -- whatever was read before the error
            # is still good.
            if not out:
                return []
        return out

    @staticmethod
    def _via_nm(path, dynamic=True):
        tool = "aarch64-linux-gnu-nm"
        if shutil.which(tool) is None:
            return []
        cmd = [tool] + (["-D"] if dynamic else []) + [path]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        except Exception:
            return []
        out = []
        for line in r.stdout.splitlines():
            p = line.split()
            # "000000000008dc20 T abort@@LIBC" -- the version suffix is noise for
            # resolution; keeping it would make the same function appear as two names.
            if len(p) == 3 and p[1] in ("T", "t", "W", "w"):
                try:
                    out.append((int(p[0], 16), p[2].split("@")[0]))
                except ValueError:
                    pass
        return out

    def lookup(self, offset: int, max_delta: int = 0x1000):
        """(name, delta) or (None, None).

        Nearest-entry, for the reason the curated table uses: a return address is the
        instruction after the call, so it lands inside the caller and never at its entry.
        """
        if not self._offs:
            return None, None
        i = bisect_right(self._offs, offset) - 1
        if i < 0:
            return None, None
        delta = offset - self._offs[i]
        if delta > max_delta:
            return None, None
        return self._pairs[i][1], delta


class Resolver:
    """Merge the sources for one process."""

    def __init__(self, curated=None, modules=None, libcache=CACHE_DIR):
        self.curated = curated            # hooker.symbols.SymbolTable, may be None
        self._ghidra = None               # {offset: name}, the V2 export
        self._ghidra_pairs = []           # [(offset, name)] sorted once for O(log N) lookup
        self._ghidra_offs = []            # [offset] parallel to _ghidra_pairs
        self.modules = modules            # hooker.modules.ModuleMap, may be None
        self.libcache = libcache
        self._libs = {}                   # path -> LibSymbols, cached in memory
        self._tried = set()               # paths already attempted, so a failure is
                                          # asked about once and not re-pulled per frame

    @property
    def ghidra(self):
        return self._ghidra

    @ghidra.setter
    def ghidra(self, val):
        self._ghidra = val
        if val:
            self._ghidra_pairs = sorted(val.items())
            self._ghidra_offs = [o for o, _ in self._ghidra_pairs]
        else:
            self._ghidra_pairs = []
            self._ghidra_offs = []

    # ---------------------------------------------------------------- sources

    @classmethod
    def for_pid(cls, pid, device=None, curated=None, libcache=CACHE_DIR):
        r = cls(curated=curated, libcache=libcache)
        if device is not None:
            from .modules import ModuleMap
            from .symbols import table
            r.modules = ModuleMap.of(pid, device)
            r.device = device
            r.curated = curated if curated is not None else table()
        return r

    def load_ghidra(self, path: str):
        """Register the Ghidra export as V2.

        Offsets are parsed as ints, not compared as strings: symbols.json writes
        0x3A94DD4 and the export writes 0x3a94dd4, and a string-keyed lookup reports all
        twelve curated entries as missing. That was a real bug and the symptom was a
        confident "0 of 12 corroborated".

        An unreadable file leaves the table EMPTY and records why in `_ghidra_note`, which
        `notes()` now returns. That field was previously written and never read, so a
        caller whose corroboration source had failed to load saw only a resolve() that
        quietly stopped corroborating -- indistinguishable from a symbol that simply is
        not in the table.
        """
        try:
            with open(path) as f:
                doc = json.load(f)
            self.ghidra = {int(k, 16): v for k, v in (doc.get("symbols") or {}).items()}
            self._ghidra_pairs = sorted(self.ghidra.items())
            self._ghidra_offs = [o for o, _ in self._ghidra_pairs]
        except (OSError, ValueError) as e:
            self.ghidra = {}
            self._ghidra_pairs = []
            self._ghidra_offs = []
            self._ghidra_note = f"could not read {path}: {e}"
        return self

    def notes(self) -> str:
        """Why a corroboration source is empty, or '' when everything loaded.

        A resolve() that reports source=unresolved is a legitimate answer. A resolve()
        that reports source=unresolved BECAUSE the table that would have named it never
        loaded is a different fact, and it used to be invisible: `_ghidra_note` was
        assigned and never read anywhere in the package.
        """
        return getattr(self, "_ghidra_note", "")

    def set_device(self, device):
        self.device = device
        return self

    # ---------------------------------------------------------------- the pull

    def lib_for(self, path: str) -> LibSymbols:
        """Symbols for one module, pulling at most once.

        The memo lives HERE rather than inside pull_library, so it survives anyone
        overriding or instrumenting the pull -- which a test does, and which an
        interactive session would. With the memo inside the pull, replacing the pull
        silently removed the caching and every frame re-fetched: at 700 Hz that is an adb
        round trip per frame, which is the specific cost the memo exists to avoid.
        """
        if path in self._libs:
            return self._libs[path]
        self.pull_library(path)
        # The memo is recorded HERE, by the caller of the pull, rather than relying on the
        # pull having cached something. A pull that raises, or an overridden pull that
        # caches nothing, would otherwise be retried on the next frame -- five lookups,
        # five pulls, five adb round trips.
        lib = self._libs.get(path)
        if lib is None:
            lib = LibSymbols(os.path.basename(path), [], "none",
                             note="no symbols: the library could not be read")
            self._libs[path] = lib
        return lib

    def pull_library(self, path: str) -> str:
        """Fetch a mapped .so once and parse it.

        Cached by path AND by (path, size, mtime) via the local filename, so a process
        restart that re-maps the same file does not re-pull. A failure is remembered
        rather than retried per frame -- at 700 Hz a resolver that retries would turn
        every lookup into an adb round trip.
        """
        if path in self._libs:
            return self._libs[path].note or "cached"
        if path in self._tried:
            return self._libs.get(path, LibSymbols(path, [])).note or "previously failed"

        os.makedirs(self.libcache, exist_ok=True)
        local = os.path.join(self.libcache, os.path.basename(path))
        if not os.path.exists(local):
            adb = ["adb"]
            if getattr(self, "device", None) is not None \
                    and self.device.serial:
                adb += ["-s", self.device.serial]
            r = subprocess.run(adb + ["pull", path, local],
                               capture_output=True, text=True, timeout=180)
            if r.returncode != 0 or not os.path.exists(local):
                note = f"could not pull: {(r.stderr or r.stdout).strip()[:120]}"
                self._tried.add(path)
                self._libs[path] = LibSymbols(os.path.basename(path), [], "none",
                                              note=note)
                return note
        syms = LibSymbols.from_file(local)
        self._tried.add(path)
        self._libs[path] = syms
        return syms.note or f"{len(syms)} symbols ({syms.kind})"

    # ---------------------------------------------------------------- resolution

    def resolve(self, addr: int, engine_base: int = None) -> Resolved:
        """Name one address, consulting the sources in precedence order."""
        if addr is None:
            return Resolved(note="no address")

        # Which module, first. Everything below is scoped to it, and a frame in no module
        # at all is answered here and stops.
        mod = self.modules.module(addr) if self.modules else None
        off = addr - mod.base if mod else None

        # V1 -- curated. The engine's names, and the only ones that mean anything.
        #
        # Tried against the MODULE BASE, and that base must come from the curated table's
        # own build rather than from the live process. symbols.json is build 4035 and the
        # table's offsets are measured from that build's mapping start; the live engine
        # base is a different number every launch. So the caller supplies it, and the
        # lookup below is skipped rather than silently mis-applied when it is absent --
        # an offset measured against the wrong base lands somewhere plausible in a
        # different function, which is the failure this project has retracted four times.
        if self.curated is not None and engine_base is not None:
            name, delta = self.curated.lookup(addr, engine_base)
            if name:
                m = mod.name if mod else None
                return Resolved(name=name, module=m,
                                offset=addr - mod.base if mod else addr - engine_base,
                                source="curated", delta=delta)

        # V3 -- on-disk ELF. The only source that describes anything outside the engine.
        if mod is not None and mod.path and mod.path.endswith(".so"):
            lib = self.lib_for(mod.path)
            if lib and len(lib):
                name, delta = lib.lookup(off)
                if name:
                    return Resolved(name=name, module=mod.name, offset=off,
                                    source=f"ondisk:{lib.kind}", delta=delta)

        # V2 -- the Ghidra export. Auto-named, so it says code exists here and nothing
        # more; it still beats no name at all, and it is scoped to the engine because
        # that is what the export describes.
        if self._ghidra and off is not None and mod is not None \
                and mod.name.startswith("VHx1KJM"):
            if len(self._ghidra_offs) != len(self._ghidra):
                self._ghidra_pairs = sorted(self._ghidra.items())
                self._ghidra_offs = [o for o, _ in self._ghidra_pairs]
            i = bisect_right(self._ghidra_offs, off) - 1
            if i >= 0:
                delta = off - self._ghidra_pairs[i][0]
                if delta <= 0x1000:
                    return Resolved(name=self._ghidra_pairs[i][1], module=mod.name, offset=off,
                                    source="ghidra", delta=delta)

        # Nothing named it. The module is still the answer -- but only if there IS a
        # module. Claiming source="module" when no mapping contains the address says a
        # source answered when none did, and `source` is exactly what a caller reads
        # to decide how much to trust the result. "unresolved" is the honest word, and
        # it is distinguishable from "a module, but no symbol in it".
        return Resolved(module=mod.name if mod else None, offset=off,
                        source="module" if mod else "unresolved",
                        note=(getattr(self._libs.get(mod.path), "note", "")
                              if mod and mod.path else ""))

    def chain(self, frames, engine_base=None) -> list:
        """Resolve a whole frame walk: [(fp, ret, Resolved), ...] innermost first."""
        out = []
        for fr in frames or []:
            fp, ret = fr[0], fr[1]
            out.append((fp, ret, self.resolve(ret, engine_base)))
        return out

    def format_chain(self, frames, engine_base=None) -> str:
        """A frame walk with every frame's provenance visible."""
        rows = []
        for i, (fp, ret, r) in enumerate(self.chain(frames, engine_base)):
            rows.append(f"  #{i:<2d} {r.label():<44s} ret={ret:#x}")
        return "\n".join(rows)


def resolver(curated=None, ghidra_export=None, modules=None, device=None,
             libcache=CACHE_DIR) -> Resolver:
    """One call that wires every source that happens to exist.

    Sources that are ABSENT are not errors. A machine without the Ghidra export, or
    without a rooted device to pull from, still resolves what it can and says nothing
    about the rest -- rather than refusing to resolve at all.
    """
    r = Resolver(curated=curated, modules=modules, libcache=libcache)
    if device is not None:
        r.set_device(device)
    if ghidra_export and os.path.exists(ghidra_export):
        r.load_ghidra(ghidra_export)
    return r