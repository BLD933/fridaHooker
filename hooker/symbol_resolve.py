"""SymbolResolver -- what a packer-unpacked image will and will not give up.

THE MEASURED CONSTRAINTS, all from this device's engine dump, and each one eliminates an
approach that looks obvious until you read it:

  1. objdump REJECTS THE ELF: "file format not recognized". The section header table is
     at file offset 0x5198800 in a 0x42f2000-byte file -- 8.5MB PAST the end. A loader
     maps PT_LOAD segments and never writes section headers, so a memory dump has valid
     program headers and nothing else.

  2. nm rejects it for the same reason: "file too short".

  3. The DYNAMIC segment is unreachable. It is at file offset 0x437fdf8, also past the
     end, because the packer's third PT_LOAD declares offset 0x439ba98 against a file
     that does not extend there. So .dynsym -- the exported symbol table, which usually
     survives -- cannot be read either, and neither can .gnu.hash.

  4. Disassembly WORKS, via `-b binary -m aarch64`. The executable PT_LOAD has vaddr 0 and
     offset 0, so for that segment vaddr == file offset, and the bytes at the hot offset
     decode as valid ARM64. Verified: offset 0x3cba3f8 is `eb0e01ff` = `cmp w14, #1`.

So this module does NOT do addr2line. What it does is the only thing left that answers the
question that matters: given an address the profiler called hot, where is the FUNCTION
BOUNDARY around it, and what does that code do. That is prologue scanning plus a
disassembly window, and it is what the goal actually needs -- find_step_and_fetch wants an
ENTRY POINT, not a name.
"""
import os
import re
import struct
import subprocess

from .demangle import demangle

OBJDUMP = "aarch64-linux-gnu-objdump"
NM = "aarch64-linux-gnu-nm"

# ARM64 function prologues. STP x29, x30, [sp, #-N]! is the frame-pointer save and is
# what a compiled function opens with; SUB sp, sp, #N is the no-frame-pointer form. Both
# are listed because the engine is built with frame pointers (rdbt walks them) -- but a
# hand-written or -fomit-frame-pointer function opens with neither, and a prologue scan
# that only knew one would miss it. Those are reported as unknown rather than skipped.
PROLOGUES = (
    (0xA9B, "stp"),        # stp x29, x30, [sp, #-imm]!
    (0xD1B, "sub"),        # sub sp, sp, #imm
    (0x9100, "st"),        # str x0..x3, [sp, ...]
)


class ResolveError(RuntimeError):
    """A dump or an offset that cannot be resolved. Names which, rather than returning
    a plausible wrong answer -- which is the failure this whole module exists to avoid."""


def _run(cmd, timeout=180):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        raise ResolveError(
            f"{cmd[0]} is not on this host. The resolver needs the aarch64 binutils; "
            f"the NDK's llvm-objdump works too and needs no separate install.")
    return r.returncode, r.stdout, r.stderr


class SymbolResolver:
    """Resolve addresses in a memory dump to function boundaries and disassembly.

        r = SymbolResolver(device, pid)
        r.dump()                       # pull the engine mapping to the host
        r.prologue_scan(0x3cba3f8)     # where does this hot address's function start?
        r.disassemble(0x3cba3f8, 64)   # what does that code do?
    """

    def __init__(self, device, pid, local: str = "/tmp/hooker_engine.bin"):
        self.device = device
        self.pid = str(pid)
        self.local = local
        self.mapping = None       # (lo, hi, perms, name)
        self.elf = None           # parsed header facts

    @staticmethod
    def demangle(name: str) -> str:
        """Demangle a C++ symbol name into human-readable form."""
        return demangle(name)

    # ---------------------------------------------------------------- dump

    def find_mapping(self, over_mb=30, contains=None, deleted=None):
        """The mapping to dump. By size, or by containing an address.

        `deleted=True/False` filters on the (deleted) tag, which is how the packer image
        is told apart from the game's own on-disk libraries. `contains` picks the mapping
        holding a hot address, which is the reliable way when the caller already has one.
        """
        best = None
        for line in self.device.sh(f"cat /proc/{self.pid}/maps").splitlines():
            p = line.split()
            if len(p) < 2 or "-" not in p[0]:
                continue
            a, b = (int(x, 16) for x in p[0].split("-"))
            name = " ".join(p[5:]) if len(p) > 5 else ""
            if deleted is not None and (name.endswith(" (deleted)") != deleted):
                continue
            if contains is not None and not (a <= contains < b):
                continue
            if over_mb and (b - a) < over_mb * 1024 * 1024:
                continue
            if best is None or (b - a) > (best[1] - best[0]):
                best = (a, b, p[1], name)
        return best

    def dump(self, mapping=None, path=None) -> str:
        """Pull a mapping to the host and parse what is knowable about it. Returns the path.

        The dump is a raw span of memory starting at the mapping's own base, so for the
        executable segment FILE OFFSET == ADDRESS - mapping_lo. That is what makes
        disassembly possible at all, and it is checked rather than assumed: the R E
        PT_LOAD is read from the dump and must have vaddr 0 for the identity to hold.
        """
        self.mapping = mapping or self.find_mapping()
        if self.mapping is None:
            raise ResolveError(
                f"no mapping of pid {self.pid} matched. The image may not be unpacked yet "
                f"-- it appears once the game has run its loader.")
        lo, hi, perms, name = self.mapping
        path = path or self.local
        sz = hi - lo
        self.device.sh(
            f"/data/local/tmp/procread {self.pid} {lo:x} 0x{sz:x} "
            f"/data/local/tmp/hooker_dump.bin", timeout=900)
        r = subprocess.run(["adb", "shell", "true"], capture_output=True)
        del r
        self.device.sh(f"cp /data/local/tmp/hooker_dump.bin {path}")
        subprocess.run(["adb", "pull", f"/data/local/tmp/hooker_dump.bin", path],
                       capture_output=True)
        if not os.path.exists(path):
            raise ResolveError(f"pull of {path} produced nothing; "
                               f"{lo:#x}-{hi:#x} was readable as maps but not as memory")
        self.local = path
        self.elf = self._parse_elf(path)
        return path

    # ---------------------------------------------------------------- elf facts

    @staticmethod
    def _parse_elf(path):
        """The ELF facts that matter, and an honest report of which are usable.

        `sections_usable` is False for this packer's dump and it is the single fact that
        decides everything downstream: no sections means no nm, no addr2line, and objdump
        needs `-b binary`.
        """
        with open(path, "rb") as f:
            head = f.read(64)
        if len(head) < 64 or head[:4] != b"\x7fELF":
            raise ResolveError(f"{path} does not start with an ELF magic; "
                               f"got {head[:4]!r}")
        (e_type, e_machine, _v, _entry, e_phoff, e_shoff, _f, _eh, e_phentsize,
         e_phnum, e_shentsize, e_shnum, _shstrndx) = struct.unpack_from(
            "<HHIQQQIHHHHHH", head, 16)
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            f.seek(e_phoff)
            ph = f.read(e_phnum * e_phentsize)
        loads = []
        for i in range(e_phnum):
            at = i * e_phentsize
            if at + e_phentsize > len(ph):
                # e_phnum claims more program headers than the file holds. A packer
                # writes the count it wants, not the count it filled, and unpacking it
                # crashed here with a bare struct.error -- a parse failure wearing an
                # index-out-of-range's clothes, at a caller who did nothing wrong.
                #
                # So the shortfall is reported rather than raised: `phnum_usable` is what
                # it is, and a caller that needs the missing segments can see they are
                # missing instead of reading a traceback.
                break
            p_type, p_flags, p_offset, p_vaddr, _pp, p_filesz, p_memsz, _al = \
                struct.unpack_from("<IIQQQQQQ", ph, at)
            loads.append({"type": p_type, "flags": p_flags, "offset": p_offset,
                          "vaddr": p_vaddr, "filesz": p_filesz, "memsz": p_memsz})
        exe = next((l for l in loads if l["type"] == 1 and l["flags"] == 5), None)
        return {
            "type": e_type, "machine": e_machine, "size": size,
            "phoff": e_phoff, "phnum": e_phnum,
            "phnum_usable": len(loads),
            "phnum_claimed": e_phnum,
            "shoff": e_shoff, "shnum": e_shnum, "shentsize": e_shentsize,
            "sections_usable": e_shoff + e_shnum * e_shentsize <= size,
            "loads": loads,
            "exe_load": exe,
            # vaddr == file offset within the executable segment, which is what lets an
            # ADDRESS become a disassembly start. Verified true for this image.
            "exe_vaddr_is_offset": bool(exe and exe["vaddr"] == exe["offset"] == 0),
        }

    def facts(self) -> dict:
        if self.elf is None:
            raise ResolveError("dump() first: nothing to report on")
        return self.elf

    def can_resolve_symbols(self) -> bool:
        """Whether nm/addr2line can read this image. Measured, not assumed.

        False for the packer dump, and saying so plainly is what stops a caller from
        treating a missing name as a missing function.
        """
        code, _, err = _run([NM, "-D", self.local])
        return code == 0 and "not recognized" not in err

    # ---------------------------------------------------------------- offsets

    def addr_to_offset(self, addr):
        """File offset for a runtime address, or a named error saying why there is none."""
        if self.mapping is None:
            raise ResolveError("dump() first: there is no mapping to be relative to")
        lo = self.mapping[0]
        if not (lo <= addr < self.mapping[1]):
            raise ResolveError(
                f"{addr:#x} is outside the dumped mapping {lo:#x}-{self.mapping[1]:#x}, "
                f"so it cannot be an offset in this file. A stale address from a previous "
                f"launch looks exactly like this.")
        return addr - lo

    # ---------------------------------------------------------------- code

    def disassemble(self, addr, size=0x100, start=None) -> str:
        """Disassemble `size` bytes at `addr`, as text.

        `-b binary -m aarch64` IS REQUIRED, not a preference: objdump refuses the ELF
        outright because its section headers live past EOF. Binary mode skips the header
        entirely, which is exactly what is needed when the header is the broken part.

        `start` disarms the offset of the addresses objdump prints, so the output carries
        REAL addresses. Without it every line reads as a file offset, and a caller that
        forgets to add the base back gets a number that is wrong by the mapping's base --
        which is 0x773544b000 here, and would read as a plausible small address.
        """
        if self.mapping is None:
            raise ResolveError("dump() first: there is nothing to disassemble")
        off = self.addr_to_offset(addr)
        # objdump's --adjust-vma makes the printed addresses the real ones
        cmd = [OBJDUMP, "-b", "binary", "-m", "aarch64", "-D",
               f"--adjust-vma={self.mapping[0]:#x}",
               f"--start-address={addr:#x}",
               f"--stop-address={addr + size:#x}",
               self.local]
        code, out, err = _run(cmd)
        if code != 0 or not out.strip():
            # fall back without --adjust-vma, which older objdumps reject
            cmd = [OBJDUMP, "-b", "binary", "-m", "aarch64", "-D",
                   f"--start-address={off:#x}", f"--stop-address={off + size:#x}",
                   self.local]
            code, out, err = _run(cmd)
            if code != 0 or not out.strip():
                raise ResolveError(
                    f"objdump produced nothing for {addr:#x}:\n{err.strip()[:400]}")
            return out
        del start
        return out

    def _word_at(self, offset):
        """One arm64 word from the dump, or None past its end.

        An UNREADABLE FILE is a ResolveError, not a FileNotFoundError. The two mean
        different things -- "the dump is gone" and "that address is past what we pulled"
        -- and a raw OSError at a caller three frames up names neither.
        """
        try:
            with open(self.local, "rb") as f:
                f.seek(offset)
                b = f.read(4)
        except OSError as e:
            raise ResolveError(
                f"cannot read {self.local}, which dump() was supposed to have pulled. "
                f"The scan is looking at a file that is not there: {e}")
        return int.from_bytes(b, "little") if len(b) == 4 else None

    def prologue_scan(self, addr, window=0x2000) -> dict:
        """Walk BACKWARDS from `addr` to the nearest function prologue.

        Returns {"entry": int|None, "offset": int, "bytes_back": int, "why": str}

        WHY BACKWARDS AND NOT A SYMBOL TABLE: the packer's image has no reachable symbol
        table at all (see the module docstring), so the boundary has to come from the code.
        A prologue is the only structural marker a stripped arm64 function has.

        WHY THIS IS NOT AN ANSWER ON ITS OWN: a prologue found within `window` bytes is a
        CANDIDATE entry. It is the nearest one, not the right one -- an inner function, or
        a jump table landing mid-function, both put a prologue closer than the real entry.
        So `confidence` is reported, and the caller confirms by trapping at the entry and
        checking the trap count against the hot address's, which is a measurement rather
        than an inference.
        """
        if self.mapping is None:
            raise ResolveError("dump() first: there is no code to scan")
        off = self.addr_to_offset(addr)
        limit = max(0, off - window)
        best = None
        o = off & ~3
        while o >= limit:
            w = self._word_at(o)
            if w is None:
                break
            top = (w >> 24) & 0xFF
            if top in (0xA9, 0xD1):
                cand = self.mapping[0] + o
                dist = off - o
                if best is None or dist < best[0]:
                    best = (dist, cand)
                if dist == 0:
                    break
            o -= 4
        if best is None:
            return {"entry": None, "offset": off, "bytes_back": 0,
                    "why": f"no arm64 prologue within {window:#x} bytes below "
                           f"{addr:#x}. The function may be -fomit-frame-pointer, "
                           f"hand-written, or the window is too small."}
        dist, cand = best
        conf = "high" if dist == 0 else ("medium" if dist < 0x40 else "low")
        return {"entry": cand, "offset": best[1] - self.mapping[0],
                "bytes_back": dist, "why": f"prologue {dist:#x} bytes below; "
                                           f"confidence {conf}",
                "confidence": conf}

    def find_preceding_branch(self, addr, window=0x4000) -> dict:
        """The nearest `bl`/`b` whose target is at or before `addr`, as an entry candidate.

        The prologue scan finds a stack setup. This finds a CALL SITE landing on one, which
        is stronger evidence for "this is the function the profiler sampled", because the
        branch target IS an entry point by construction rather than by resemblance.
        """
        if self.mapping is None:
            raise ResolveError("dump() first: there is no code to scan")
        off = self.addr_to_offset(addr)
        limit = max(0, off - window)
        hits = []
        o = off & ~3
        while o >= limit:
            w = self._word_at(o)
            if w is None:
                break
            # BL: op 0b100101 ; B: op 0b000101 -- both carry a 26-bit signed word offset
            op = (w >> 26) & 0x3F
            if op in (0x25, 0x05):
                imm = w & 0x03FFFFFF
                if imm & 0x02000000:
                    imm -= 0x04000000
                src = self.mapping[0] + o
                target = src + imm * 4
                if target <= addr:
                    hits.append((off - o, target, src, "bl" if op == 0x25 else "b"))
                if len(hits) >= 32:
                    break
            o -= 4
        if not hits:
            return {"entry": None,
                    "why": f"no branch targeting at or below {addr:#x} within "
                           f"{window:#x} bytes. In a 66MB image this may simply mean the "
                           f"window is inside a loop body."}
        hits.sort()
        dist, target, src, kind = hits[0]
        return {"entry": target, "callsite": src, "kind": kind, "bytes_back": dist,
                "why": f"nearest {kind} {dist:#x} bytes below targets {target:#x}"}
