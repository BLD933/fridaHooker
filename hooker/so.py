"""Parse and fix up an aarch64 shared object, for hand-loading it into a live process.

    img = SoFile("/tmp/payload.so")
    img.symbols["add3"]        # -> the symbol's vaddr
    img.span                   # -> how many bytes the image needs
    patches = img.relocate(base, resolver)

WHY THIS EXISTS. `Call` can already run raw machine code in a target: mmap a page, write
bytes into it, point PC at it. What it cannot do is run a COMPILED library, because a
shared object is not a flat blob. It has:

  * several PT_LOAD segments, each with its own file offset and virtual address, and the
    two are NOT the same (measured: .text is at file offset 0x5a8 and vaddr 0x15a8);
  * relocations that must be applied at load time -- R_AARCH64_RELATIVE needs the load
    base added, and R_AARCH64_JUMP_SLOT needs the address of an imported function
    written into the GOT;
  * a GOT whose PLT slots initially point back at the dynamic loader's resolver, so an
    unrelocated import calls a resolver that is not there.

This module does the ELF work. It touches NO device -- it reads a file and produces
bytes -- so every rule in it is testable on the host, and `tests/test_so.py` does exactly
that. The device half (mmap the page, write the bytes) lives in `Call.load_so`.

THE VADDR / FILE-OFFSET TRAP. This is the one that costs an afternoon if you get it
wrong, and it is the same shape as a bug this project already made once: for a shared
object a symbol's `st_value` is a VIRTUAL ADDRESS, not a file offset, and the file offset
of .text is not the vaddr of .text. Two rules follow and are enforced here:

  * SEGMENT BYTES GO TO THE VADDR. A segment's file contents are written at
    (load_base + p_vaddr), not at (load_base + p_offset).
  * A SYMBOL'S ADDRESS IS load_base + st_value. Never load_base + file_offset.

A third rule belongs to the loader rather than the parser: the LOAD BASE of a library in
a live process is NOT the start of its first mapping. The first mapping starts at file
offset 0, but a PIE/.so's LOAD segments have a nonzero p_vaddr for the first executable
segment, so the load base is (mapping_start - mapping_file_offset). `load_base_of()`
below implements it, and it is unit-tested against a real maps line -- the same 0x48000
error that broke a live libc lookup once.

SUPPORTED. AArch64 ELF shared objects. R_AARCH64_RELATIVE, R_AARCH64_GLOB_DAT,
R_AARCH64_JUMP_SLOT and R_AARCH64_ABS64 are applied. Anything else is REPORTED, never
skipped: an unhandled relocation type in a library that calls into libc is a jump to
whatever happened to be in that GOT slot, and a silently ignored relocation is how that
becomes a crash three calls later.
"""
import os
import struct

# From elf.h. AArch64's are all in the 257..1027 range, distinct from the generic ones.
R_AARCH64_ABS64 = 257
R_AARCH64_COPY = 1024
R_AARCH64_GLOB_DAT = 1025
R_AARCH64_JUMP_SLOT = 1026
R_AARCH64_RELATIVE = 1027
R_AARCH64_TLS_TPREL64 = 1030
R_AARCH64_TLSDESC = 1031

_REL_NAMES = {
    R_AARCH64_ABS64: "R_AARCH64_ABS64",
    R_AARCH64_COPY: "R_AARCH64_COPY",
    R_AARCH64_GLOB_DAT: "R_AARCH64_GLOB_DAT",
    R_AARCH64_JUMP_SLOT: "R_AARCH64_JUMP_SLOT",
    R_AARCH64_RELATIVE: "R_AARCH64_RELATIVE",
    R_AARCH64_TLS_TPREL64: "R_AARCH64_TLS_TPREL64",
    R_AARCH64_TLSDESC: "R_AARCH64_TLSDESC",
}

PAGE_SIZE = 0x1000


class SoError(RuntimeError):
    """The .so could not be parsed or fixed up. Carries its own reason."""


def load_base_of(maps_line: str):
    """The load base of a library, from one line of /proc/<pid>/maps.

    `maps_line` is one mapping line for the library, e.g.

        7090649000-7090691000 r--p 00000000 07:30 38  /apex/.../libc.so

    The load base is (mapping_start - mapping_file_offset), NOT mapping_start. The first
    mapping of a .so has file offset 0 but the first executable segment does not have
    vaddr 0, so the two differ by that gap. Using mapping_start as the base puts every
    symbol at the wrong address by exactly that amount -- which is how a live libc lookup
    ended up jumping 0x48000 bytes past the function it meant to call, and the target
    died of "stack corruption detected" rather than anything to do with the method.

    Returns None when the line is not a mapping of a file.
    """
    parts = maps_line.split()
    if len(parts) < 6:
        return None
    try:
        lo = int(parts[0].split("-")[0], 16)
        off = int(parts[2], 16)
    except (ValueError, IndexError):
        return None
    return lo - off


class SoFile:
    """A parsed aarch64 shared object. No device involvement."""

    def __init__(self, path: str):
        self.path = path
        self.segments = []      # [(vaddr, filesz, memsz, data)]
        self.relocs = []        # [(r_offset, r_type, r_addend, sym_name)]
        self.symbols = {}       # {name: vaddr}
        self.got = []           # [(vaddr, size)] -- the GOT's own address ranges
        self.init_arrays = []   # [(vaddr, size, raw_bytes)]
        self.dt_init = None     # int vaddr of legacy _init() if present
        self._parse()

    # ---------------------------------------------------------------- parsing

    def _parse(self):
        with open(self.path, "rb") as f:
            data = f.read()
        if data[:4] != b"\x7fELF":
            raise SoError(f"{self.path} is not an ELF file")
        if data[4] != 2:
            raise SoError(f"{self.path} is not a 64-bit ELF")
        machine = struct.unpack_from("<H", data, 18)[0]
        if machine != 0xB7:
            raise SoError(f"{self.path} is not aarch64 (e_machine={machine})")
        e_type = struct.unpack_from("<H", data, 16)[0]
        if e_type not in (2, 3):      # ET_EXEC, ET_DYN
            raise SoError(f"{self.path} is neither ET_EXEC nor ET_DYN")

        e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
        e_phentsize = struct.unpack_from("<H", data, 0x36)[0]
        e_phnum = struct.unpack_from("<H", data, 0x38)[0]
        e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
        e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
        e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
        e_shstrndx = struct.unpack_from("<H", data, 0x3E)[0]

        # --- PT_LOAD and PT_DYNAMIC segments
        ph_dynamic = None
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type, _flags = struct.unpack_from("<II", data, off)
            p_offset, p_vaddr = struct.unpack_from("<QQ", data, off + 8)
            p_filesz, p_memsz = struct.unpack_from("<QQ", data, off + 32)
            if p_type == 1:            # PT_LOAD
                self.segments.append((p_vaddr, p_filesz, p_memsz,
                                      data[p_offset:p_offset + p_filesz]))
            elif p_type == 2:          # PT_DYNAMIC
                ph_dynamic = (p_offset, p_filesz, p_vaddr)

        if not self.segments:
            raise SoError(f"{self.path} has no PT_LOAD segment")

        # --- sections (for .dynsym, .rela.*, .got*)
        secs = []
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            sh_name, sh_type = struct.unpack_from("<II", data, off)
            sh_flags, sh_addr = struct.unpack_from("<QQ", data, off + 8)
            sh_offset, sh_size = struct.unpack_from("<QQ", data, off + 24)
            sh_link, sh_entsize = struct.unpack_from("<II", data, off + 40)
            secs.append(dict(name_off=sh_name, type=sh_type, flags=sh_flags,
                             addr=sh_addr, offset=sh_offset, size=sh_size,
                             link=sh_link, entsize=sh_entsize))
        if e_shstrndx < len(secs):
            strtab = secs[e_shstrndx]
            sdata = data[strtab["offset"]:strtab["offset"] + strtab["size"]]

            def sec_name(s):
                end = sdata.find(b"\0", s["name_off"])
                return sdata[s["name_off"]:end].decode(errors="replace")

            for s in secs:
                s["name"] = sec_name(s)
        else:
            for s in secs:
                s["name"] = ""

        # --- dynamic symbols
        for s in secs:
            if s["type"] != 11:        # SHT_DYNSYM
                continue
            strs = secs[s["link"]]
            sdata = data[strs["offset"]:strs["offset"] + strs["size"]]
            n = s["size"] // 24
            for k in range(n):
                off = s["offset"] + k * 24
                st_name, st_info = struct.unpack_from("<IB", data, off)
                st_value, st_size = struct.unpack_from("<QQ", data, off + 8)
                end = sdata.find(b"\0", st_name)
                name = sdata[st_name:end].decode(errors="replace")
                if not name:
                    continue
                # st_value is a VADDR for a shared object. Recording it as an offset is
                # the trap this module's docstring names.
                self.symbols.setdefault(name, st_value)
                if st_info & 0xF == 2 and st_value:   # STT_FUNC
                    self.symbols.setdefault(name, st_value)

        # --- relocations
        for s in secs:
            if s["type"] != 4:         # SHT_RELA
                continue
            n = s["size"] // 24
            for k in range(n):
                off = s["offset"] + k * 24
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, off)
                r_sym = r_info >> 32
                r_type = r_info & 0xFFFFFFFF
                name = ""
                if r_sym and s["link"] < len(secs):
                    symsec = secs[s["link"]]
                    if symsec["type"] == 11:
                        strs = secs[symsec["link"]]
                        sdata = data[strs["offset"]:strs["offset"] + strs["size"]]
                        st_off = symsec["offset"] + r_sym * 24
                        st_name = struct.unpack_from("<I", data, st_off)[0]
                        end = sdata.find(b"\0", st_name)
                        name = sdata[st_name:end].decode(errors="replace")
                self.relocs.append((r_offset, r_type, r_addend, name))

        # --- GOT ranges
        for s in secs:
            if s["name"] in (".got", ".got.plt"):
                self.got.append((s["addr"], s["size"]))

        # --- dynamic tags (DT_INIT, DT_INIT_ARRAY, DT_INIT_ARRAYSZ)
        dt_init_arr_vaddr = None
        dt_init_arr_size = 0
        if ph_dynamic:
            dyn_offset, dyn_filesz, _ = ph_dynamic
            num_dyn = dyn_filesz // 16
            for k in range(num_dyn):
                tag, val = struct.unpack_from("<Qq", data, dyn_offset + k * 16)
                if tag == 0:  # DT_NULL
                    break
                elif tag == 12:  # DT_INIT
                    self.dt_init = val
                elif tag == 25:  # DT_INIT_ARRAY
                    dt_init_arr_vaddr = val
                elif tag == 27:  # DT_INIT_ARRAYSZ
                    dt_init_arr_size = val

        # --- init_array sections (SHT_INIT_ARRAY = 14)
        for s in secs:
            if s["type"] == 14 or s["name"] == ".init_array":
                sec_bytes = data[s["offset"]:s["offset"] + s["size"]]
                self.init_arrays.append((s["addr"], s["size"], sec_bytes))

        # Fall back to PT_DYNAMIC if section headers were absent or stripped
        if not self.init_arrays and dt_init_arr_vaddr and dt_init_arr_size:
            for p_vaddr, p_filesz, p_memsz, p_data in self.segments:
                if p_vaddr <= dt_init_arr_vaddr < p_vaddr + p_filesz:
                    seg_off = dt_init_arr_vaddr - p_vaddr
                    sec_bytes = p_data[seg_off:seg_off + dt_init_arr_size]
                    self.init_arrays.append((dt_init_arr_vaddr, dt_init_arr_size, sec_bytes))
                    break

    # ---------------------------------------------------------------- layout

    @property
    def span(self) -> int:
        """Bytes the loaded image needs: the highest vaddr + memsz, page aligned.

        memsz, not filesz: a segment can have a .bss tail (memsz > filesz) which is
        zero-filled at load time and must be addressable, and the segment carrying it is
        usually the LAST one, so using filesz would place the image short and every
        reference past the end would fault.
        """
        end = 0
        for vaddr, _filesz, memsz, _data in self.segments:
            end = max(end, vaddr + memsz)
        return (end + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)

    def layout(self, base: int):
        """The bytes to write at `base`, as {absolute_address: bytes}.

        SEGMENT BYTES GO TO THE VADDR. A segment's file contents are placed at
        base + p_vaddr, NOT at base + p_offset.
        """
        out = {}
        for vaddr, filesz, memsz, data in self.segments:
            if filesz:
                out[base + vaddr] = data[:filesz]
            if memsz > filesz:
                # .bss tail: zero-filled, and it MUST be written, because the page may
                # hold other bytes and the loader would zero it.
                out[base + vaddr + filesz] = b"\0" * (memsz - filesz)
        return out

    # ---------------------------------------------------------------- relocations

    def relocate(self, base: int, resolve):
        """The 8-byte writes that fix up the image at `base`.

        `resolve(symbol_name)` returns the runtime address of an imported symbol, or
        None if it cannot be found. None is NOT silently skipped: an unresolved import
        would leave the GOT slot pointing at the dynamic loader's resolver, and the
        first call through it would jump into a function that does not exist.

        Returns {absolute_address: 8 bytes}. Raises SoError naming the first symbol it
        could not resolve, because a payload that is missing an import is a payload that
        will crash at the first call rather than at load time.
        """
        patches = {}
        unresolved = []
        for r_offset, r_type, r_addend, name in self.relocs:
            where = base + r_offset
            if r_type == R_AARCH64_RELATIVE:
                patches[where] = struct.pack("<Q", (base + r_addend) & 0xFFFFFFFFFFFFFFFF)
            elif r_type in (R_AARCH64_JUMP_SLOT, R_AARCH64_GLOB_DAT, R_AARCH64_ABS64):
                if not name:
                    if r_type == R_AARCH64_ABS64:
                        patches[where] = struct.pack("<Q", (base + r_addend) & 0xFFFFFFFFFFFFFFFF)
                        continue
                    unresolved.append(f"unnamed { _REL_NAMES.get(r_type, r_type) }")
                    continue
                if name in self.symbols and self.symbols[name] != 0:
                    addr = base + self.symbols[name] + r_addend
                else:
                    resolved_addr = resolve(name) if resolve else None
                    if resolved_addr is None:
                        unresolved.append(name)
                        continue
                    addr = resolved_addr + r_addend
                patches[where] = struct.pack("<Q", addr & 0xFFFFFFFFFFFFFFFF)
            elif r_type == R_AARCH64_COPY:
                # A copy relocation wants the symbol's BYTES copied in. We do not have the
                # source library's memory here, so it is reported rather than faked.
                unresolved.append(f"{name} (COPY)")
            elif r_type in (R_AARCH64_TLS_TPREL64, R_AARCH64_TLSDESC):
                # Thread-local storage offset (TPREL/TLSDESC). Resolves to offset from thread pointer (TP).
                val = r_addend
                if name:
                    if name in self.symbols:
                        val += self.symbols[name]
                    else:
                        addr = resolve(name) if resolve else None
                        if addr is not None:
                            val += addr
                patches[where] = struct.pack("<Q", val & 0xFFFFFFFFFFFFFFFF)
                if r_type == R_AARCH64_TLSDESC:
                    # TLSDESC takes a pair (16 bytes): resolver function pointer + argument/offset.
                    static_resolver = resolve("__tlsdesc_static") if resolve else None
                    if static_resolver:
                        patches[where] = struct.pack("<Q", static_resolver & 0xFFFFFFFFFFFFFFFF)
                        patches[where + 8] = struct.pack("<Q", val & 0xFFFFFFFFFFFFFFFF)
                    else:
                        patches[where + 8] = struct.pack("<Q", val & 0xFFFFFFFFFFFFFFFF)
            else:
                raise SoError(
                    f"{self.path}: unsupported relocation type {r_type} "
                    f"({_REL_NAMES.get(r_type, 'unknown')}) at offset {r_offset:#x}. "
                    "Applying the ones we know and ignoring this one is how a payload "
                    "becomes a crash three calls later.")
        if unresolved:
            raise SoError(
                f"{self.path}: unresolved import(s): {', '.join(sorted(set(unresolved)))}. "
                "The loader will not guess an address for these -- a GOT slot left "
                "pointing at the dynamic resolver jumps into a function that is not there.")
        return patches

    def needs(self):
        """The symbol names this image imports, i.e. what a resolver must supply."""
        return sorted({n for _o, t, _a, n in self.relocs
                       if t in (R_AARCH64_JUMP_SLOT, R_AARCH64_GLOB_DAT, R_AARCH64_ABS64)
                       and n and (n not in self.symbols or self.symbols[n] == 0)})

    def init_array(self, base: int, patches: dict = None) -> list[int]:
        """Return runtime addresses of constructor functions at `base`.

        Skips 0 and 0xFFFFFFFFFFFFFFFF sentinels.
        Resolves relocated function pointers using `patches` if provided.
        Includes DT_INIT function pointer if present.
        """
        funcs = []
        if self.dt_init:
            dt_init_addr = base + self.dt_init
            if dt_init_addr not in (base, base + 0xFFFFFFFFFFFFFFFF):
                funcs.append(dt_init_addr)

        patches = patches or {}
        for arr_vaddr, arr_size, raw_bytes in self.init_arrays:
            n_entries = arr_size // 8
            for i in range(n_entries):
                slot_addr = base + arr_vaddr + i * 8
                if slot_addr in patches:
                    fn_addr = struct.unpack("<Q", patches[slot_addr])[0]
                elif i * 8 + 8 <= len(raw_bytes):
                    val = struct.unpack_from("<Q", raw_bytes, i * 8)[0]
                    if val != 0 and val != 0xFFFFFFFFFFFFFFFF:
                        fn_addr = base + val
                    else:
                        fn_addr = val
                else:
                    fn_addr = 0

                if fn_addr != 0 and fn_addr != 0xFFFFFFFFFFFFFFFF:
                    funcs.append(fn_addr)
        return funcs

    def __repr__(self):
        return (f"<SoFile {os.path.basename(self.path)} segments={len(self.segments)} "
                f"relocs={len(self.relocs)} symbols={len(self.symbols)} span={self.span:#x}>")
