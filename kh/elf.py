"""Resolve an ELF virtual address to a live address in a running process.

The trap this exists to avoid: a static Android binary has
`LOAD off=0x187c0 vaddr=0x2197c0`, so vaddr != file offset, and the mapping's
reported file offset is a page-rounded prefix rather than the segment's. Use
the program headers, never arithmetic on the vaddr.
"""

from __future__ import annotations

import os
import struct
import subprocess
import tempfile

from .device import adb_path, DEFAULT_SERIAL, run, run_text

# p_type == PT_LOAD
_PT_LOAD = 1

# enough to cover e_phoff + the program header table of any sane binary
HEAD_BYTES = 1 << 18


class ElfError(ValueError):
    pass


def pull_head(path: str, *, serial: str | None = None, head_bytes: int = HEAD_BYTES) -> bytes:
    """Fetch the first `head_bytes` of a device file, byte-exact.

    `adb pull` is binary-safe; `adb exec-out su -c 'dd ...'` is not.
    """
    argv = [adb_path(), *(["-s", serial or DEFAULT_SERIAL] if (serial or DEFAULT_SERIAL) else [])]
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run([*argv, "pull", path, tmp], check=True, capture_output=True)
        local = os.path.join(tmp, os.path.basename(path))
        with open(local, "rb") as f:
            return f.read(head_bytes)


def _align_elf(blob: bytes) -> bytes:
    """Strip any junk before the ELF magic.

    `adb exec-out su -c ...` can prepend a short banner (scudo/recycling noise)
    on some invocations, so the magic is not always at offset 0. Real ELF
    headers are page-aligned in practice; a banner is a handful of bytes.
    """
    if blob[:4] == b"\x7fELF":
        return blob
    idx = blob.find(b"\x7fELF", 0, 256)
    if idx < 0:
        raise ElfError("no ELF magic in the first 256 bytes")
    return blob[idx:]


def program_headers(blob: bytes) -> list[tuple[int, int, int, int, int]]:
    """[(offset, vaddr, filesz, memsz, flags)] for each PT_LOAD."""
    blob = _align_elf(blob)
    if blob[4] != 2:
        raise ElfError("only ELF64 is supported")

    e_phoff = struct.unpack_from("<Q", blob, 0x20)[0]
    e_phentsize = struct.unpack_from("<H", blob, 0x36)[0]
    e_phnum = struct.unpack_from("<H", blob, 0x38)[0]

    out = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + 56 > len(blob):
            break
        p_type = struct.unpack_from("<I", blob, off)[0]
        if p_type != _PT_LOAD:
            continue
        p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz = struct.unpack_from(
            "<QQQQQ", blob, off + 8
        )
        flags = struct.unpack_from("<I", blob, off + 4)[0]
        out.append((p_offset, p_vaddr, p_filesz, p_memsz, flags))
    return out


def vaddr_to_file_offset(blob: bytes, vaddr: int) -> int:
    """Map a vaddr to its file offset using the program headers."""
    for p_offset, p_vaddr, p_filesz, _memsz, _flags in program_headers(blob):
        if p_vaddr <= vaddr < p_vaddr + p_filesz:
            return p_offset + (vaddr - p_vaddr)
    raise ElfError(f"vaddr {vaddr:#x} is not in any PT_LOAD segment")


def segment_for(blob: bytes, vaddr: int):
    """The PT_LOAD segment containing vaddr, or None."""
    for seg in program_headers(blob):
        p_offset, p_vaddr, p_filesz, p_memsz, flags = seg
        if p_vaddr <= vaddr < p_vaddr + p_memsz:
            return seg
    return None


class MappedElf:
    """A binary on the device, resolvable against a live process's maps."""

    def __init__(self, path: str, *, serial: str | None = None):
        """Load a device binary's headers.

        Uses `adb pull`, NOT `adb exec-out`: exec-out through `su -c` is not
        binary-safe and inserts stray \\r bytes, which silently corrupts every
        header field past the magic.
        """
        self.path = path
        self.serial = serial
        self.blob = pull_head(path, serial=serial)
        if self.blob[:4] != b"\x7fELF":
            raise ElfError(f"{path} did not return an ELF header")

    def live(self, vaddr: int, maps_text: str) -> int:
        """Live address of `vaddr` given a /proc/<pid>/maps dump.

        The mapping is chosen by its FILE OFFSET range, not by name alone:
        one file is typically mapped several times (read-only headers, then
        the executable segment) and only the one whose offset range covers
        this vaddr is right.
        """
        seg = segment_for(self.blob, vaddr)
        if seg is None:
            raise ElfError(f"vaddr {vaddr:#x} is not in any PT_LOAD segment")
        p_offset, p_vaddr, _filesz, p_memsz, _flags = seg
        want = p_offset + (vaddr - p_vaddr)

        for line in maps_text.splitlines():
            parts = line.split()
            if len(parts) < 6 or parts[-1] != self.path:
                continue
            lo, hi = (int(x, 16) for x in parts[0].split("-"))
            file_off = int(parts[2], 16)
            # A file-backed mapping covers [file_off, file_off + size). A
            # .bss mapping has no file offset (shown as 0) but still covers
            # the tail of the segment, so fall back to size for those.
            if file_off <= want < file_off + (hi - lo):
                return lo + (want - file_off)

        # .bss / anonymous tail: find the mapping that contains the address
        # by converting through each mapping's own offset.
        for line in maps_text.splitlines():
            parts = line.split()
            if len(parts) < 6 or parts[-1] != self.path:
                continue
            lo, hi = (int(x, 16) for x in parts[0].split("-"))
            file_off = int(parts[2], 16)
            mapped = lo + (want - file_off)
            if lo <= mapped < hi:
                return mapped

        raise ElfError(
            f"no mapping of {self.path} covers file offset {want:#x} "
            f"(vaddr {vaddr:#x}); is the right build loaded?"
        )

    def read(self, vaddr: int, length: int, pid: int) -> bytes:
        """Read live memory for a file vaddr."""
        maps = run_text(f"cat /proc/{pid}/maps", serial=self.serial)
        live = self.live(vaddr, maps)
        return run(
            f"dd if=/proc/{pid}/mem bs=1 iflag=skip_bytes,count_bytes "
            f"skip={live} count={length} 2>/dev/null",
            serial=self.serial,
        )