"""Automated Signature & Unique AOB Pattern Generator (SigMaker).

Creates shortest unique byte signatures with relocation-independent operand masking
for ARM64 native binaries (pure C, C++, Rust, Unreal, Unity).

    sig = hook.make_sig(func_addr)
    print(sig)
    # Output: "FD 7B 01 A9 ?? ?? ?? ?? E0 03 00 91"

    # On future game update / ASLR shift:
    new_func_addr = hook.find_sig(sig)
"""
from __future__ import annotations

import itertools
import re
from dataclasses import dataclass
from typing import Any

from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs

_CS = None


def _get_cs() -> Cs:
    global _CS
    if _CS is None:
        _CS = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    return _CS


@dataclass(frozen=True)
class Signature:
    """A unique Array-Of-Bytes (AOB) signature for locating code."""
    pattern: str
    length: int
    instruction_count: int
    target_addr: int = 0
    module_name: str | None = None
    offset_in_module: int | None = None
    c_bytes: str = ""
    c_mask: str = ""
    matches: int = 1

    def to_regex(self) -> re.Pattern:
        """Pre-compiled regex pattern for fast byte scanning."""
        return aob_to_regex(self.pattern)

    def __str__(self) -> str:
        return self.pattern

    def __repr__(self) -> str:
        mod = f" in {self.module_name}" if self.module_name else ""
        return f"Signature('{self.pattern}', len={self.length}, insns={self.instruction_count}{mod})"


def aob_to_regex(aob_str: str) -> re.Pattern:
    """Convert an AOB string with '??' wildcards into a compiled regex."""
    tokens = aob_str.strip().split()
    parts = []
    for tok in tokens:
        if tok in ("??", "?", "xx", "x"):
            parts.append(b".")
        else:
            parts.append(re.escape(bytes.fromhex(tok)))
    return re.compile(b"".join(parts), re.DOTALL)


def mask_instruction(
    insn: Any,
    mask_calls: bool = True,
    mask_branches: bool = True,
    mask_adrp: bool = True,
) -> tuple[bytes, bytes, str]:
    """Analyze an ARM64 instruction and apply relocation wildcard masking.

    Returns:
        (pat_bytes, mask_bytes, aob_str)
    """
    m = insn.mnemonic.lower()
    raw = bytes(insn.bytes)

    # 1. Branch with link (calls): volatile target address
    if mask_calls and m in ("bl", "blr"):
        return b"\x00" * 4, b"\x00" * 4, "?? ?? ?? ??"

    # 2. Unconditional and conditional branches
    if mask_branches and (m == "b" or m.startswith("b.") or m in ("cbz", "cbnz", "tbz", "tbnz")):
        return b"\x00" * 4, b"\x00" * 4, "?? ?? ?? ??"

    # 3. ADRP: PC-relative page addressing for global/GOT data
    if mask_adrp and m == "adrp":
        return b"\x00" * 4, b"\x00" * 4, "?? ?? ?? ??"

    # 4. Standard non-volatile instruction (stp, ldp, mov, add, sub, ldr, str, etc.)
    aob = f"{raw[0]:02X} {raw[1]:02X} {raw[2]:02X} {raw[3]:02X}"
    return raw, b"\xff" * 4, aob


class SigMaker:
    """Automated pattern signature generator and resolver."""

    def __init__(self, mem: Any = None, modules: Any = None, hook: Any = None):
        self.mem = mem
        self.modules = modules
        self.hook = hook

    def make_signature(
        self,
        addr: int,
        max_length: int = 128,
        mask_calls: bool = True,
        mask_branches: bool = True,
        mask_adrp: bool = True,
        text_bytes: bytes | None = None,
        text_base: int = 0,
    ) -> Signature:
        """Generate the shortest unique signature starting from addr.

        Args:
            addr: Function or code entry address.
            max_length: Maximum pattern length in bytes (default 128 = 32 insns).
            mask_calls: Wildcard immediate call offsets (bl).
            mask_branches: Wildcard branch targets (b, b.cond, cbz).
            mask_adrp: Wildcard ADRP page offsets.
            text_bytes: Target .text segment bytes (if None, pulled from hook/device).
            text_base: Base virtual address of text_bytes.

        Returns:
            Signature instance matching exactly 1 location in text_bytes.
        """
        cs = _get_cs()

        # 1. Acquire target .text bytes and base address if not provided
        mod_name = None
        off_in_mod = None

        if text_bytes is None:
            if not self.hook:
                raise ValueError("SigMaker requires either hook or explicit text_bytes")

            p = self.hook.pid
            text_range = self.hook.device.text_range(p)
            text_base = text_range[0]
            dump_file = self.hook.device.dump_text(p)
            with open(dump_file, "rb") as f:
                text_bytes = f.read()

        # Check module containment if modules are available
        modules = self.modules or (getattr(self.hook, "modules", None) if self.hook else None)
        if modules:
            m = modules.module(addr)
            if m:
                mod_name = m.name
                off_in_mod = m.offset(addr)

        # 2. Extract candidate code window
        if text_base <= addr < text_base + len(text_bytes):
            code_off = addr - text_base
            code_bytes = text_bytes[code_off : code_off + max_length]
        elif self.mem and hasattr(self.mem, "read"):
            code_bytes = self.mem.read(addr, max_length)
            if not code_bytes:
                raise ValueError(f"Could not read memory at {addr:#x}")
        elif isinstance(self.mem, dict):
            buf = bytearray()
            for off in range(0, max_length, 4):
                chunk = self.mem.get(addr + off, b"\x00" * 4)
                buf.extend(chunk[:4])
            code_bytes = bytes(buf)
        else:
            raise ValueError(f"Target address {addr:#x} is outside provided text segment ({text_base:#x})")

        instructions = list(cs.disasm(code_bytes, addr))
        if not instructions:
            raise ValueError(f"Disassembler found 0 instructions at {addr:#x}")

        # 3. Incrementally expand instructions to find shortest unique match
        aob_tokens: list[str] = []
        c_bytes_parts: list[str] = []
        c_mask_parts: list[str] = []
        best_sig = None

        for count, insn in enumerate(instructions, 1):
            p, m, aob = mask_instruction(
                insn,
                mask_calls=mask_calls,
                mask_branches=mask_branches,
                mask_adrp=mask_adrp,
            )
            aob_tokens.extend(aob.split())
            for b_byte, m_byte in zip(p, m):
                if m_byte == 0xFF:
                    c_bytes_parts.append(f"\\x{b_byte:02X}")
                    c_mask_parts.append("x")
                else:
                    c_bytes_parts.append("\\x00")
                    c_mask_parts.append("?")

            pattern_str = " ".join(aob_tokens)
            rx = aob_to_regex(pattern_str)

            # Test matches across .text (early-out if > 1 match)
            first_matches = list(itertools.islice(rx.finditer(text_bytes), 2))
            n_matches = len(first_matches)

            sig = Signature(
                pattern=pattern_str,
                length=len(aob_tokens),
                instruction_count=count,
                target_addr=addr,
                module_name=mod_name,
                offset_in_module=off_in_mod,
                c_bytes="".join(c_bytes_parts),
                c_mask="".join(c_mask_parts),
                matches=n_matches,
            )

            if n_matches == 1:
                return sig

            best_sig = sig

        # If not uniquely resolved within max_length, return best found candidate
        return best_sig

    def find_signature(
        self,
        sig: str | Signature,
        text_bytes: bytes | None = None,
        text_base: int = 0,
    ) -> int:
        """Locate the single matching address for a signature in the target text.

        Raises:
            ValueError: If signature has 0 matches or is ambiguous (> 1 match).
        """
        matches = self.find_all(sig, text_bytes=text_bytes, text_base=text_base)
        if not matches:
            raise ValueError(f"Signature '{sig}' not found in target text segment")
        if len(matches) > 1:
            locs = ", ".join(f"{m:#x}" for m in matches[:3])
            raise ValueError(f"Signature is ambiguous: matches {len(matches)} locations ({locs}...)")
        return matches[0]

    def find_all(
        self,
        sig: str | Signature,
        text_bytes: bytes | None = None,
        text_base: int = 0,
    ) -> list[int]:
        """Find all addresses matching the signature in the text segment."""
        if text_bytes is None:
            if not self.hook:
                raise ValueError("find_all requires either hook or explicit text_bytes")
            p = self.hook.pid
            text_range = self.hook.device.text_range(p)
            text_base = text_range[0]
            dump_file = self.hook.device.dump_text(p)
            with open(dump_file, "rb") as f:
                text_bytes = f.read()

        pat = sig.pattern if isinstance(sig, Signature) else sig
        rx = aob_to_regex(pat)
        return [text_base + m.start() for m in rx.finditer(text_bytes)]
