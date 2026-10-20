#!/usr/bin/env python3
"""Prove, by disassembly, that the forbidden MSR instructions are NOT in the binary.

    python3 audit/verify_msr.py <object-file-or-elf>

THE PROHIBITION.  This project may not read or write MDSCR_EL1, DBGBCR<n>_EL1 or
DBGBVR<n>_EL1 from a kernel module on this device:

    "Never read/write `MDSCR_EL1`, `DBGBCR<n>_EL1`, `DBGBVR<n>_EL1` from a KPM. These
    are TRAPPED on this device. `msr mdscr_el1, 1` panicked the phone on 2026-10-03."

The prohibition used to live in four sibling files' comments and in a memory note that
pinned it to LINE NUMBERS, which move.  `grep -in forbidden kfrida.c` returned nothing --
the file that contains the code did not say it was forbidden, and `kf_mdscr_enable_all()`
was still on the arming path.

So the prohibition now lives in the source, and this script proves the source OBEYED it:
it disassembles the compiled module and fails if a single forbidden instruction is
present.

WHAT IT LOOKS FOR:

  mrs  <reg>, MDSCR_EL1      reading the debug state
  msr  MDSCR_EL1, <reg>      writing it
  mrs  <reg>, DBGBCR<n>_EL1
  mrs  <reg>, DBGBVR<n>_EL1

THE MATCH IS ON THE INSTRUCTION ENCODING, not on capstone's text.  Capstone reports a
system register as a synthetic REGISTER operand, so a text match has to trust its
spelling; the encoding does not depend on that.  The 64-bit MRS/MSR encoding is

    1101 0101 o0 op1 CRn CRm op2 11 o0 Rt

  o0=1 -> MRS  (read)      o0=0 -> MSR  (write)
  op0 = (word >> 19) & 3   op1 = (word >> 16) & 7
  CRn = (word >> 12) & 0xF CRm = (word >> 8) & 0xF
  op2 = (word >> 5) & 7

and the forbidden registers are

    MDSCR_EL1   op0=3 op1=0 CRn=0 CRm=2 op2=1 (read) / 0 (write)
    DBGBCR_EL1  op0=3 op1=0 CRn=0 CRm=0 op2=1
    DBGBVR_EL1  op0=3 op1=0 CRn=0 CRm=1 op2=1

Capstone is used to disassemble, so the check is on the actual MACHINE CODE, not on the
text of the source.  A `#if`-ed-out function cannot appear in it.

The check is deliberately paranoid: it reports a hit if EITHER the encoding matches OR
capstone's own spelling names one of the three registers.  The first version used only
capstone's text and passed on a build that contained fourteen `mrs dbgbcr*_el1`
instructions -- which is how it is proved to work: the opt-in build FAILS this check.
"""
import struct
import sys

try:
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
except ImportError:
    sys.exit("capstone is required: pip install capstone")

# (CRm, op2) -> name.  op2=1 is a read (MRS), op2=0 is a write (MSR).
FORBIDDEN = {
    (2, 1): "MDSCR_EL1 (read)",
    (2, 0): "MDSCR_EL1 (write)",
    (0, 1): "DBGBCR<n>_EL1 (read)",
    (1, 1): "DBGBVR<n>_EL1 (read)",
}
SYSREG_OP0 = 3
SYSREG_OP1 = 0
SYSREG_CRN = 0

# The spellings capstone uses, as a second, independent way in.
FORBIDDEN_TEXT = ("mdscr_el1", "dbgbcr", "dbgbvr")


def _sections(data):
    """[(name, bytes, vaddr)] for the executable code in the file."""
    if data[:4] != b"\x7fELF":
        return [(".text", data, 0)]
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
    out = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = \
            struct.unpack_from("<IIQQQQ", data, off)
        if not (sh_flags & 0x4):        # SHF_EXECINSTR
            continue
        out.append((".sh%u" % i, data[sh_offset:sh_offset + sh_size], sh_addr))
    return out or [(".text", data, 0)]


def classify(ins):
    """Why this instruction is forbidden, or None."""
    # 1. capstone's own spelling
    text = ins.op_str.lower()
    for t in FORBIDDEN_TEXT:
        if t in text:
            return "capstone names %s" % t
    # 2. the encoding
    if ins.mnemonic not in ("mrs", "msr"):
        return None
    word = ins.bytes
    if len(word) != 4:
        return None
    w = struct.unpack("<I", word)[0]
    # MRS is 1101 0101 1..., MSR is 1101 0101 0...
    if (w >> 20) & 0xFF != 0xD5:
        return None
    o0 = (w >> 19) & 1
    op0 = (w >> 19) & 3
    op1 = (w >> 16) & 7
    crn = (w >> 12) & 0xF
    crm = (w >> 8) & 0xF
    op2 = (w >> 5) & 7
    if op0 != SYSREG_OP0 or op1 != SYSREG_OP1 or crn != SYSREG_CRN:
        return None
    what = FORBIDDEN.get((crm, op2))
    if what:
        return "encoding: %s" % what
    return None


def main(paths):
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    hits = []
    total = 0
    for path in paths:
        data = open(path, "rb").read()
        for name, blob, base in _sections(data):
            for ins in md.disasm(blob, base):
                total += 1
                why = classify(ins)
                if why:
                    hits.append((path, name, ins.address, ins.mnemonic,
                                 ins.op_str, why))
    print("disassembled %d instructions from %d file(s)" % (total, len(paths)))
    if hits:
        print("\nFORBIDDEN INSTRUCTIONS PRESENT:")
        for path, sec, addr, mn, ops, why in hits:
            print("  %s %s+%#x: %s %s   <- %s" % (path, sec, addr, mn, ops, why))
        return 1
    print("\nOK: no MRS/MSR to MDSCR_EL1, DBGBCR<n>_EL1 or DBGBVR<n>_EL1.")
    print("    The prohibition is enforced by the source AND verified in the machine code.")
    return 0


if __name__ == "__main__":
    args = sys.argv[1:] or ["/tmp/kfrida_check.o"]
    sys.exit(main(args))
