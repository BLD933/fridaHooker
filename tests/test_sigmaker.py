"""Tests for Automated SigMaker (hooker/sigmaker.py)."""
import pytest
from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs
from hooker.sigmaker import SigMaker, Signature, aob_to_regex, mask_instruction


def test_mask_instruction():
    cs = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)

    # 1. Non-volatile instructions: stp, mov
    insns = list(cs.disasm(bytes.fromhex("fd7bbda9e0030091"), 0x1000))
    p, m, aob = mask_instruction(insns[0])
    assert aob == "FD 7B BD A9"
    assert m == b"\xff\xff\xff\xff"

    p, m, aob = mask_instruction(insns[1])
    assert aob == "E0 03 00 91"
    assert m == b"\xff\xff\xff\xff"

    # 2. Volatile instructions: bl, b, adrp
    insns_vol = list(cs.disasm(bytes.fromhex("000000940000001400000090"), 0x2000))
    # bl
    _, m_bl, aob_bl = mask_instruction(insns_vol[0])
    assert aob_bl == "?? ?? ?? ??"
    assert m_bl == b"\x00\x00\x00\x00"

    # b
    _, m_b, aob_b = mask_instruction(insns_vol[1])
    assert aob_b == "?? ?? ?? ??"
    assert m_b == b"\x00\x00\x00\x00"

    # adrp
    _, m_adrp, aob_adrp = mask_instruction(insns_vol[2])
    assert aob_adrp == "?? ?? ?? ??"
    assert m_adrp == b"\x00\x00\x00\x00"


def test_aob_to_regex():
    aob = "FD 7B ?? A9 ?? ?? ?? 91"
    rx = aob_to_regex(aob)
    data = bytes.fromhex("fd7b55a900000091")
    assert rx.match(data) is not None

    mismatch = bytes.fromhex("fd7c55a900000091")
    assert rx.match(mismatch) is None


def test_sigmaker_candidate_expansion_and_uniqueness():
    # Construct a synthetic .text segment of 4KB
    text = bytearray(b"\x00" * 4096)

    # Common prologue (8 bytes): stp x29, x30, [sp, #-0x30]!; mov x29, sp
    common_prologue = bytes.fromhex("fd7bbda9fd030091")

    # Function 1 at 0x100:
    # common_prologue (8B) + bl #0x1234 (4B) + ldr x0, [x19, #0x28] (4B)
    fn1 = common_prologue + bytes.fromhex("20000094601640f9")
    text[0x100 : 0x100 + len(fn1)] = fn1

    # Function 2 at 0x200 (our target):
    # common_prologue (8B) + bl #0x5678 (4B) + add x0, x0, #0x42 (4B)
    fn2 = common_prologue + bytes.fromhex("4000009400080191")
    text[0x200 : 0x200 + len(fn2)] = fn2

    # Function 3 at 0x300:
    # common_prologue (8B) + bl #0x9999 (4B) + sub x0, x0, #1 (4B)
    fn3 = common_prologue + bytes.fromhex("80000094000400d1")
    text[0x300 : 0x300 + len(fn3)] = fn3

    # SigMaker should expand:
    # - 4 bytes: matches 3 functions
    # - 8 bytes: matches 3 functions
    # - 12 bytes: matches 3 functions (because `bl` offset is wildcarded)
    # - 16 bytes: unique to Function 2 (ends with add x0, x0, #0x42)!
    sm = SigMaker()
    sig = sm.make_signature(0x200, text_bytes=bytes(text), text_base=0)

    assert sig.length == 16
    assert sig.instruction_count == 4
    assert sig.matches == 1
    assert sig.pattern.startswith("FD 7B BD A9 FD 03 00 91 ?? ?? ?? ??")
    assert sig.pattern.endswith("00 08 01 91")
    assert sig.c_mask == "xxxxxxxx????xxxx"


def test_find_signature_relocated():
    # Test resolving signature in a newly shifted memory buffer
    text_v1 = bytearray(b"\x00" * 2048)
    fn = bytes.fromhex("fd7bbda9fd0300912000009400080191")
    text_v1[0x100 : 0x100 + len(fn)] = fn

    sm = SigMaker()
    sig = sm.make_signature(0x100, text_bytes=bytes(text_v1), text_base=0)

    # In version 2 of the binary, the function moved to 0x500 with a different bl offset
    text_v2 = bytearray(b"\x00" * 2048)
    fn_relocated = bytes.fromhex("fd7bbda9fd0300919999999400080191")
    text_v2[0x500 : 0x500 + len(fn_relocated)] = fn_relocated

    # Base address = 0x70000000
    found_addr = sm.find_signature(sig, text_bytes=bytes(text_v2), text_base=0x70000000)
    assert found_addr == 0x70000500


def test_find_signature_ambiguous_and_not_found():
    sm = SigMaker()
    text = bytes.fromhex("fd7bbda900000000fd7bbda9")

    # Matches twice
    with pytest.raises(ValueError, match="ambiguous"):
        sm.find_signature("FD 7B BD A9", text_bytes=text, text_base=0)

    # Matches zero times
    with pytest.raises(ValueError, match="not found"):
        sm.find_signature("AA BB CC DD", text_bytes=text, text_base=0)
