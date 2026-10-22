#!/usr/bin/env python3
"""Self-checks for kh. Run: python3 test_kh.py

These cover the pure logic (mask building, sample parsing, ELF segment math).
Device-touching tests are opt-in and skipped unless KHS_TEST_DEVICE=1.
"""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

from kh.elf import ElfError, program_headers, segment_for, vaddr_to_file_offset
from kh.regs import (
    REG_NAMES,
    RegError,
    Sample,
    build_mask,
    mask_names,
    parse_done,
    parse_sample,
)


class TestMasks(unittest.TestCase):
    def test_basic(self):
        self.assertEqual(build_mask(["x0"]), 1)
        self.assertEqual(build_mask(["x0", "x1"]), 3)
        self.assertEqual(build_mask("sp"), 1 << 31)
        self.assertEqual(build_mask(["lr"]), 1 << 30)

    def test_order_independent(self):
        self.assertEqual(build_mask(["x19", "x0"]), build_mask(["x0", "x19"]))

    def test_names_roundtrip(self):
        for n in REG_NAMES.values():
            self.assertIn(n, mask_names(build_mask([n])))

    def test_rejects_unknown(self):
        with self.assertRaises(RegError):
            build_mask(["x99"])

    def test_rejects_empty(self):
        with self.assertRaises(RegError):
            build_mask([])


class TestParsing(unittest.TestCase):
    def test_full_record(self):
        line = "SAMPLE ip=0x74ca3832dc mask=0x80003 x0=0x1111000000000000 x1=0x2222 sp=0x7fff"
        s = parse_sample(line)
        self.assertIsNotNone(s)
        self.assertEqual(s.ip, 0x74CA3832DC)
        self.assertEqual(s.mask, 0x80003)
        self.assertEqual(s["x0"], 0x1111000000000000)
        self.assertEqual(s["x1"], 0x2222)
        self.assertEqual(s["sp"], 0x7FFF)

    def test_absent_register_is_not_zero(self):
        """The kernel reported only x1. x0 must be absent, not 0."""
        s = parse_sample("SAMPLE ip=0x1000 mask=0x2 x1=0xdeadbeef")
        self.assertEqual(s.regs, {"x1": 0xDEADBEEF})
        self.assertIsNone(s.get("x0"))
        with self.assertRaises(KeyError):
            s["x0"]

    def test_alias_lookup(self):
        s = parse_sample("SAMPLE ip=0x1000 mask=0x40000000 x30=0xabc")
        self.assertEqual(s["lr"], 0xABC)
        self.assertEqual(s["x30"], 0xABC)

    def test_ignores_noise(self):
        self.assertIsNone(parse_sample("ARMED tid=1"))
        self.assertIsNone(parse_sample("DONE count=3"))
        self.assertIsNone(parse_sample(""))

    def test_done(self):
        self.assertEqual(parse_done("DONE count=329315"), 329315)
        self.assertIsNone(parse_done("SAMPLE ip=0x1"))

    def test_zero_register_roundtrip(self):
        """A real zero must survive: mask bit set, value 0."""
        s = parse_sample("SAMPLE ip=0x1000 mask=0x1 x0=0x0")
        self.assertEqual(s["x0"], 0)


class TestElf(unittest.TestCase):
    def _elf(self):
        import struct

        # minimal ELF64 with one PT_LOAD at off=0x1000 vaddr=0x400000
        h = bytearray(0x100)
        h[0:4] = b"\x7fELF"
        h[4] = 2
        struct.pack_into("<H", h, 0x10, 1)     # e_type
        struct.pack_into("<H", h, 0x12, 0xB7)  # e_machine
        struct.pack_into("<Q", h, 0x20, 0x40)  # e_phoff
        struct.pack_into("<H", h, 0x36, 56)    # e_phentsize
        struct.pack_into("<H", h, 0x38, 1)     # e_phnum
        o = 0x40
        struct.pack_into("<I", h, o, 1)              # PT_LOAD
        struct.pack_into("<I", h, o + 4, 5)          # flags R+X
        struct.pack_into("<Q", h, o + 8, 0x1000)     # p_offset
        struct.pack_into("<Q", h, o + 16, 0x400000)  # p_vaddr
        struct.pack_into("<Q", h, o + 32, 0x2000)    # p_filesz
        struct.pack_into("<Q", h, o + 40, 0x2000)    # p_memsz
        return bytes(h)

    def test_segments(self):
        segs = program_headers(self._elf())
        self.assertEqual(len(segs), 1)
        off, va, fsz, msz, fl = segs[0]
        self.assertEqual((off, va, fsz, msz, fl), (0x1000, 0x400000, 0x2000, 0x2000, 5))

    def test_vaddr_to_offset_is_not_identity(self):
        """The whole point: vaddr != file offset for this layout."""
        self.assertEqual(vaddr_to_file_offset(self._elf(), 0x400000), 0x1000)
        self.assertEqual(vaddr_to_file_offset(self._elf(), 0x400010), 0x1010)

    def test_out_of_range(self):
        # vaddr_to_file_offset raises; segment_for reports absence with None.
        with self.assertRaises(ElfError):
            vaddr_to_file_offset(self._elf(), 0x500000)
        self.assertIsNone(segment_for(self._elf(), 0x500000))

    def test_rejects_non_elf(self):
        with self.assertRaises(ElfError):
            program_headers(b"not an elf at all" * 40)


if __name__ == "__main__":
    unittest.main(verbosity=2)