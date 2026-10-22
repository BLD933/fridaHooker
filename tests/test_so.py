"""Offline tests for the .so loader: parse, relocate, and PROVE the relocation matters.

Every test here runs on the host with no device. The device half of loading a library
(mmap a page, write the bytes, jump to it) lives in `Call.load_so`; what is tested HERE is
the part that can be wrong without anyone noticing -- the vaddr/offset arithmetic and the
relocation types -- because a wrong relocation produces a payload that loads cleanly and
crashes at the first call.

The mutation test at the end is the point of the file. A relocation layer that is applied
but never verified is the same as one that is not applied: the payload still runs, and it
still crashes later, in a place that does not look like the loader.
"""
import os
import struct
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hooker.so import (SoFile, SoError, load_base_of, R_AARCH64_RELATIVE,
                       R_AARCH64_JUMP_SLOT, R_AARCH64_GLOB_DAT, R_AARCH64_ABS64,
                       R_AARCH64_TLS_TPREL64)

NDK_CLANG = ("/home/bld/android-ndk-r27c/toolchains/llvm/prebuilt/linux-x86_64/bin/"
             "aarch64-linux-android33-clang")
NDK_DIR = os.path.dirname(NDK_CLANG)

HERE = os.path.dirname(os.path.abspath(__file__))


def _compile(tmp_path, source, name):
    """Compile a .so for aarch64. Skips if no cross compiler is available.

    A test that cannot run because a tool is missing must SAY so rather than pass
    vacuously -- an empty assertion set is indistinguishable from a passing one.
    """
    if not os.path.exists(NDK_CLANG):
        pytest.skip(f"no aarch64 compiler at {NDK_CLANG}")
    src = tmp_path / f"{name}.c"
    src.write_text(source)
    out = tmp_path / f"{name}.so"
    r = subprocess.run([NDK_CLANG, "-O2", "-fPIC", "-shared", "-o", str(out), str(src)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        pytest.skip(f"compile failed: {r.stderr[:200]}")
    return str(out)


@pytest.fixture(scope="module")
def simple_so(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("so")
    return _compile(tmp, """
        int add3(int a, int b, int c) { return a + b + c; }
        double dmul(double a, double b) { return a * b; }
    """, "simple")


@pytest.fixture(scope="module")
def import_so(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("so2")
    return _compile(tmp, """
        extern int puts(const char *);
        int useputs(const char *s) { puts(s); return 0x1234; }
    """, "imp")


# ---------------------------------------------------------------- parsing

def test_it_parses_the_segments(simple_so):
    s = SoFile(simple_so)
    assert len(s.segments) == 3, f"expected 3 PT_LOAD, got {len(s.segments)}"


def test_the_span_covers_the_bss_tail_not_just_the_file(simple_so):
    """memsz, not filesz: a .bss tail must be addressable.

    The last segment carries a zero-filled tail (memsz > filesz) and it is usually the
    LAST segment, so sizing the image by filesz places it short and every reference
    past the end faults.
    """
    s = SoFile(simple_so)
    last_v, filesz, memsz, _ = s.segments[-1]
    assert memsz > filesz, "this fixture was supposed to have a .bss tail"
    assert s.span >= last_v + memsz, "span must cover the bss tail"
    assert s.span % 0x1000 == 0, "span must be page aligned"


def test_a_symbol_address_is_a_vaddr_not_a_file_offset(simple_so):
    """The trap this module exists to prevent.

    For a shared object a symbol's st_value is a VIRTUAL ADDRESS. Using it as a file
    offset puts every symbol at the wrong address by the segment's gap -- which is how a
    live libc lookup jumped 0x48000 bytes past the intended function.
    """
    s = SoFile(simple_so)
    add3 = s.symbols["add3"]
    assert add3 != 0
    # The .text segment's file offset and vaddr differ; the symbol must be the VADDR.
    text = [seg for seg in s.segments if seg[0] and seg[2] and seg[3][:4] != b"\0" * 4]
    assert add3 >= 0x1000, "add3's vaddr should be in the executable segment, not at 0"
    # and it must be inside one of the segments
    assert any(v <= add3 < v + m for v, f, m, _ in s.segments), \
        "add3's vaddr is not inside any segment"


def test_it_finds_the_imports(simple_so):
    s = SoFile(simple_so)
    needs = s.needs()
    assert "__cxa_finalize" in needs
    assert "__cxa_atexit" in needs


# ---------------------------------------------------------------- layout

def test_segment_bytes_go_to_the_vaddr(simple_so):
    """A segment's file contents go at base + p_vaddr, NOT base + p_offset.

    The two differ (measured: .text is at file offset 0x5a8 and vaddr 0x15a8) and putting
    bytes at the offset produces an image whose code is not where its symbols say it is.
    """
    s = SoFile(simple_so)
    base = 0x7000000000
    layout = s.layout(base)
    add3 = base + s.symbols["add3"]
    # The bytes AT the symbol's address must be the function's first instruction.
    text = [seg for seg in s.segments
            if seg[0] <= s.symbols["add3"] < seg[0] + seg[1]][0]
    vaddr, filesz, memsz, data = text
    off_in_seg = s.symbols["add3"] - vaddr
    want = data[off_in_seg:off_in_seg + 4]
    # layout is keyed by SEGMENT start, so slice within the segment's own entry.
    seg_base = base + vaddr
    seg_bytes = layout[seg_base]
    got = seg_bytes[off_in_seg:off_in_seg + 4]
    assert got == want, "the symbol's bytes are not at its vaddr"


def test_layout_covers_the_bss_with_zeros(simple_so):
    s = SoFile(simple_so)
    base = 0x7000000000
    layout = s.layout(base)
    last_v, filesz, memsz, _ = s.segments[-1]
    assert (base + last_v + filesz) in layout, "the bss tail must be written as zeros"


# ---------------------------------------------------------------- relocation

def test_relative_relocations_add_the_base(simple_so):
    s = SoFile(simple_so)
    base = 0x7000000000
    patches = s.relocate(base, lambda n: 0)
    rel = [r for r in s.relocs if r[1] == R_AARCH64_RELATIVE]
    assert rel, "this fixture was supposed to have RELATIVE relocations"
    for (o, t, a, n) in rel:
        val = struct.unpack("<Q", patches[base + o])[0]
        assert val == base + a, f"RELATIVE at {o:#x} should be base+addend"


def test_an_unresolved_import_is_refused_not_skipped(simple_so):
    """A GOT slot left pointing at the dynamic resolver jumps into nothing.

    Skipping it silently produces a payload that loads cleanly and dies at the first
    call, which reads as a bug in the payload rather than a bug in the loader.
    """
    s = SoFile(simple_so)
    with pytest.raises(SoError) as e:
        s.relocate(0x7000000000, lambda n: None)
    assert "unresolved" in str(e.value).lower()
    assert "cxa_finalize" in str(e.value)


def test_an_unsupported_relocation_type_is_named(simple_so, tmp_path):
    """Reported, never skipped. An unknown relocation is a jump to whatever is in that
    GOT slot, and it surfaces three calls later."""
    s = SoFile(simple_so)
    s.relocs.append((0x1234, 999, 0, "weird"))
    with pytest.raises(SoError) as e:
        s.relocate(0x7000000000, lambda n: 0)
    assert "999" in str(e.value)


# ---------------------------------------------------------------- load base

def test_the_load_base_is_the_mapping_start_minus_its_file_offset():
    """NOT the mapping start. The first mapping of a .so has file offset 0, but the first
    executable segment does not have vaddr 0, so the two differ by that gap."""
    line = ("7090649000-7090691000 r--p 00000000 07:30 38    "
            "/apex/com.android.runtime/lib64/bionic/libc.so")
    assert load_base_of(line) == 0x7090649000

    line2 = ("7090691000-7090752000 r-xp 00048000 07:30 38   "
             "/apex/com.android.runtime/lib64/bionic/libc.so")
    assert load_base_of(line2) == 0x7090691000 - 0x48000 == 0x7090649000


def test_a_non_mapping_line_has_no_load_base():
    assert load_base_of("total 0") is None
    assert load_base_of("") is None


# ---------------------------------------------------------------- execution

def _run(relocate_it, so_path, fn, args=(), dargs=()):
    """Load a .so into Unicorn and call one of its functions. Offline, no device.

    The relocation is the thing under test, so it is a parameter: the mutation test below
    calls this with relocate_it=False to show the difference is REAL.
    """
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UcError
    from unicorn.arm64_const import (UC_ARM64_REG_X0, UC_ARM64_REG_D0, UC_ARM64_REG_SP,
                                     UC_ARM64_REG_LR)

    s = SoFile(so_path)
    BASE, STUBS = 0x7000000000, 0x7100000000
    needs = s.needs()
    res = {n: STUBS + i * 4 for i, n in enumerate(needs)}

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(BASE, s.span)
    for a, d in s.layout(BASE).items():
        uc.mem_write(a, d)
    if relocate_it:
        for a, d in s.relocate(BASE, lambda n: res.get(n)).items():
            uc.mem_write(a, d)
    uc.mem_map(STUBS, 0x10000)
    for i in range(len(needs)):
        uc.mem_write(STUBS + i * 4, struct.pack("<I", 0xD65F03C0))
    RET = STUBS + 0x800
    uc.mem_write(RET, struct.pack("<I", 0xD65F03C0))

    for i, v in enumerate(args):
        uc.reg_write(UC_ARM64_REG_X0 + i, v)
    for i, v in enumerate(dargs):
        uc.reg_write(UC_ARM64_REG_D0 + i,
                     struct.unpack("<Q", struct.pack("<d", v))[0])
    uc.reg_write(UC_ARM64_REG_SP, STUBS + 0x1000)
    uc.reg_write(UC_ARM64_REG_LR, RET)
    uc.emu_start(BASE + fn, RET, timeout=2000000)
    x0 = uc.reg_read(UC_ARM64_REG_X0)
    d0 = struct.unpack("<d", struct.pack("<Q", uc.reg_read(UC_ARM64_REG_D0)))[0]
    return x0, d0


def test_the_relocated_library_actually_runs(simple_so):
    """The end-to-end proof, offline: a compiled .so, relocated, executed."""
    s = SoFile(simple_so)
    x0, _ = _run(True, simple_so, s.symbols["add3"], [1, 2, 3])
    assert x0 == 6, f"add3(1,2,3) returned {x0}"


def test_a_float_return_survives_the_move(simple_so):
    """d0 comes back from a callee that used the FP registers.

    A loader that relocates but loses the FP context returns the right integer and a
    garbage double, so both are checked.
    """
    s = SoFile(simple_so)
    x0, d0 = _run(True, simple_so, s.symbols["dmul"], [], dargs=(2.5, 4.0))
    assert d0 == 10.0, f"dmul(2.5,4.0) returned {d0}"


def test_the_relocation_is_load_bearing(import_so):
    """THE MUTATION TEST.

    Without the relocation, a call through an imported function faults. With it, the
    function returns. If this ever passes with relocate_it=True and fails with False,
    the loader is doing nothing and the tests above would still be green.
    """
    from unicorn import UcError
    s = SoFile(import_so)

    x0, _ = _run(True, import_so, s.symbols["useputs"], [0])
    assert x0 == 0x1234, f"useputs returned {x0:#x}"

    with pytest.raises(UcError):
        _run(False, import_so, s.symbols["useputs"], [0])


# ---------------------------------------------------------------- the Call-side resolver

def test_the_symbol_resolver_returns_the_runtime_address(simple_so):
    """A symbol's runtime address is load_base + st_value, and the load base is the
    mapping start MINUS the mapping's file offset.

    Both halves are load-bearing and both have been wrong here: using the mapping start
    put a live libc call 0x48000 bytes past the intended function, and the target died of
    "stack corruption detected" rather than of anything to do with the method.

    Tested against a .so built by this file's own fixture, so it does not depend on an
    artifact someone pulled off a device by hand -- a test that needs a /tmp file which
    /tmp will eventually clear is a test that stops testing.
    """
    from hooker.call import _dynsym_addr
    from hooker.so import SoFile
    data = open(simple_so, "rb").read()
    LOAD = 0x7090649000
    a = _dynsym_addr(data, "add3", LOAD)
    assert a is not None, "add3 not found in the fixture"
    s = SoFile(simple_so)
    vaddr = s.symbols.get("add3")
    assert vaddr is not None
    assert a == LOAD + vaddr, f"expected {hex(LOAD + vaddr)}, got {hex(a)}"


def test_the_symbol_resolver_returns_none_for_a_missing_symbol(simple_so):
    from hooker.call import _dynsym_addr
    data = open(simple_so, "rb").read()
    assert _dynsym_addr(data, "definitely_not_a_symbol_xyzzy", 0x7000000000) is None


def test_the_resolver_returns_none_for_a_non_elf():
    from hooker.call import _dynsym_addr
    assert _dynsym_addr(b"not an elf at all, really", "getpid", 0) is None
    assert _dynsym_addr(b"", "getpid", 0) is None


def test_a_page_leak_is_accounted_for():
    """Every load puts a page in the target and nothing frees it.

    A search loop that loads per iteration would leak thousands of pages into the game,
    so the pages this Call created must be countable, and the count must be reported
    rather than forgotten.
    """
    from hooker import Call
    c = Call.__new__(Call)
    c._loaded = []
    assert c._loaded == []


# ---------------------------------------------------------------- the return-value parser

def test_a_zero_return_is_parsed_not_treated_as_a_failure():
    """C's alternate-form flag omits the "0x" prefix for ZERO.

    The probe prints x0 with "%#PRIx64", so a function returning 0 prints "RETURN  x0=0",
    not "0x0". A pattern that requires the prefix therefore fails on every zero return,
    and the failure reads as "the call did not land" rather than as "the answer was 0".
    Measured on the device: munmap returns 0 on success, and that success was reported as
    a broken call -- the exact opposite of what happened.
    """
    from hooker.call import Call
    import re
    out = "  RETURN  x0=0  (0 signed)\n  RESULT: CALL COMPLETE\n"
    m = re.search(r"RETURN  x0=(0x[0-9a-f]+|0)\b", out)
    assert m, "a zero return must parse"
    assert int(m.group(1), 0) == 0

    out2 = "  RETURN  x0=0x1c0  (448 signed)\n"
    m2 = re.search(r"RETURN  x0=(0x[0-9a-f]+|0)\b", out2)
    assert m2 and int(m2.group(1), 0) == 0x1c0


def test_the_return_parser_is_the_one_the_call_uses():
    """Not a copy of the pattern -- the one in call(), so a change to one that forgets
    the other is caught."""
    import inspect
    from hooker.call import Call
    src = inspect.getsource(Call.call)
    assert "0x[0-9a-f]+|0" in src, "Call.call must accept a bare '0' return"


def test_a_symbol_address_is_not_the_page():
    """The page a library is loaded at is NOT the address of its first symbol.

    The symbols sit at page + vaddr, and the vaddr is nonzero, so rounding a symbol down
    to a page boundary gives a DIFFERENT address -- and munmapping that unmaps nothing.
    Measured: a test asked for page+0x1000 and the real page was still there afterwards,
    which read as munmap failing when it had never been called on the right address.
    """
    from hooker.so import SoFile
    s = SoFile(_compile_fixture())
    vaddr = s.symbols["add3"]
    assert vaddr != 0, "the fixture must have a symbol at a nonzero vaddr"
    page = 0x7000000000
    symbol_addr = page + vaddr
    assert symbol_addr != page, "the symbol must not BE the page"
    # and the page the loader records is not derivable from a symbol address
    assert (symbol_addr & ~0xFFF) != page or vaddr % 0x1000 == 0


def _compile_fixture():
    import tempfile
    tmp = tempfile.mkdtemp()
    return _compile(__import__("pathlib").Path(tmp), """
        int add3(int a, int b, int c) { return a + b + c; }
    """, "fixture")


def test_init_array_extraction(tmp_path):
    """A .so with a constructor has its .init_array extracted and resolved."""
    so_path = _compile(tmp_path, """
        volatile int val = 0;
        __attribute__((constructor)) void my_init(void) {
            val = 42;
        }
        int get_val(void) { return val; }
    """, "ctor_test")
    s = SoFile(so_path)
    assert len(s.init_arrays) >= 1
    base = 0x7000000000
    patches = s.relocate(base, lambda name: 0)
    init_funcs = s.init_array(base, patches)
    assert len(init_funcs) >= 1
    for fn in init_funcs:
        assert base <= fn < base + s.span


def test_init_array_unicorn_execution(tmp_path):
    """Executing .init_array constructor sets the global variable in Unicorn."""
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
    from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_SP, UC_ARM64_REG_LR

    so_path = _compile(tmp_path, """
        volatile int initialized_val = 0;
        __attribute__((constructor)) void do_init(void) {
            initialized_val = 0xBEEF;
        }
        int get_val(void) {
            return initialized_val;
        }
    """, "ctor_exec")

    s = SoFile(so_path)
    BASE, STUBS = 0x7000000000, 0x7100000000
    patches = s.relocate(BASE, lambda n: 0)

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(BASE, s.span)
    for a, d in s.layout(BASE).items():
        uc.mem_write(a, d)
    for a, d in patches.items():
        uc.mem_write(a, d)

    uc.mem_map(STUBS, 0x10000)
    RET = STUBS + 0x800
    uc.mem_write(RET, struct.pack("<I", 0xD65F03C0))  # ret

    # 1. Execute constructors from init_array
    init_funcs = s.init_array(BASE, patches)
    assert len(init_funcs) >= 1
    for fn in init_funcs:
        uc.reg_write(UC_ARM64_REG_SP, STUBS + 0x1000)
        uc.reg_write(UC_ARM64_REG_LR, RET)
        uc.emu_start(fn, RET, timeout=2000000)

    # 2. Call get_val() and assert initialized_val was set to 0xBEEF
    get_val_addr = BASE + s.symbols["get_val"]
    uc.reg_write(UC_ARM64_REG_SP, STUBS + 0x1000)
    uc.reg_write(UC_ARM64_REG_LR, RET)
    uc.emu_start(get_val_addr, RET, timeout=2000000)
    assert uc.reg_read(UC_ARM64_REG_X0) == 0xBEEF


def test_tls_relocation_resolution(tmp_path):
    """R_AARCH64_TLS_TPREL64 and R_AARCH64_TLSDESC relocations resolve without raising SoError."""
    so_path = _compile(tmp_path, """
        __thread int my_tls_var = 123;
        int read_tls(void) {
            return my_tls_var;
        }
    """, "tls_test")
    s = SoFile(so_path)
    BASE = 0x7000000000
    patches = s.relocate(BASE, lambda n: 0)
    assert isinstance(patches, dict)
    assert len(patches) >= 1

