"""Unit tests for Automated Vtable & Class Struct / RTTI Reconstructor.
"""
import os
import struct
import sys
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hooker.rtti import dump_vtable, inspect_object, VTableInfo, ObjectLayout
from hooker.types import StructView


class MockProcessMemory:
    """Simulates an ARM64 process address space for testing RTTI and vtables."""
    def __init__(self):
        self._mem = {}
        self.code_addrs = set()
        self.pid = "9999"

    def map_page(self, addr: int, data: bytes | bytearray, is_code: bool = False):
        page = addr & ~0xFFF
        self._mem[page] = bytearray(data)
        if is_code:
            self.code_addrs.add(page)

    def read_bytes(self, addr, count, pid=None):
        out = bytearray()
        for i in range(count):
            a = addr + i
            p = a & ~0xFFF
            off = a & 0xFFF
            if p in self._mem and off < len(self._mem[p]):
                out.append(self._mem[p][off])
            else:
                return None
        return bytes(out)

    def read_ptr(self, addr, pid=None):
        raw = self.read_bytes(addr, 8, pid=pid)
        return struct.unpack("<Q", raw)[0] if raw else None

    def read_cstring(self, addr, max_len=64, pid=None):
        raw = self.read_bytes(addr, max_len, pid=pid)
        if not raw:
            return None
        nul = raw.find(b"\x00")
        sub = raw[:nul] if nul >= 0 else raw
        return sub.decode("utf-8", errors="ignore")

    def is_mapped(self, pid, addr, need=""):
        p = addr & ~0xFFF
        if p not in self._mem:
            return False
        if need == "x":
            return p in self.code_addrs
        return True


class MockResolver:
    """Mock symbol resolver."""
    def __init__(self, sym_map):
        self.sym_map = sym_map

    def resolve(self, addr):
        from hooker.resolver import Resolved
        if addr in self.sym_map:
            name, mod = self.sym_map[addr]
            return Resolved(name=name, module=mod, offset=addr - 0x7F00000000, source="ondisk")
        return Resolved(source="unresolved")


@pytest.fixture
def rtti_env():
    mem = MockProcessMemory()

    # 1. Code section (0x7F00001000)
    code_page = bytearray(4096)
    mem.map_page(0x7F00001000, code_page, is_code=True)
    fn1 = 0x7F00001020
    fn2 = 0x7F00001040
    fn3 = 0x7F00001060

    # 2. String table in rodata: "_ZTS11PhysicsBall\0" at 0x7F10000500
    rodata = bytearray(4096)
    mangled_sym = b"_ZTS11PhysicsBall\x00"
    rodata[0x500:0x500 + len(mangled_sym)] = mangled_sym
    str_val = b"CueBall_White\x00"
    rodata[0x600:0x600 + len(str_val)] = str_val
    mem.map_page(0x7F10000000, rodata)

    # 3. std::type_info at 0x7F20000200
    # layout: [vptr_typeinfo, __type_name (ptr to 0x7F10000500)]
    typeinfo = bytearray(4096)
    struct.pack_into("<Q", typeinfo, 0x200, 0x7F00001000)  # dummy vptr
    struct.pack_into("<Q", typeinfo, 0x208, 0x7F10000500)  # __type_name
    mem.map_page(0x7F20000000, typeinfo)

    # 4. VTable at 0x7F30000100
    # at vtable - 8 (0x7F300000F8): ptr to type_info (0x7F20000200)
    # at vtable + 0: fn1
    # at vtable + 8: fn2
    # at vtable + 16: fn3
    # at vtable + 24: 0 (terminator)
    vtable_page = bytearray(4096)
    struct.pack_into("<Q", vtable_page, 0xF8, 0x7F20000200)
    struct.pack_into("<Q", vtable_page, 0x100, fn1)
    struct.pack_into("<Q", vtable_page, 0x108, fn2)
    struct.pack_into("<Q", vtable_page, 0x110, fn3)
    struct.pack_into("<Q", vtable_page, 0x118, 0)
    mem.map_page(0x7F30000000, vtable_page)

    # 5. Object instance at 0x7F40000000
    # +0x00: vtable ptr (0x7F30000100)
    # +0x08: u32 flags = 1
    # +0x10: f64 pos_x = 12.345678
    # +0x18: f64 pos_y = 98.765432
    # +0x20: ptr to string "CueBall_White" (0x7F10000600)
    # +0x28: ptr to sub-object (0x7F40000500)
    obj_page = bytearray(4096)
    struct.pack_into("<Q", obj_page, 0x00, 0x7F30000100)
    struct.pack_into("<II", obj_page, 0x08, 1, 0)
    struct.pack_into("<d", obj_page, 0x10, 12.345678)
    struct.pack_into("<d", obj_page, 0x18, 98.765432)
    struct.pack_into("<Q", obj_page, 0x20, 0x7F10000600)
    struct.pack_into("<Q", obj_page, 0x28, 0x7F40000500)
    mem.map_page(0x7F40000000, obj_page)

    resolver = MockResolver({
        fn1: ("_ZN11PhysicsBall6updateEv", "libengine.so"),
        fn2: ("_ZN11PhysicsBall6renderEv", "libengine.so"),
        fn3: ("_ZN11PhysicsBall7destroyEv", "libengine.so"),
    })

    return mem, resolver


def test_dump_vtable_from_direct_vtable_address(rtti_env):
    mem, resolver = rtti_env
    vt = dump_vtable(mem, 0x7F30000100, resolver=resolver)

    assert vt is not None
    assert vt.class_name == "PhysicsBall"
    assert vt.mangled_name == "_ZTS11PhysicsBall"
    assert len(vt.methods) == 3
    assert vt.methods[0].demangled == "PhysicsBall::update()"
    assert vt.methods[1].demangled == "PhysicsBall::render()"
    assert vt.methods[2].demangled == "PhysicsBall::destroy()"
    assert vt.module == "libengine.so"


def test_dump_vtable_from_object_instance(rtti_env):
    mem, resolver = rtti_env
    # Pass object instance address 0x7F40000000
    vt = dump_vtable(mem, 0x7F40000000, resolver=resolver)

    assert vt is not None
    assert vt.vtable_addr == 0x7F30000100
    assert vt.class_name == "PhysicsBall"
    assert len(vt.methods) == 3


def test_inspect_object_field_classification(rtti_env):
    mem, resolver = rtti_env
    layout = inspect_object(mem, 0x7F40000000, size=0x30, resolver=resolver)

    assert layout.class_name == "PhysicsBall"
    assert len(layout.fields) == 6

    # 0x00: vtable
    assert layout.fields[0].off == 0
    assert layout.fields[0].type_name == "vptr"

    # 0x08: flags
    assert layout.fields[1].off == 0x08
    assert layout.fields[1].type_name == "u32"
    assert layout.fields[1].value == 1

    # 0x10: pos_x (f64)
    assert layout.fields[2].off == 0x10
    assert layout.fields[2].type_name == "f64"
    assert pytest.approx(layout.fields[2].value, rel=1e-5) == 12.345678

    # 0x18: pos_y (f64)
    assert layout.fields[3].off == 0x18
    assert layout.fields[3].type_name == "f64"
    assert pytest.approx(layout.fields[3].value, rel=1e-5) == 98.765432

    # 0x20: string pointer
    assert layout.fields[4].off == 0x20
    assert layout.fields[4].type_name == "str"
    assert "CueBall_White" in layout.fields[4].note

    # 0x28: pointer to sub-object
    assert layout.fields[5].off == 0x28
    assert layout.fields[5].type_name == "ptr"


def test_to_structview_code_generation(rtti_env):
    mem, resolver = rtti_env
    layout = inspect_object(mem, 0x7F40000000, size=0x30, resolver=resolver)

    code = layout.to_structview()
    assert "class PhysicsBall(StructView):" in code
    assert "vtable = Ptr(0x00)" in code
    assert "field_08 = U32(0x08)" in code
    assert "field_10 = F64(0x10)" in code
    assert "field_18 = F64(0x18)" in code

    # Test that the generated code is syntactically valid and executable
    namespace = {}
    exec(code, namespace)
    GeneratedClass = namespace["PhysicsBall"]
    assert issubclass(GeneratedClass, StructView)


def test_to_c_header_code_generation(rtti_env):
    mem, resolver = rtti_env
    layout = inspect_object(mem, 0x7F40000000, size=0x30, resolver=resolver)

    header = layout.to_c_header()
    assert "struct PhysicsBall {" in header
    assert "void**         vtable;" in header
    assert "double         field_10;" in header
    assert "double         field_18;" in header
    assert "};" in header
