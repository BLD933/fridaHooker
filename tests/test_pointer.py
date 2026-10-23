"""Tests for PointerChain and PointerScanner."""
import struct
from hooker.modules import Module, ModuleMap
from hooker.pointer import PointerChain, PointerScanner


class MockMemory:
    """In-memory mock supporting read_ptr_or_none and read."""

    def __init__(self, data: dict[int, bytes], modules=None):
        self.data = dict(data)
        self.pid = "1234"
        self.modules = modules

    def read(self, addr: int, n: int, pid=None) -> bytes | None:
        buf = bytearray()
        for off in range(0, n, 8):
            chunk = self.data.get(addr + off, b"\x00" * 8)
            buf.extend(chunk[: min(8, n - off)])
        return bytes(buf)

    def read_ptr_or_none(self, addr: int, pid=None) -> int | None:
        b = self.read(addr, 8, pid)
        if b and len(b) == 8:
            return struct.unpack("<Q", b)[0]
        return None

    def read_region(self, addr: int, n: int, pid=None) -> bytes | None:
        return self.read(addr, n, pid)


def test_pointer_chain_repr_and_resolve():
    mem_data = {
        0x1000: struct.pack("<Q", 0x5000),      # base pointer points to 0x5000
        0x5018: struct.pack("<Q", 0x9000),      # 0x5000 + 0x18 points to 0x9000
    }
    mem = MockMemory(mem_data)

    chain = PointerChain(module_name=None, base_offset=0x1000, offsets=(0x18, 0x4d0))
    assert chain.depth == 2
    assert str(chain) == "0x1000 -> +0x18 -> +0x4d0"

    # 0x1000 -> 0x5000; +0x18 -> 0x9000; +0x4d0 -> 0x94d0
    resolved = chain.resolve(mem)
    assert resolved == 0x94d0


def test_pointer_chain_with_module():
    mod = Module("/data/app/libengine.so", ranges=[(0x70000000, 0x70100000, False)], base=0x70000000)
    modmap = ModuleMap([mod])

    # Module base + 0x2000 has a pointer to 0x8000
    mem_data = {
        0x70002000: struct.pack("<Q", 0x8000),
    }
    mem = MockMemory(mem_data, modules=modmap)

    chain = PointerChain(module_name="libengine.so", base_offset=0x2000, offsets=(0x30,))
    resolved = chain.resolve(mem)
    assert resolved == 0x8030


def test_pointer_scanner_1level():
    maps = (
        "70000000-70010000 rw-p 00000000 00:00 0 /vendor/lib64/libgame.so\n"
        "80000000-80010000 rw-p 00000000 00:00 0 [anon:scudo]\n"
    )

    # Static anchor in libgame.so at 0x70001000 points directly to 0x80004000
    # Target address is 0x80004050 (offset = 0x50)
    target_addr = 0x80004050
    mem_data = {
        0x70001000: struct.pack("<Q", 0x80004000),
    }
    mem = MockMemory(mem_data, modules=ModuleMap.parse(maps))

    scanner = PointerScanner(mem)
    chains = scanner.scan(target_addr, max_depth=1, max_offset=0x100, maps_text=maps)

    assert len(chains) == 1
    assert chains[0].module_name == "libgame.so"
    assert chains[0].base_offset == 0x1000
    assert chains[0].offsets == (0x50,)
    assert chains[0].resolve(mem) == target_addr


def test_pointer_scanner_multilevel_and_cycle_prevention():
    maps = (
        "70000000-70010000 rw-p 00000000 00:00 0 /data/app/libnative.so\n"
        "80000000-80010000 rw-p 00000000 00:00 0 [heap]\n"
    )

    # Target: 0x80009100
    # Level 1: Heap address 0x80003020 stores pointer to 0x800090e0 (offset 0x20)
    # Level 2: Module at 0x70000500 stores pointer to 0x80003000 (offset 0x20)
    # Cycle: Heap address 0x80004000 points to 0x80003000, and 0x80003000 points to 0x80004000
    target = 0x80009100
    mem_data = {
        0x70000500: struct.pack("<Q", 0x80003000),
        0x80003020: struct.pack("<Q", 0x800090e0),
        # Cycle nodes
        0x80003008: struct.pack("<Q", 0x80004000),
        0x80004008: struct.pack("<Q", 0x80003000),
    }
    mem = MockMemory(mem_data, modules=ModuleMap.parse(maps))

    scanner = PointerScanner(mem)
    chains = scanner.scan(target, max_depth=3, max_offset=0x200, maps_text=maps)

    assert len(chains) >= 1
    c = chains[0]
    assert c.module_name == "libnative.so"
    assert c.base_offset == 0x500
    assert c.offsets == (0x20, 0x20)
    assert c.resolve(mem) == target


def test_pointer_scanner_empty_when_no_path():
    maps = "70000000-70010000 rw-p 00000000 00:00 0 /data/app/libnative.so\n"
    mem_data = {0x70000500: struct.pack("<Q", 0x12345678)}
    mem = MockMemory(mem_data)

    scanner = PointerScanner(mem)
    chains = scanner.scan(0x99999999, max_depth=2, maps_text=maps)
    assert chains == []
