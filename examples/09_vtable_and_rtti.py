"""Example 9: Automated VTable & Class Struct / RTTI Reconstructor.

    python3 examples/09_vtable_and_rtti.py

WHAT THIS IS
------------
When reverse engineering unknown C++ or IL2CPP game objects, manually mapping
their virtual method tables (VTables) and member fields is tedious.

`hooker.rtti` automatically:
  1. Walks 8-byte pointer slots from candidate object addresses.
  2. Resolves virtual method pointers against executable `.text` segment symbols.
  3. Demangles Itanium C++ typeinfo symbols (`_ZTV...` -> demangled class name).
  4. Generates a complete C/C++ struct header ready for copy-pasting into
     Ghidra or IDA Pro.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hooker import Device, Hook, dump_vtable, inspect_object, demangle


def main():
    print("=== Example 9: Automated VTable & RTTI Reconstructor ===\n")

    # --- 1. Itanium C++ Demangler Demo ---
    mangled = "_ZN13PhysicsEngine13IntegrateBallEd"
    demangled = demangle(mangled)
    print(f"[Demangler Demo] {mangled}")
    print(f"             -> {demangled}\n")

    dev = Device(transport_mode="auto")
    pkg = "com.miniclip.eightballpool"
    pid = dev.pid_of(pkg)

    if pid is not None:
        print(f"[+] Attached to live target {pkg} (PID {pid})")
        hook = Hook(pkg, device=dev)
        # Inspect an object in live process
        obj_addr = hook.base + 0x1000
        print(f"[*] Reconstructing object layout at {obj_addr:#x}...")
        layout = hook.inspect_object(obj_addr, size=0x40)
        print(layout.summary())
        print("\nGenerated C Header for Ghidra / IDA Pro:")
        print(layout.c_header())
    else:
        print("[-] Target process not running; running simulated RTTI reconstruction.")
        import struct

        class MockMem:
            def __init__(self):
                self.pid = "1234"
                # Synthetic object:
                # +0x00: VTable pointer -> 0x70001000
                # +0x08: double cuePower = 15.5
                # +0x10: double cueAngle = 1.5708
                # +0x18: uint32 state = 1
                self.obj_data = bytearray(0x40)
                struct.pack_into("<Q", self.obj_data, 0x00, 0x70001000)
                struct.pack_into("<d", self.obj_data, 0x08, 15.5)
                struct.pack_into("<d", self.obj_data, 0x10, 1.570796)
                struct.pack_into("<I", self.obj_data, 0x18, 1)

            def read(self, addr, n, pid=None):
                if addr == 0x5000:
                    return bytes(self.obj_data[:n])
                return b"\x00" * n

            def read_mem(self, pid, addr, n):
                return self.read(addr, n)

        mock_mem = MockMem()
        layout = inspect_object(mock_mem, 0x5000, size=0x28, class_name="TableEngine")
        print(layout.summary())
        print("\nGenerated C/C++ Header:")
        print(layout.c_header())


if __name__ == "__main__":
    main()
