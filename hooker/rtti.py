"""Automated Vtable & Class Struct / RTTI Reconstructor.

Analyzes live C++ and IL2CPP objects in target memory:
- Inspects vtables and extracts Itanium C++ RTTI (type_info) to identify real class names.
- Demangles Itanium signatures and enumerates virtual method tables.
- Classifies object instance fields (vtables, pointers, strings, floats, ints).
- Generates Python StructView definitions and C/C++ headers for Ghidra and IDA Pro.
"""
from __future__ import annotations

import math
import struct
from dataclasses import dataclass
from typing import Any

from .demangle import demangle
from .resolver import Resolver


@dataclass
class VMethod:
    """One virtual method entry inside a vtable."""
    index: int
    addr: int
    name: str | None = None
    demangled: str | None = None
    module: str | None = None
    offset: int | None = None

    def label(self) -> str:
        name = self.demangled or self.name or f"sub_{self.addr:x}"
        mod = f" [{self.module}+{self.offset:#x}]" if self.module else ""
        return f"[{self.index:02d}] {self.addr:#x}: {name}{mod}"


@dataclass
class VTableInfo:
    """Complete virtual method table information with RTTI class metadata."""
    class_name: str
    mangled_name: str | None
    vtable_addr: int
    methods: list[VMethod]
    module: str | None = None

    def summary(self) -> str:
        lines = [
            f"=== VTable: {self.class_name} @ {self.vtable_addr:#x} ({len(self.methods)} methods) ===",
        ]
        if self.mangled_name:
            lines.append(f"  RTTI Symbol: {self.mangled_name}")
        if self.module:
            lines.append(f"  Module: {self.module}")
        for m in self.methods:
            lines.append(f"  {m.label()}")
        return "\n".join(lines)


@dataclass
class FieldInfo:
    """One inferred member field of an object."""
    off: int
    name: str
    type_name: str  # "vptr", "ptr", "str", "f32", "f64", "u32", "u64", "i32"
    value: Any
    repr_str: str
    note: str = ""


@dataclass
class ObjectLayout:
    """Reconstructed object layout with inferred fields and vtable."""
    class_name: str
    addr: int
    size: int
    vtable: VTableInfo | None
    fields: list[FieldInfo]

    def to_structview(self, name: str | None = None) -> str:
        """Generate ready-to-run Python StructView class code."""
        cname = name or self.class_name or f"Object_{self.addr:x}"
        # Ensure valid Python identifier
        clean_name = "".join(c if c.isalnum() or c == "_" else "_" for c in cname).lstrip("0123456789_") or "GeneratedStruct"

        type_map = {
            "vptr": "Ptr",
            "ptr": "Ptr",
            "str": "Ptr",
            "f32": "F32",
            "f64": "F64",
            "u32": "U32",
            "u64": "U64",
            "i32": "I32",
            "i64": "I64",
            "u8": "U8",
        }

        needed_types = set()
        field_lines = []
        for f in sorted(self.fields, key=lambda x: x.off):
            t_ident = type_map.get(f.type_name, "U64")
            needed_types.add(t_ident)
            comment = f"  # {f.note}" if f.note else ""
            field_lines.append(f"    {f.name} = {t_ident}({f.off:#04x}){comment}")

        imports = f"from hooker.types import StructView, {', '.join(sorted(needed_types))}\n\n"
        class_def = [
            f"class {clean_name}(StructView):",
            f'    """Reconstructed layout for {self.class_name} at {self.addr:#x} ({self.size} bytes)."""',
        ]
        class_def.extend(field_lines)
        return imports + "\n".join(class_def) + "\n"

    def to_c_header(self, name: str | None = None) -> str:
        """Generate C/C++ struct definition for Ghidra / IDA Pro."""
        cname = name or self.class_name or f"Object_{self.addr:x}"
        clean_name = "".join(c if c.isalnum() or c == "_" else "_" for c in cname).lstrip("0123456789_") or "GeneratedStruct"

        c_type_map = {
            "vptr": "void**",
            "ptr": "void*",
            "str": "const char*",
            "f32": "float",
            "f64": "double",
            "u32": "uint32_t",
            "u64": "uint64_t",
            "i32": "int32_t",
            "i64": "int64_t",
            "u8": "uint8_t",
        }

        lines = [
            f"/* Reconstructed layout for {self.class_name} at {self.addr:#x} */",
            f"struct {clean_name} {{",
        ]
        for f in sorted(self.fields, key=lambda x: x.off):
            ct = c_type_map.get(f.type_name, "uint64_t")
            comment = f" /* {f.note} */" if f.note else ""
            lines.append(f"    {ct:<14} {f.name};{comment}")
        lines.append("};")
        return "\n".join(lines) + "\n"

    c_header = to_c_header

    def summary(self) -> str:
        lines = [
            f"=== Object Layout: {self.class_name} @ {self.addr:#x} (size: {self.size:#x}) ===",
        ]
        if self.vtable:
            lines.append(f"  VTable: {self.vtable.class_name} @ {self.vtable.vtable_addr:#x} ({len(self.vtable.methods)} methods)")
        for f in self.fields:
            note_str = f" -- {f.note}" if f.note else ""
            lines.append(f"  +{f.off:#04x} {f.name:<18} ({f.type_name:<4}) = {f.repr_str}{note_str}")
        return "\n".join(lines)


# ----------------------------------------------------------------- Inspection Primitives

def _read_ptr(mem, addr: int, pid=None) -> int | None:
    """Read a 64-bit pointer."""
    try:
        if hasattr(mem, "read_ptr"):
            return mem.read_ptr(addr, pid=pid)
        if hasattr(mem, "read_u64"):
            return mem.read_u64(addr, pid=pid)
        raw = mem.read_bytes(addr, 8, pid=pid) if hasattr(mem, "read_bytes") else mem.read_mem(pid, addr, 8)
        if raw and len(raw) == 8:
            return struct.unpack("<Q", raw)[0]
    except Exception:
        pass
    return None


def _read_cstring(mem, addr: int, max_len: int = 64, pid=None) -> str | None:
    """Read an ASCII/UTF-8 C-string from memory."""
    try:
        if hasattr(mem, "read_cstring"):
            s = mem.read_cstring(addr, max_len=max_len, pid=pid)
            if s and s.isprintable():
                return s
        raw = mem.read_bytes(addr, max_len, pid=pid) if hasattr(mem, "read_bytes") else mem.read_mem(pid, addr, max_len)
        if not raw:
            return None
        nul = raw.find(b"\x00")
        sub = raw[:nul] if nul >= 0 else raw
        txt = sub.decode("utf-8", errors="ignore").strip()
        if txt and txt.isprintable():
            return txt
    except Exception:
        pass
    return None


def _is_code_addr(mem, addr: int) -> bool:
    """Check if address is inside executable memory."""
    device = getattr(mem, "device", mem)
    if hasattr(device, "is_mapped"):
        try:
            return bool(device.is_mapped(getattr(mem, "pid", None), addr, need="x"))
        except Exception:
            pass
    # Fallback to general range check
    return addr > 0x1000 and (addr & 3) == 0


def dump_vtable(mem, addr_or_obj: int, pid: int | str = None,
                resolver: Resolver | None = None,
                max_methods: int = 64) -> VTableInfo | None:
    """Inspect and dump virtual method table and RTTI metadata.

    addr_or_obj: Pointer to an object instance or directly to the vtable.
    """
    first_qword = _read_ptr(mem, addr_or_obj, pid=pid)
    if first_qword is None:
        return None

    # Determine whether addr_or_obj is an object instance or direct vtable pointer
    vtable_addr = None
    target_qword = _read_ptr(mem, first_qword, pid=pid) if first_qword else None
    if target_qword and _is_code_addr(mem, target_qword):
        # addr_or_obj points to an instance whose 0x0 is the vtable
        vtable_addr = first_qword
    elif _is_code_addr(mem, first_qword):
        # addr_or_obj is already the vtable
        vtable_addr = addr_or_obj
    else:
        # Not a vtable
        return None

    # 1. RTTI Recovery from vtable - 8 (Itanium C++ ABI)
    class_name = None
    mangled_name = None
    rtti_typeinfo_ptr = _read_ptr(mem, vtable_addr - 8, pid=pid)
    if rtti_typeinfo_ptr and rtti_typeinfo_ptr > 0x1000:
        # In Itanium ABI, type_info layout: [vptr, const char* __type_name, ...]
        name_ptr = _read_ptr(mem, rtti_typeinfo_ptr + 8, pid=pid)
        if name_ptr and name_ptr > 0x1000:
            raw_sym = _read_cstring(mem, name_ptr, max_len=128, pid=pid)
            if raw_sym:
                mangled_name = raw_sym
                # If name is missing standard Itanium prefix, add _ZTS for demangling
                candidate_mangle = raw_sym if raw_sym.startswith(("_Z", "N")) else f"_ZTS{raw_sym}"
                demangled_str = demangle(candidate_mangle)
                if demangled_str and demangled_str != candidate_mangle:
                    # Strip "typeinfo name for " prefix if present
                    class_name = demangled_str.replace("typeinfo name for ", "")
                else:
                    class_name = raw_sym

    # 2. Virtual Method Walk
    methods = []
    module_name = None
    for i in range(max_methods):
        fn_ptr = _read_ptr(mem, vtable_addr + i * 8, pid=pid)
        if not fn_ptr or not _is_code_addr(mem, fn_ptr):
            break

        sym_name, dem_name, mod, off = None, None, None, None
        if resolver is not None:
            res = resolver.resolve(fn_ptr)
            sym_name = res.name
            dem_name = res.demangled
            mod = res.module
            off = res.offset
            if mod and not module_name:
                module_name = mod

        methods.append(VMethod(index=i, addr=fn_ptr, name=sym_name,
                               demangled=dem_name, module=mod, offset=off))

    if not class_name:
        # Fallback class name inferred from first resolved method or address
        if methods and methods[0].demangled and "::" in methods[0].demangled:
            class_name = methods[0].demangled.split("::")[0].strip()
        elif methods and methods[0].name and "::" in methods[0].name:
            class_name = methods[0].name.split("::")[0].strip()
        else:
            class_name = f"VTable_{vtable_addr:x}"

    return VTableInfo(class_name=class_name, mangled_name=mangled_name,
                      vtable_addr=vtable_addr, methods=methods, module=module_name)


def inspect_object(mem, obj_addr: int, size: int = 0x80,
                   class_name: str | None = None, pid: int | str = None,
                   resolver: Resolver | None = None) -> ObjectLayout:
    """Classify and reconstruct member fields of an object instance in memory."""
    vtable = dump_vtable(mem, obj_addr, pid=pid, resolver=resolver)
    cname = class_name or (vtable.class_name if vtable else f"Object_{obj_addr:x}")

    raw = None
    if hasattr(mem, "read_bytes"):
        raw = mem.read_bytes(obj_addr, size, pid=pid)
    elif hasattr(mem, "read_mem"):
        raw = mem.read_mem(pid, obj_addr, size)

    fields = []
    if not raw or len(raw) < 8:
        return ObjectLayout(class_name=cname, addr=obj_addr, size=size, vtable=vtable, fields=[])

    # Slot 0x00: VTable pointer
    if vtable:
        fields.append(FieldInfo(
            off=0,
            name="vtable",
            type_name="vptr",
            value=vtable.vtable_addr,
            repr_str=f"{vtable.vtable_addr:#x}",
            note=f"-> {vtable.class_name} ({len(vtable.methods)} methods)",
        ))
        start_off = 8
    else:
        start_off = 0

    # Scan remaining 8-byte slots
    for off in range(start_off, min(len(raw), size) - 7, 8):
        qword = struct.unpack_from("<Q", raw, off)[0]
        f64_val = struct.unpack_from("<d", raw, off)[0]
        lo32, hi32 = struct.unpack_from("<II", raw, off)
        f32_lo, f32_hi = struct.unpack_from("<ff", raw, off)

        fname = f"field_{off:02x}"
        tname = "u64"
        val = qword
        rstr = f"{qword:#x}"
        note = ""

        # Classification heuristics
        if qword > 0x1000 and qword < (1 << 48):
            # Pointer candidate
            if _is_code_addr(mem, qword):
                tname = "ptr"
                note = "function pointer"
            else:
                str_val = _read_cstring(mem, qword, max_len=32, pid=pid)
                if str_val and len(str_val) >= 2:
                    tname = "str"
                    note = f'-> "{str_val}"'
                else:
                    tname = "ptr"
                    note = f"-> sub-object at {qword:#x}"
        elif not math.isnan(f64_val) and not math.isinf(f64_val) and 1e-4 < abs(f64_val) < 1e7:
            tname = "f64"
            val = round(f64_val, 6)
            rstr = str(val)
        elif not math.isnan(f32_lo) and not math.isinf(f32_lo) and 1e-3 < abs(f32_lo) < 1e6 and hi32 == 0:
            tname = "f32"
            val = round(f32_lo, 4)
            rstr = str(val)
        elif qword < 0x100000:
            if lo32 < 0x10000 and hi32 == 0:
                tname = "u32"
                val = lo32
                rstr = str(lo32)
            else:
                tname = "u64"
                val = qword
                rstr = str(qword)

        fields.append(FieldInfo(off=off, name=fname, type_name=tname, value=val, repr_str=rstr, note=note))

    return ObjectLayout(class_name=cname, addr=obj_addr, size=size, vtable=vtable, fields=fields)
