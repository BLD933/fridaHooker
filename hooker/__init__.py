"""hooker -- hardware-breakpoint hooking for Android processes.

General. Nothing here knows what any particular game is; target specifics live in
targets/ and are imported explicitly.

    from hooker import Hook

    hook = Hook("com.example.game")
    step = hook.find_function("fd7bbda9")
    with hook.gate(addr, 1) as g:
        g.require()                       # cheap; the gate can drop

Why hardware breakpoints rather than ptrace or a library injector: an integrity scanner
kills the process when it sees a breakpoint in the game's code, which is how every
method-injecting tracer behaves in practice. `perf_event_open` with
PERF_TYPE_BREAKPOINT programs the arm64 debug registers, so nothing is written to code
and no signal reaches userspace.

For the 8 Ball Pool target:

    from hooker.targets.eightballpool import PhysicsGate
    with PhysicsGate(hook) as g:
        g.cue()

To measure something honestly:

    from hooker import Method
    with Method(hook) as m:
        obs = m.observe(hook.tid, addr, regs=["x8"], control=CONTROL)
        # raises if the control is silent; returns None rather than a misleading 0

The primitives wrap predict_shot.py and four device-side tools; they are not
reimplemented here.


WHAT IS VERIFIED WHERE
======================

Three tiers, and they are not interchangeable. A green unit suite proves the logic is
self-consistent; it does not prove the logic is right about a phone. Everything below was
run on a Samsung SM-A037G, kernel 4.19.191, and the tier is stated because the
difference between "unit-tested" and "device-verified" has been the difference between a
finding and a non-finding four times in this project.

  DEVICE-VERIFIED against a live multi-threaded target (pt_spin)
    Hook, Device, Memory, Watch, WatchResult, Gate, Method, Observation, Kpm,
    StaleAddressError.
    perf_event_open execute+data breakpoints read-only; the 6-slot pool; trap counts;
    register capture by mask; x29 frame walks; hold_byte gating a live field; the KPM
    write paths (write_reg, write_ret, spoof, skip) with the module loaded under the
    correct superkey. PtraceLeave's .text-free write: mapped r-xp hashed byte-identical
    on both sides, the target alive afterwards, the write landing on ONE call.

  DEVICE-VERIFIED against a single-threaded loop (btshape, pt_spin)
    Interceptor, Invocation, PtraceLeave, PtraceLeaveError.
    Same probes, no thread contention and no packing. Everything in the row above was
    true here first, and Interceptor's per-call shape was only exercised here.

  DEVICE-VERIFIED against the live game (com.miniclip.eightballpool, 374 threads)
    HotRegionHunter, HotRegion, SymbolResolver, Call, CallError.
    profile/profile_variant/profile_thread/report_vaddr/callers_of all ran against
    pid 18921 with the libc control firing 178830-196303 traps per run. The hunter's
    hunt() found the 66MB engine mapping at 5676 samples and verified it by trap;
    SymbolResolver dumped the image and disassembled the hot window to valid ARM64.
    Call called arbitrary functions on the live game's physics thread (MCRenderer):
    a constant-returning leaf gave its exact constant and an `add x0,x0,#0x1b8` leaf
    gave 448 from an argument of 8, with the game alive and no crash afterwards. The
    argument registers, the park gadget, the FP save/restore and the return value are
    all exercised there; the raw primitive behind it is proven against known answers in
    call_check.sh (5/5, including a bit-exact 64-double result).

  HOST-UNIT-TESTED ONLY -- never run against a phone
    SymbolTable, ModuleMap, RegionMap, mask_for, Violation, KpmError, capture_live,
    replay, replay_multi, save_capture, load_capture, save_recording, Resolver,
    LibSymbols, resolver, BaseTransport, SocketTransport, AdbTransport, FpsimdResult,
    demangle, ParseError, MemoryReadError, ResolveError, parse_aob, ThreadWatcher,
    ThreadInfo, StructView, Struct, Field, MemoryScanner, dump_vtable, inspect_object,
    VMethod, VTableInfo, FieldInfo, ObjectLayout, PointerChain, PointerScanner,
    SpeedHack, VirtualClock, StructWatcher, Mutation, FunctionTracer, CallTrace,
    Signature, SigMaker.
    The last four DID read a real mapped libc off the device (4168 symbols from the
    game's own symtab), but only the lookup path -- no hook was ever built from a symbol
    they resolved. RegionMap and ModuleMap classification edges are fixtures.
    The two error types are pure host-side control flow, and their entire job is what
    they REFUSE -- so they stay host-tested until parser_device_check.py runs on hardware.

  DEVICE-VERIFIED, and also HOST-VERIFIED by EXECUTION
    SoFile, SoError.
    The .so loader's parser and relocator. On the host, proven by executing a relocated
    library in Unicorn (tests/test_so.py, 21 tests, including a mutation test proving the
    relocations are load-bearing). On the device: a compiled .so was loaded into the live
    game and its functions called -- add3(1,2,3) = 6, dmul(2.5,4.0) = 10.0, and
    say(21) = 42, which means the call went through the GOT to the REAL libc puts.
    free() released the page and the game survived. Three bugs were found by running it
    and are recorded in LOAD-SO.md.

  NOT VERIFIED AT ANY TIER
    Reading FP/SIMD registers through the KPM. `struct pt_regs` has no d0/s0, so the
    kernel-exception route cannot carry one -- but ptrace's NT_PRFPREG can (528 bytes,
    measured). SocketTransport / Hook.read_float_regs / Watch.read_fpsimd now expose
    the ptrace float read directly.

TWO THINGS THAT ARE MEASURED, NOT ASSUMED, and are load-bearing elsewhere in this repo:

  NT_ARM_HW_BREAK returns ENOSPC on this device, and a valid address gives ENOSPC while
  address 1 gives EINVAL -- so the kernel validates the address before consulting slots,
  and the execute-breakpoint pool for ptrace is EMPTY, not contended. That is why
  PtraceLeave single-steps NT_PRSTATUS instead.
  ID_AA64DFR0_EL1.BRPs reads 6 on this device, which is where POOL_SIZE comes from.
"""
from .device import Device
from .gate import Gate
from .hook import Hook, StaleAddressError
from .hunter import HotRegion, HotRegionHunter
from .symbol_resolve import SymbolResolver, ResolveError
from .memory import Memory, MemoryReadError, parse_aob
from . import profile
from .method import Method, Observation, Violation
from .parse import ParseError
from .recorder import capture_live, replay, replay_multi, save as save_recording
from .watch import Watch, WatchResult, mask_for, POOL_SIZE, ThreadWatcher, ThreadInfo
from .symbols import SymbolTable
from .modules import ModuleMap
from .regions import RegionMap
from .capture import save_capture, load_capture
from .resolver import Resolver, LibSymbols, resolver
from .kpm import Kpm, KpmError
from .intercept import Interceptor, Invocation
from .ptraceleave import PtraceLeave, PtraceLeaveError
from .call import Call, CallError
from .so import SoFile, SoError
from .transport import BaseTransport, SocketTransport, AdbTransport, FpsimdResult
from .demangle import demangle
from .types import StructView, Struct, Field
from .scanner import MemoryScanner
from .rtti import dump_vtable, inspect_object, VMethod, VTableInfo, FieldInfo, ObjectLayout
from .pointer import PointerChain, PointerScanner
from .speed import SpeedHack, VirtualClock
from .diff import StructWatcher, Mutation
from .tracer import FunctionTracer, CallTrace
from .sigmaker import Signature, SigMaker

__all__ = [
    "Hook", "Device", "Memory", "Watch", "WatchResult", "Gate", "mask_for",
    "Method", "Observation", "Violation", "POOL_SIZE", "StaleAddressError",
    "capture_live", "replay", "replay_multi", "save_recording",
    "SymbolTable", "ModuleMap", "RegionMap", "save_capture", "load_capture",
    "Resolver", "LibSymbols", "resolver",
    "Kpm", "KpmError", "Interceptor", "Invocation",
    "PtraceLeave", "PtraceLeaveError", "Call", "CallError", "SoFile", "SoError",
    "HotRegion", "HotRegionHunter", "SymbolResolver", "ResolveError",
    "ParseError", "MemoryReadError",
    "BaseTransport", "SocketTransport", "AdbTransport", "FpsimdResult",
    "demangle", "parse_aob", "ThreadWatcher", "ThreadInfo", "StructView", "Struct", "Field",
    "MemoryScanner", "dump_vtable", "inspect_object", "VMethod", "VTableInfo", "FieldInfo", "ObjectLayout",
    "PointerChain", "PointerScanner", "SpeedHack", "VirtualClock",
    "StructWatcher", "Mutation", "FunctionTracer", "CallTrace",
    "Signature", "SigMaker",
]