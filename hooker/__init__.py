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
"""
from .device import Device
from .gate import Gate
from .hook import Hook, StaleAddressError
from .memory import Memory
from .method import Method, Observation, Violation
from .recorder import capture_live, replay, replay_multi
from .watch import Watch, WatchResult, mask_for, POOL_SIZE
from .symbols import SymbolTable
from .modules import ModuleMap
from .regions import RegionMap
from .capture import save_capture, load_capture
from .resolver import Resolver, LibSymbols, resolver
from .kpm import Kpm, KpmError
from .intercept import Interceptor, Invocation
from .ptraceleave import PtraceLeave, PtraceLeaveError

__all__ = [
    "Hook", "Device", "Memory", "Watch", "WatchResult", "Gate", "mask_for",
    "Method", "Observation", "Violation", "POOL_SIZE", "StaleAddressError",
    "capture_live", "replay", "replay_multi",
    "SymbolTable", "ModuleMap", "RegionMap", "save_capture", "load_capture",
    "Resolver", "LibSymbols", "resolver",
    "Kpm", "KpmError", "Interceptor", "Invocation",
    "PtraceLeave", "PtraceLeaveError",
]