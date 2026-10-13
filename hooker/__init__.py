"""hooker -- a small API over the hardware-breakpoint machinery.

    from hooker import Hook

    hook = Hook("com.miniclip.eightballpool")
    with hook.physics_gate() as g:
        hook.memory.write_pair(g.cue() + 0x30, 250.0, 0.0)

Why hardware breakpoints rather than Frida or a ptrace script: AppDome SIGKILLs the
process when a BRK sits in the game's `.text`, which is how any method-injecting tracer
behaves here. `perf_event_open` with PERF_TYPE_BREAKPOINT programs the arm64 debug
registers, so nothing is written to code and no signal reaches userspace.

The primitives live in predict_shot.py and four device-side tools. This package wraps
them; it does not reimplement them.
"""
from .device import Device
from .gate import Gate, PhysicsGate
from .hook import Hook
from .memory import Memory
from .watch import Watch, WatchResult, mask_for

__all__ = [
    "Hook", "Device", "Memory", "Watch", "WatchResult",
    "Gate", "PhysicsGate", "mask_for",
]