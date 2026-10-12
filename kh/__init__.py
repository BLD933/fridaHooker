"""kh — hardware-breakpoint register sampling for Android arm64.

Plant an execute breakpoint on any address in a running process and stream the
captured register state into Python. Nothing in the target's .text is modified
and no signal is delivered to it, so the process cannot observe the hook.

    import kh

    sess = kh.attach("com.example.game")
    sess.deploy_agent()                 # once, pushes the on-device sampler
    bp = sess.breakpoint(0x2c4881c, ["x0", "x19"], secs=5)
    for s in bp:
        print(hex(s.ip), hex(s["x0"]))
"""

from .agent import AgentError, KHSampleAgent, REMOTE_PATH, deploy
from .device import DeviceError, busiest_thread, find_base, read_mem, resolve_pid
from .regs import (
    MAX_REG,
    REG_BITS,
    REG_NAMES,
    RegError,
    Sample,
    build_mask,
    mask_names,
)
from .session import Breakpoint, Session, attach

__version__ = "0.1.0"

__all__ = [
    "attach",
    "Session",
    "Breakpoint",
    "Sample",
    "KHSampleAgent",
    "deploy",
    "build_mask",
    "mask_names",
    "resolve_pid",
    "find_base",
    "busiest_thread",
    "read_mem",
    "REG_NAMES",
    "REG_BITS",
    "MAX_REG",
    "REMOTE_PATH",
    "AgentError",
    "DeviceError",
    "RegError",
]