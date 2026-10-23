"""Blackbox Function Telemetry & Call-Trace Prober.

Traces internal C/C++ function calls in real time without writing a single
byte to .text, inspecting AAPCS arguments (x0-x7), caller return addresses (x30),
and return values via hardware breakpoints:

    with hook.trace_function(func_addr, max_hits=5) as t:
        # ... perform game action ...
        pass
    t.show()

    # Terminal output:
    # [HIT #1] physics_step(x0=0x7f400120, x1=1, x2=0x0) from libengine.so+0x3a94 -> return x0=0
    # [HIT #2] physics_step(x0=0x7f400120, x1=1, x2=0x0) from libengine.so+0x3a94 -> return x0=0
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any


@dataclass
class CallTrace:
    """Telemetry captured from a single invocation of a function."""
    hit_index: int
    func_addr: int
    tid: str | int | None = None
    caller_addr: int | None = None
    caller_symbol: str | None = None
    func_name: str | None = None
    args_int: dict[str, int] = field(default_factory=dict)
    args_float: dict[str, float] = field(default_factory=dict)
    ret_val: int | float | None = None

    def summary(self) -> str:
        name = self.func_name or f"{self.func_addr:#x}"
        args_parts = []
        for reg in ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"]:
            if reg in self.args_int:
                val = self.args_int[reg]
                val_str = f"{val:#x}" if val > 4096 else str(val)
                args_parts.append(f"{reg}={val_str}")

        for reg in ["d0", "d1", "d2", "d3"]:
            if reg in self.args_float:
                args_parts.append(f"{reg}={self.args_float[reg]:.4f}")

        args_str = ", ".join(args_parts)
        caller_str = f" from {self.caller_symbol}" if self.caller_symbol else (
            f" from {self.caller_addr:#x}" if self.caller_addr else ""
        )
        ret_str = f" -> return {self.ret_val:#x}" if isinstance(self.ret_val, int) else (
            f" -> return {self.ret_val}" if self.ret_val is not None else ""
        )

        return f"[HIT #{self.hit_index}] {name}({args_str}){caller_str}{ret_str}"

    def __repr__(self) -> str:
        return f"<CallTrace #{self.hit_index} {self.func_name or hex(self.func_addr)}>"


class FunctionTracer:
    """Probes and formats call traces for native ARM64 functions."""

    DEFAULT_REGS = ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x30"]

    def __init__(
        self,
        hook: Any = None,
        addr: int = 0,
        max_hits: int = 5,
        secs: float = 10.0,
        capture_return: bool = False,
        resolver: Any = None,
    ):
        self.hook = hook
        self.addr = addr
        self.max_hits = max_hits
        self.secs = secs
        self.capture_return = capture_return
        self.resolver = resolver
        self.traces: list[CallTrace] = []

    def _resolve_symbol(self, addr: int) -> str | None:
        if addr is None:
            return None
        if self.resolver:
            try:
                res = self.resolver.resolve(addr)
                if res and (res.demangled or res.name):
                    return res.demangled or res.name
            except Exception:
                pass
        if self.hook and hasattr(self.hook, "resolver") and self.hook.resolver:
            try:
                res = self.hook.resolver.resolve(addr)
                if res and (res.demangled or res.name):
                    return res.demangled or res.name
            except Exception:
                pass
        if self.hook and hasattr(self.hook, "modules") and self.hook.modules:
            try:
                lbl = self.hook.modules.label(addr)
                if lbl:
                    return lbl
            except Exception:
                pass
        return None

    def record_sample(
        self,
        regs: dict[str, int],
        hit_index: int | None = None,
        exit_dict: dict | None = None,
        tid: str | int | None = None,
    ) -> CallTrace:
        """Parse raw sample dictionary into a typed CallTrace."""
        idx = hit_index if hit_index is not None else (len(self.traces) + 1)
        caller_addr = regs.get("x30")
        caller_sym = self._resolve_symbol(caller_addr) if caller_addr else None
        func_sym = self._resolve_symbol(self.addr)

        args_int = {}
        for r in ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"]:
            if r in regs:
                args_int[r] = regs[r]

        ret_val = None
        if exit_dict and "ret" in exit_dict and exit_dict["ret"] is not None:
            ret_val = exit_dict["ret"]

        trace = CallTrace(
            hit_index=idx,
            func_addr=self.addr,
            tid=tid,
            caller_addr=caller_addr,
            caller_symbol=caller_sym,
            func_name=func_sym,
            args_int=args_int,
            ret_val=ret_val,
        )
        self.traces.append(trace)
        return trace

    def parse_result(self, watch_result: Any) -> list[CallTrace]:
        """Convert a WatchResult from Watch.trap into CallTraces."""
        if not watch_result:
            return []

        tid = getattr(watch_result, "tid", None)
        regs_list = getattr(watch_result, "regs", [])
        exit_info = getattr(watch_result, "exit", None)

        traces = []
        for i, sample in enumerate(regs_list):
            ct = self.record_sample(
                sample,
                hit_index=i + 1,
                exit_dict=exit_info if (i == len(regs_list) - 1) else None,
                tid=tid,
            )
            traces.append(ct)
        return traces

    def trace(self) -> list[CallTrace]:
        """Run hardware breakpoint prober against live target."""
        if not self.hook or not hasattr(self.hook, "watcher"):
            return self.traces

        res = self.hook.watcher.trap(
            self.addr,
            regs=self.DEFAULT_REGS,
            count=self.max_hits,
            secs=self.secs,
            want_exit=self.capture_return,
        )
        return self.parse_result(res)

    def show(self) -> str:
        """Format and print all captured call traces."""
        name = self._resolve_symbol(self.addr) or f"{self.addr:#x}"
        header = f"=== Function Telemetry: {name} ({len(self.traces)} invocations captured) ==="
        if not self.traces:
            out = f"{header}\n  (no hits recorded)"
            print(out)
            return out

        lines = [header]
        for t in self.traces:
            lines.append(f"  {t.summary()}")
        out = "\n".join(lines)
        print(out)
        return out

    def __enter__(self) -> "FunctionTracer":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.hook and not self.traces:
            self.trace()
        return False
