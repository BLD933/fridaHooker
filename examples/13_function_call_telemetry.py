"""Example 13: Blackbox Function Telemetry & Call-Trace Prober.

    python3 examples/13_function_call_telemetry.py

WHAT THIS IS
------------
When reversing internal game functions (such as `IntegrateBall` or `ApplyImpulse`),
you want to know:
  - What arguments are passed in `x0` through `x7` and `d0` through `d7`?
  - Who called this function (caller return address in `x30`)?
  - What does it return in `x0` or `d0`?

Traditional tracers patch the function prologue in `.text` with `BRK` or trampolines,
which gets the process killed by anti-cheat scanners.

`hooker.tracer` uses NON-INVASIVE HARDWARE BREAKPOINTS (`perf_event_open`):
  1. Arms an execute breakpoint in the CPU debug registers (`DBGBVR`).
  2. Traps on entry with ZERO bytes written to code.
  3. Decodes AAPCS arguments (`x0-x7`, `d0-d7`) and caller (`x30`).
  4. Resolves symbols via `Resolver` / `ModuleMap`.
  5. Formats a clean call trace.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hooker import Device, Hook, FunctionTracer, CallTrace
from hooker.watch import WatchResult


def main():
    print("=== Example 13: Blackbox Function Telemetry Prober ===\n")

    dev = Device(transport_mode="auto")
    pkg = "com.miniclip.eightballpool"
    pid = dev.pid_of(pkg)

    if pid is not None:
        print(f"[+] Attached to live target {pkg} (PID {pid})")
        hook = Hook(pkg, device=dev)
        # Probe candidate function at engine base + 0x2c4856c
        func_addr = hook.base + 0x2c4856c
        print(f"[*] Tracing function invocations at {func_addr:#x}...")

        with hook.trace_function(func_addr, max_hits=3, secs=5.0) as t:
            # Game executes on physics thread...
            pass
        t.show()
    else:
        print("[-] Target process not running; running simulated call telemetry demo.")

        # Simulate telemetry trace formatting
        class MockResolver:
            def resolve(self, addr):
                class Res:
                    demangled = "PhysicsEngine::IntegrateBall(double)" if addr == 0x7e001000 else "MainLoop::Tick()"
                    name = "sub_integrate"
                    module = "libengine.so"
                    offset = 0x1000
                return Res()

        tracer = FunctionTracer(addr=0x7e001000, resolver=MockResolver())

        # Simulate 2 captured hardware breakpoint hits
        wr = WatchResult(
            addr=0x7e001000,
            tid="27142",
            traps=2,
            regs=[
                {"x0": 0x7f400010, "x1": 1, "x2": 0, "x30": 0x7e002500},
                {"x0": 0x7f400010, "x1": 1, "x2": 0, "x30": 0x7e002500},
            ],
            exit={"ret": 0},
        )

        tracer.parse_result(wr)
        # Manually add float argument d0 for demonstration
        for t in tracer.traces:
            t.args_float["d0"] = 0.016667

        print("\n[*] Formatted Call Trace Report:")
        tracer.show()


if __name__ == "__main__":
    main()
