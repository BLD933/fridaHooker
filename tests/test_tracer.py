"""Tests for Blackbox Function Telemetry (hooker/tracer.py)."""
from hooker.tracer import CallTrace, FunctionTracer
from hooker.watch import WatchResult


class MockResolver:
    def resolve(self, addr: int):
        class Res:
            demangled = "PhysicsEngine::IntegrateBall(double)" if addr == 0x7e001000 else "MainLoop::Tick()"
            name = "sub_integrate"
            module = "libengine.so"
            offset = 0x1000
        return Res()


def test_call_trace_summary():
    trace = CallTrace(
        hit_index=1,
        func_addr=0x7e001000,
        caller_addr=0x7e002500,
        caller_symbol="libengine.so+0x2500",
        func_name="PhysicsEngine::IntegrateBall",
        args_int={"x0": 0x7f400010, "x1": 1, "x2": 0},
        args_float={"d0": 0.016667},
        ret_val=0,
    )
    summary = trace.summary()
    assert "[HIT #1]" in summary
    assert "PhysicsEngine::IntegrateBall(x0=0x7f400010, x1=1, x2=0, d0=0.0167)" in summary
    assert "from libengine.so+0x2500" in summary
    assert "-> return 0x0" in summary


def test_function_tracer_record_sample():
    resolver = MockResolver()
    tracer = FunctionTracer(addr=0x7e001000, resolver=resolver)

    sample = {
        "x0": 0x70008000,
        "x1": 42,
        "x30": 0x7e003000,  # Caller return address
    }
    ct = tracer.record_sample(sample, hit_index=1, exit_dict={"ret": 1})

    assert ct.hit_index == 1
    assert ct.func_addr == 0x7e001000
    assert ct.caller_addr == 0x7e003000
    assert ct.caller_symbol == "MainLoop::Tick()"
    assert ct.args_int["x0"] == 0x70008000
    assert ct.args_int["x1"] == 42
    assert ct.ret_val == 1


def test_function_tracer_parse_watch_result():
    tracer = FunctionTracer(addr=0x7e001000)

    # Mock WatchResult with two samples and exit dict
    wr = WatchResult(
        addr=0x7e001000,
        tid="5678",
        traps=2,
        regs=[
            {"x0": 100, "x1": 200, "x30": 0x7e004000},
            {"x0": 101, "x1": 201, "x30": 0x7e004000},
        ],
        exit={"ret": 0},
    )

    traces = tracer.parse_result(wr)
    assert len(traces) == 2
    assert traces[0].hit_index == 1
    assert traces[0].args_int["x0"] == 100
    assert traces[1].hit_index == 2
    assert traces[1].args_int["x0"] == 101
    assert traces[1].ret_val == 0

    show_str = tracer.show()
    assert "=== Function Telemetry" in show_str
    assert "2 invocations captured" in show_str
