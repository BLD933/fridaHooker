# Hardware breakpoints: RETRACTED

The document that used to live here, `HW-BP-DEAD-ON-THIS-DEVICE.md`, claimed every
debug-register mechanism on this device arms successfully and then never traps, and
told future sessions not to re-investigate.

**That claim is withdrawn. It was wrong, and the reasoning behind it was the specific
error this project keeps making.**

## What it claimed

| mechanism | claimed result |
|---|---|
| `perf_event_open(PERF_TYPE_BREAKPOINT)` | opens, ring sized, `data_head` stays 0 |
| `PTRACE_SETREGSET` / `NT_ARM_HW_BREAK` | success, nothing traps |
| data watchpoints (`BP_RW`) | count zero |

and inferred from the watchpoint row that the fault was in the debug registers
themselves, because a watchpoint uses a different handler and different registers, so
execute-specific suppression would not explain it.

## Why it was wrong

The conclusion rested on a control that never executed. The session that produced it
armed a control address that does not run, read its silence as a finding about the
hardware, and compounded it by arming six breakpoints concurrently -- which this
project's own `probesites.sh` header says produces nonsense, two perf events on one
thread contending for the arm64 debug registers.

Both failure modes are recorded here because they are the two most expensive in this
project:

- **A control that never runs.** Zero traps is what a working probe on idle code looks
  like, and what a broken probe looks like. Only an address proven to execute
  distinguishes them. A hardware breakpoint fires BEFORE the instruction at its
  address, so a probe at a function's return address sees nothing if the function does
  not return — `btshape`'s `spin()` is an infinite loop, and an exit capture aimed at
  it reported "did not fire" for exactly this reason.
- **Concurrent arming.** Two events on one thread contend for the debug registers and
  both report nonsense.

## What is actually measured now

- `rdwatch` / `rdmulti` / `rdbt` on the perf transport: **1.3M+ hits in-game**, on the
  ObjC dispatch stub, with no `.text` write and no userspace signal.
- The `data_head` observation is real but is a property of the **mmap sampling path**,
  not of breakpoints. `PERF_TYPE_SOFTWARE` and `PERF_TYPE_HARDWARE` fill the same ring
  normally while `PERF_TYPE_BREAKPOINT` does not, so a breakpoint that does not fill
  the ring is not a breakpoint that does not fire. `kregs.c` works around it with
  `perf_event_create_kernel_counter`, whose overflow handler receives
  `struct pt_regs *` directly and never touches the ring.

## What survives from the old document

The `kh/` API and `khsample.c` in this tree are real and current, including the fix that
made register decoding use the requested mask rather than the record's own
`regs_mask`. The hardware is not dead. Only the conclusion was.
