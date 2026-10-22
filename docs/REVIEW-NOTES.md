# Review of the hooker capability matrix — checked, not agreed with

Two claims from the review were testable on the device. One is right, one is wrong, and
the wrong one is load-bearing: it is what makes row 16 look viable against a real game.

## Claim 1 — `POOL_SIZE = 6` matches `ID_AA64DFR0_EL1.BRPs`  → **CONFIRMED**

`cpu_brps.c` reads the register on this device:

```
ID_AA64DFR0_EL1 = 0x0000000000000006
  BRPs (breakpoint slots) = 6   -> POOL_SIZE should be 6
  WRPs (watchpoint slots) = 0
  context size            = 0
measured on this device  = 6 armed, 2 refused at 8
MATCH
```

So `POOL_SIZE = 6` is not a guess and not x86's 4. The review's architectural reasoning
holds, and pinning to the measured value is right.

## Claim 2 — row 16 uses `NT_ARM_HW_BREAK` / `PTRACE_SETREGSET`  → **WRONG**

The review's table says of `PtraceLeave`:

> **No** (Uses `NT_ARM_HW_BREAK` / `PTRACE_SETREGSET`) · **Millisecond latency:**
> context-switching to a user-space tracer

Both halves are wrong on this device, and they are the same fact seen twice.

**It does not use `NT_ARM_HW_BREAK`.** That note type returns `ENOSPC` here:

```
site 0x78d00e8f30 NOT ARMED: perf_event_open: No space left on device
```

and `pt_slots.c` localised it — a valid address gives `ENOSPC` while address 1 gives
`EINVAL`, so the kernel validates the address before consulting slots: the execute
breakpoint pool is **empty**, not contended. So there is no hardware-breakpoint route
here at all, through ptrace or anything else.

**Which is why it single-steps**, and therefore the latency figure is wrong by orders of
magnitude. `onleave2.c` uses `NT_PRSTATUS` and walks one instruction at a time to the
call site, then through the callee, then to the return address. That is hundreds or
thousands of stops, not one.

`step_cost.c`, measured on this device:

```
ptrace single-step: 500 stops in 0.025 s
  per stop          = 50.5 us
```

Against `perf_event_open` on the same hot loop:

```
traps in 4s: 34667 = 8666.75 traps/second
```

So:

| | cost | target notices? |
|---|---|---|
| perf trap | ~0.12 µs | no — no context switch |
| ptrace stop | **50.5 µs** | yes — stopped every time |
| ptrace hook (rows of stops) | 50.5 µs × N | yes, for the whole hook |

A single call's hook is a few hundred stops, so ~10–20 ms of wall clock with the thread
frozen throughout. The review quotes "millisecond" for ONE stop; the actual unit is 50 µs
and the hook is many of them.

## What the review got right, and I agree with

- `POOL_SIZE` from measurement rather than assumption (confirmed above).
- **Silent fallbacks are the real failure mode.** This session produced eleven checks that
  could not fail, and the worst one manufactured a finding — an entire 66 MB engine
  "does not execute" — from a leaked probe's `NOT ARMED` line parsed as `traps=0`.
- The KPM path is genuinely microsecond: it fires in the kernel exception vector and
  mutates `pt_regs` without scheduling out. That is the reason it is standing, and it is
  why it can hook a thread this project cannot slow down.

## The claim the review did not make, and should have

Row 16's `.text`-free-ness is real and it is the only feature here that changes **one**
call. But it buys that by paying a stop per instruction, and it is not usable against a
target whose call loop it cannot catch — which on this game is unknown and, on the one
target measured, means the thread must be spinning in user space with no blocking
syscall in the loop at all.

Neither row is "the better hook". They are different instruments:

| | `.text` | latency | scope | usable against |
|---|---|---|---|---|
| KPM | **modified** | ~µs, in-kernel | every call from arming on | anything, including a 700 Hz game thread |
| PtraceLeave | untouched | ~50 µs × N, thread frozen | **one call** | a target you can slow down and that runs in user space |

