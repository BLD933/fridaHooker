# Hardware breakpoints are dead on this device

**Status: closed. Do not re-investigate. Use the BRK #0 + ptrace path instead.**

## The finding

Every debug-register mechanism on this device (SM-A037G, kernel 4.19.191,
APatch) arms successfully, reports success, and then never traps.

Measured across three independent mechanisms, all agreeing:

| mechanism | result |
|---|---|
| `perf_event_open(PERF_TYPE_BREAKPOINT)` | opens, ring sized correctly, `data_head` stays 0 |
| `PTRACE_SETREGSET` / `NT_ARM_HW_BREAK` | returns success, regset reads back with address + enable bit set, nothing traps |
| data watchpoints (`BP_RW`, WCR/WVR) | also count zero |

The watchpoint row is the decisive one: a data watchpoint never touches the
execute fault path — different handler, different debug registers, different
`wps_disabled` flag. If suppression were specific to execute breakpoints, a
watchpoint would still fire. It does not. So the fault is in the debug
registers themselves, not in the execute path.

Critically, perf **does** record traps on the same thread at the same
addresses under other conditions (measured: 21,000 traps in a few seconds at
`move:`, 1,375,904 at the dispatch stub). The debug registers are free and
working in principle; they just do not trap for a process we attach to.

## Why `kh` reports zero

`khsample` / `rdwatch` / `bpreg` are correct. Verified byte-for-byte identical
behaviour to `rdwatch.c`, and `khsample`'s register decode was fixed to match
the reference exactly (see `b2cefdf`). They arm, print the correct ring bounds
`[0x1000,0x9000)`, and see `head=0 tail=0`.

**A zero from `khsample` is not evidence about the target.** It only means the
debug registers did not trap.

## What works instead

ptrace with a software breakpoint — `objcall.c` in the repo root.

1. `PTRACE_ATTACH` to the thread (works; the thread stops with SIGSTOP=19)
2. Write `BRK #0` (`0xd4200000`) over the target's first instruction
3. `PTRACE_CONTINUE`; on call, SIGTRAP → `waitpid` → the thread is now held
   *at* the target with real registers
4. Read registers via `PTRACE_GETREGSET` with `NT_PRSTATUS`
5. Restore the original instruction and detach on every exit path

Verified live: `GETREGSET ok (272 bytes): pc=0x74cb7d89f0 sp=0x7529bc1160
x0=0x74d572d3c8`.

### arm64 ptrace gotchas

- `PTRACE_GETREGS` / `SETREGS` return **EIO**. arm64 does not implement the
  legacy requests; they must go through `PTRACE_GETREGSET` / `NT_PRSTATUS`.
- The breakpoint site must be validated before the write, and the original
  word saved — a `BRK` left in the game's code crashes it on the next call.

## Trade-off

Writing `BRK #0` is a **real `.text` modification** and is detectable by an
integrity scan. That is a deliberate, accepted trade: hardware breakpoints
would be invisible but do not function. A `BRK` left behind by a killed tracer
is the real hazard — the original word must be restored on every exit path.