# pt_call — calling a function in the target, without writing `.text`

Date: 2026-10-18. Built on the primitive in `ONLEAVE-PTRACE.md`; gated by the tolerance
result in `SURVIVES-TRACING.md`.

## What it is

A `NativeFunction`: call an arbitrary address in a running process with caller-supplied
arguments and read the result.

```
pt_call <pid> --gadget <hex> --func <hex> [--args a,b,...] [--fp]
        [--reach-steps N] [--timeout SECS] [--dry-run] [--no-fp]
```

## Why not Frida

Frida's agent is a JS runtime injected into the target — megabytes written into executable
memory. Appdome's injection check reads `/proc/<pid>/maps`, keeps executable mappings
**that have a pathname**, mmaps the file on disk and byte-compares. That check is what
`CONTROL-STATE.md` recorded as "security threat detected" for a 4-byte `BRK`. A register
call writes no code at all, which is the entire point.

It is **not a VM**: the function runs for real, in-process, with the real heap, TLS and
globals, and its side effects are real. The only thing redirected is where it returns to.

## The mechanism

1. `SEIZE`, `INTERRUPT`, wait — thread stopped, registers readable
2. save `NT_PRSTATUS` **and** `NT_PRFPREG`
3. `x0..x7` = args, `x30` = gadget, `PC` = the function
4. `CONT`, then **poll with `INTERRUPT`** until `pc == gadget`
5. `x0` is the result (`d0` for a float)
6. restore both regsets, `DETACH`

## Three things that had to be measured, not assumed

**`CONT` + `waitpid` hangs.** A running thread that executes no syscall generates **no
event**, so `waitpid` blocks forever. The first version of this file hung with zero output
for that reason. `PTRACE_CONT` does not deliver a stop when the tracee reaches an address —
only a breakpoint or a signal does.

**Polling is sound here only because the gadget parks.** `b .` branches to itself, so once
entered the thread never leaves: however coarsely the poll runs, the stop lands with `pc`
exactly at the gadget and there is no window to miss. This would not be sound for an
arbitrary return address.

**A signal stop must be forwarded, not swallowed.** `PTRACE_CONT(pid, NULL, NULL)` passes
signal 0, which *discards* the pending signal so the tracee's own handler never runs.
Measured on the live game's main thread, swallowing turned an ordinary fault into a
once-per-second SIGSEGV storm. Group-stops (`SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU`) are the
exception — re-delivering those wedges the tracee.

## The gadget must be inside the target

`x30` has to point into the tracee's address space; the tracer's own code is a different
process. There is no safe default, so `--gadget` is required and its absence is a refusal
rather than a guess.

Alignment is not cosmetic. A scan for the `b .` **word** with no alignment check finds
**6982 hits** in the engine dump of which **4** are instructions — `engine+0x31374`,
`+0x2560E48`, `+0x26A9954`, `+0x26AA2A4`. An earlier version of `SURVIVES-TRACING.md` named
`engine+0x2d1`; that is `0x2d1 % 4 == 1`, a byte-pattern coincidence, and jumping there would
fault.

For the test target the gadget comes from the target itself (`GADGET=` line), so no scanning
or rebasing is involved at all.

## FP state is saved because a call clobbers it

A called function is free to destroy `d0-d31` and a float-heavy one will. A tracer that
restores only `NT_PRSTATUS` returns the **correct** answer *and* silently wrecks the
caller's FP state, corrupting the target's own arithmetic — a failure invisible at the call
site. `--no-fp` exists to demonstrate that damage, not to be used.

## The check

`call_check.sh` runs `call_device.sh` against `pt_target_call`, whose four functions have
answers known **before** the call:

| call | expected |
|---|---|
| `add(7, 35)` | `0x2a` |
| `sum8(1..8)` | `12345678` — order-dependent by construction, so a shifted register window gives a wrong number rather than a plausible one |
| `fmul(2.5, 4.0)` | `10.0` exactly (binary-exact, no tolerance needed) |
| FP survival | same call with and without `--no-fp`; the `--no-fp` run must leave FP changed, or the saving was never load-bearing |

Plus a dry-run that verifies `SETREGSET` by **read-back**: a tracer whose write silently
failed would still "complete" a call and return whatever was already in `x0`.

"A call completed" and "the call returned the right number" are different claims, and only
the second is worth anything.

## Status: VERIFIED — control and live

**Against a known-answer target** (`call_check.sh`, PASS=5 FAIL=0):

| call | expected | got |
|---|---|---|
| `add(7, 35)` | `0x2a` | `0x2a` |
| `sum8(1..8)` | `0xbc614e` | `0xbc614e` — all eight arg registers |
| `fmul(2.5, 4.0)` | `10.0` | `10` — float args in d0/d1, result in d0 |
| `call_deep(3)` | `2112.0061440060795` | exact — 64 stack doubles, SP and FP both survive |
| dry-run | `SETREGSET` read-back | verified |
| `--no-fp` | FP corrupted | `DIFFERENT` — the saving is load-bearing, not decorative |

`call_deep`'s expected value was computed independently in Python from the same arithmetic
and matches bit for bit.

**Against the live game** — `com.miniclip.eightballpool`, pid 23445, on `MCRenderer`
tid 23756, Appdome resident:

| what | result |
|---|---|
| `--dry-run` (register **write**, no call) | `SETREGSET` verified by read-back; game alive |
| `func=engine+0x2C3D9C0` (`mov w0,#0x1a; ret`) | `x0=0x1a` — 26, exactly |
| `func=engine+0x2BFF190` (`add x0,x0,#0x1b8; ret`) with `x0=8` | `x0=0x1c0` — 448 = 8 + 0x1b8 |

Three calls, **zero crashes**, game alive at the same pid and still focused on screen
afterwards. No "security threat detected". Every function address and the gadget were
verified in the **live process's memory** immediately before use, not just in the dump.

So: **arbitrary in-process code execution on this target, with arguments and a return
value, and no `.text` write.** The premise retracted in `WHY-RESTORE-CRASHES.md` — that
this "requires writing `.text`, which AppDome kills" — is closed by measurement.

### What is still not established

- Only two- and three-instruction leaves have been called, deliberately: they read no
  memory and touch no stack, so they cannot fault. Calling `FUN_03b941d0` (the integrator)
  needs a valid `ball*` **and** a valid `ctx*` — argument 1 was measured as "not a ball"
  in `SIM-FUNCTION.md`, so the ctx is still unidentified. That is the next real step, and
  it is a question about arguments, not about the mechanism.
- Repeated calls are tolerated in the small (3 calls). Appdome's integrity thread runs on
  its own schedule; it has not been given a long session to notice anything.
- The gadget used is in the engine's `.text`. It is only ever *jumped to* and never
  written, so a byte-compare sees nothing — but it does mean the thread's `pc` sits in a
  code mapping while parked, which an unusual check could notice. Untested.

## Bugs found during this work, all in the tooling

1. `CONT` + `waitpid` hung (a spinning thread generates no event).
2. `argc < 6` rejected the dry-run form every check starts with.
3. `--fp` was order-dependent: args were split while iterating, so `--fp --args 1.5,4`
   silently gave integers.
4. `pkill -f pt_target_call` matched the harness's **own command line** and killed the
   shell running it — another "no output at all" that reads as a dead target. Now `pkill -x`.
5. `--no-fp` skipped the FP **read** as well as the restore, so the damage comparison
   could never run and the check printed its fallback instead of a measurement.
6. `sum8` ended in `h * 0`, so argument 8 was **never tested** — a tracer that dropped x7
   would have passed. The FAIL that surfaced it was the test's expected value having an
   extra digit, not the primitive being wrong.

Six and five are the same shape: a test reporting PASS on a claim it could not check.

## The next step

Args for `FUN_03b941d0` need the `ctx*`. `FUN_03b93d98` (swept-AABB) is the better next
target — it takes plain coordinates, so its arguments can be constructed from a ball's
position without identifying the context object.

**Never the main thread** — it has a ~3.5s watchdog that kills silently
(`SURVIVES-TRACING.md`).
