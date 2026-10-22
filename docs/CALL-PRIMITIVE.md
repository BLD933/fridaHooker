# The Call primitive: arbitrary function calls with no `.text` write

`hooker/call.py` (added 2026-10-18) is Frida's `NativeFunction` built on
`PTRACE_SETREGSET`: x0..x7 carry arguments, x30 points at a `b .` park gadget inside the
target, PC is set to the function. No code is written anywhere.

## Verified against its own control target

`pt_target_call` exists for exactly this: four functions whose answers are arithmetic, plus
a park gadget, plus a syscall-free spin loop so the thread is runnable rather than parked.

```
gadget found at 0x6308778a98  (banner said 0x6308778a98)  MATCH

call_add(2,3)     -> 5          OK
call_fmul(2.5,4)  -> 10         OK     float args in d0/d1
call_sum8(1..8)   -> 12345678   OK     all eight argument registers arrive
call_deep(3)      -> 3          (64 doubles on the stack; SP and FP restored)

pidof pt_target_call: 7251     same pid as before: True
```

The `sum8` expectation is `a*1e7 + b*1e6 + ... + h`, not the plain sum -- the weights are
deliberately coprime-ish so that a shifted register window returns a wrong number rather
than a plausible one. My first run compared it to 36 and called a *correct* answer wrong.
The function was doing its job; the test was the defect.

## Why this matters enormously to the routes measured today

Every route this session closed was closed by the same missing capability: **we could read
and write data, but not execute code.**

| route | blocked by | now |
|---|---|---|
| clone the balls / sandbox | needed `malloc` for scratch; every guessed region was reclaimed (measured: a magic page survived 28s then was overwritten) | **call `malloc` and own the memory legitimately** |
| Path D, the ball container | needed a hook on the calling code | call the getter directly |
| the named API (`getBallPositionForNumber:`, `setVelocity:`) | needed execution | callable if the address is reached |

**And it is invisible to AppDome.** The published analysis (APPDOME.md) traces the check to
a file-versus-memory comparison on executable mappings. A register call writes nothing, so
memory still matches the file byte-for-byte. That is precisely the difference from the KPM
BRK+XOL hook, which patched `.text` and got "Security Threat Detected".

## The constraints, all from the module's own docstring and worth repeating

* **The gadget must be inside the target.** `x30` points into the target's address space,
  so `gadget_in(region=...)` scans the target's own executable mappings and refuses rather
  than guessing. Alignment matters: an unaligned scan found 6982 hits in one engine dump of
  which 4 were instructions.
* **Pass the working thread, not the UI thread.** Freezing the UI thread alone for ~3.5s is
  fatal on this game with no ptrace involved.
* **Polling, not `PTRACE_CONT`.** A thread executing no syscall generates no event, so
  `CONT` + `waitpid` blocks forever. Polling is sound here only because `b .` parks
  permanently: however coarsely it polls, the stop lands with `pc` exactly at the gadget.
* **FP is saved and restored.** Without it a call returns the right answer and silently
  wrecks the caller's `d0-d31`.

## Next

Call `malloc` in the game, place sixteen ball copies in memory that the game's own
allocator handed us, redirect the array, and ask the engine questions without touching the
real table. That is the cloning route, and it is now reachable.

## malloc works in the game, and the memory stays ours

The first real use of the primitive, and it answers the question every scratch attempt was
trying to answer by guessing:

```
libc load bias 0x7090649000, malloc offset 0x49090 -> malloc at 0x7090692090
physics tid 23756, gadget in the engine at 0x6ed8e32374

malloc(64) -> 0x6f4db80c40
malloc(64) -> 0x6f344d19c0        distinct -- it really allocated
wrote 32 bytes -> readback MATCH

t+05s INTACT   t+10s INTACT   t+15s INTACT
t+20s INTACT   t+25s INTACT   t+30s INTACT
```

Every earlier attempt at scratch memory was a guess about ownership:

| attempt | outcome |
|---|---|
| zero-run scan | passed a 5s window, reclaimed mid-run, **game died** |
| array "spare" slots | not spare -- they were code addresses |
| 90% into the 402 MB arena | survived 28s, then overwritten |
| **`malloc` via Call** | **30s and intact, and owned by contract** |

The difference is not the address or the size. It is that `malloc` records the block as in
use in the game's own allocator, so nothing reclaims it. Guessing at zeros cannot do that,
and no amount of watching for 5 seconds, 30 seconds or 40 seconds can substitute for it --
which is exactly what the two failed probes demonstrated.

`symbol resolution` note: malloc's address came from the on-device libc's dynamic symbol
table (`readelf -sW` on the pulled file) plus the map's load bias. That is a general method
for any exported libc function -- free, memcpy, pthread_create -- and it needs no guesswork.
