# Pinpointing the simulate function — what is pinned, and what is refuted

Date: 2026-10-17. `com.miniclip.eightballpool` **pid 21810**, engine base
**0x7741c4f000**, physics thread **tid 22287 (MCRenderer)**. The game restarted mid-session,
so every address below is from this launch; `Device.engine_base(pid)` is how it is
re-derived, never hardcoded.

## Pinned on this build

### The gate — the switch that makes the body run

```
x22 = 0x7752363ef8        read at physics_step+0x40
byte[x22+0]  = 0x00       the gate
f64 [x22+8]  = 0.0031506  the timestep
```

`physics_step` is entered even at rest (3 traps in 8s); its **body** is skipped by
`ldrb w8,[x22]; cbz w8`. The effect is measured, not assumed:

| gate byte | fetch traps in 8s |
|---|---|
| `0x00` (idle) | **0** |
| held to `0x01` | **16** |

A note worth keeping: trapping at the function's *entry* catches `x22 = 0x19b0`, which is
not a pointer — the register has not been loaded yet. `+0x40` into the body is where it
becomes the timestep struct. The documented `0.0049` timestep is not a constant; this run
reads `0.00315`.

### The ball array — confirmed by the validator, not by resemblance

Trapping the fetch gives `x8 = 0x775907dd00`, and reading it back yields **exactly 16
pointers, all 16 validating with `halfwidth == 136.0`** at `+0x10`. That is the same
predicate `hooker.types.BALL` uses, so the array is identified by the engine's own marker
rather than by looking like an array of floats.

```
engine+0x3A94F50   ldr  x26, [x8, x27, lsl #3]    ; the ball
                   mov  x0, x26                   ; ball as arg 0
                   mov  x1, x24
                   bl   0x77459092bc              ; returns a function pointer
                   mov  x8, x0
                   mov  x0, x26
                   mov  x1, x24
                   blr  x8                        ; <- indirect: a virtual call
                   tst  w0, #0xff
                   ...
                   and  w3, w21, #0x1             ; the per-ball flag
                   mov  x0, x20
                   mov  x1, x26                   ; the ball
                   bl   0x77456e31d0              ; <- engine+0x3cba390
```

`w3 = w21 & 1` is the flag CONSOLIDATED.md §4 describes as a per-ball flag passed to
`IntegrateBall` — visible here in the instruction stream.

## Refuted

**`IntegrateBall = 0x3A90FD8` is not an integrator on this build.** That address holds
destructor epilogue:

```
ldr x0, [sp, #152] ; bl <free>
ldr x0, [sp, #160] ; bl <free>
ldr x0, [sp, #168] ; bl <free]      ... down the stack
```

No prologue within 0x400 bytes before it, and **0 traps with the gate held** where the fetch
beside it fired 16. The offset was presumably correct for the earlier dumped image; it must
not be trusted against a live build.

Also refuted this session, for the record: `STEP_OFF = 0x3A94DD4` was **not** stale. Its 239
traps in 4s looked like drift, but on an idle table the gate skips the body, so a few
entries and zero fetches is the designed state. The documented prologue `fd7bbda9` is
genuinely not there; the entry is `stp d9, d8, [sp, #-112]!`.

## Not yet pinned

The per-ball integrator's **entry**. The `bl` target above (`engine+0x3cba390`) read 0 traps
in one run — but the control in that same run also dropped from 36,810 to 7,766, so the zero
is unconfirmed: it may be the wrong address or a state where it does not run. That
distinction is exactly the one this project's rules exist to keep, and it is unresolved.

To close it: hold the gate, confirm the control is in its usual range, then sweep the
fetch's neighbourhood — every `bl` target within one function of `+0x3A94F50` — with the
control attached, keeping only candidates that fire. The ball pointer is known now
(`x26`, validated by `halfwidth`), so the winner's signature can be confirmed by checking
that its `x1` reads back as a validated ball.

## Why this matters for driving the simulate

The gate is the handle. Holding one byte makes the engine integrate on demand, and the ball
array address is known and self-validating, so:

1. set the cue's velocity at `+0x30`
2. hold the gate
3. the engine runs its own solver, with its own friction model
4. read the positions back

That is what `predict_open.py` does, and it is verified live:

```
$ python3 predict_open.py 0 250
  id= 0 (-63.500, 0.000) -> (-63.500, 38.521)  d=(0.000, 38.521)
```

What is **not** yet available is calling `IntegrateBall` directly on my own arguments
outside the game's own loop — that needs the entry above.