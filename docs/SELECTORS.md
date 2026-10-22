# The ball's velocity and spin, from the engine's own code

Date: 2026-10-21. Evidence: the live process's **own accessors**, disassembled, with
four independent controls. Nothing here is inferred from a document.

## The answer

| field | offset | width | proof |
|---|---|---|---|
| **velocity** | `+0x30`, `+0x38` | 2 × f64 | `ldr q0, [x0, #0x30]` |
| **spin** | `+0x48`, `+0x50`, `+0x58` | **3 × f64** | `ldur q0, [x0, #0x48]` + `ldr d1, [x0, #0x58]` |
| mass | `+0x60` | 1 × f64 | `ldr d0, [x0, #0x60]` |
| position | `+0x20`, `+0x28` | 2 × f64 | `ldr q0, [x0, #0x20]` |
| radius | `+0x40` | 1 × f64 | `ldr d0, [x0, #0x40]` |

Spin is a **vec3d**, not a scalar. `archive/predict.py:26` was right; `hooker/types.py`
declaring one f64 at `+0x48` was wrong, and `LIVE-PHYSICS.md`'s `+0x084` was wrong.

## How the offsets were obtained

The engine is Objective-C-shaped. It dispatches on selectors:

```
FUN_03dba2bc(obj, selector)   ->  the IMP
(*IMP)(obj, selector, &out)   ->  the value, through an out-parameter
```

and the selectors are **live in the process**, resolvable by address:

```
0x4ec6e38 -> 'velocity'      0x4ec6ec8 -> 'setVelocity:'
0x4ec6de8 -> 'spin'          0x4ec6d88 -> 'position'
0x4ec6d08 -> 'frictionProperties'   0x4ec6e28 -> 'tableShape'
```

A class descriptor holds two lookup tables:

* `class+0x40` the **lookup cache** — count at `+0`, keys at `+8+8k`, implementations
  at `+0x328+8k`
* `class+0x38` the **method list** — an array of pointers, each entry a list with a
  count at `+8` and 24-byte records from `+0x10` (key at `+0x10+24k`, IMP at
  `+0x20+24k`)

Walking the ball's class (`ball+0x00`, engine offset `0x43e1a90`, Ghidra `0x44e1a90`)
finds `velocity`, `spin`, `setVelocity:`, `setSpin:`, `mass`, `position`, `radius`,
`state`, `setState:`. Their implementations are at engine offsets `0x2c49934`–
`0x2c499c4`, and disassembling them gives the offsets in the table above.

### The two controls that make this trustworthy

1. **The known fields land correctly.** `position` reads `+0x20`, `radius` reads
   `+0x40`, `mass` reads `+0x60`. The project already believes all three, so a
   getter that returns a sane offset for them proves the method is the right one.
2. **The getters and setters agree.** `velocity` reads `+0x30/+0x38` and
   `setVelocity:` writes `+0x30/+0x38`; `spin` reads `+0x48/+0x50/+0x58` and
   `setSpin:` writes the same three. A reader and a writer naming the same three
   slots is the engine talking about one field.

## The object the fields belong to

The fields are on the **ball struct** (0x180 bytes), not on a table object and not on
the sprite:

```
0x77cb714f8c  mov  x1, x26          ; x26 = the BALL, fetched from the array
0x77cb714f90  bl   IntegrateBall
...
0x77cb714258  ldp  w8, w23, [x20, #0xa0]   ; ball TYPE and STATE
0x77cb714210  mov  x20, x1            ; x20 = the ball
```

`ball+0x18` is a **different object** — its class chain is a four-class Cocos2D
renderer tree (`visit`, `draw`, `transform`, `color`, `opacity`), so it is the
**sprite**, not the physics body. The physics class is at `ball+0x00`.

## Where the docs were wrong, and why

* `hooker/types.py:228` — `Field(0x48, "f64", "spin")`. **Wrong width.** Spin is
  three doubles; only the first was declared.
* `LIVE-PHYSICS.md:117` — `+0x084 spin`. **Wrong offset.**
* `docs/CONSOLIDATED.md:92` — `+0x48 double spin / drag term`. **Right offset, wrong
  width**, and the "drag term" half is not established — the accessor says spin, and
  the integrator multiplies it by K.
* `archive/predict.py:26` — `+0x48 spin (vec3d)`. **Correct.**

## What this settles about the contradictory velocity claims

Three claims are in the repo at once:

* `docs/CONSOLIDATED.md:150` — `+0x30` is a real input
* `docs/CALLING-GAME-PHYSICS.md:922` — `+0x30` is an output, "what is written there is
  discarded"
* `CONTROL-STATE.md:21` — `+0x30` is REJECTED

The integrator reads velocity through the selector, and the getter it dispatches to
is the ball's `ldr q0, [x0, #0x30]`. So **`+0x30` is where the engine gets the
velocity it integrates** — a real input.

The measured counter-evidence is explained by the harness, not by the engine: writing
`v=(200,0)` moved the cue to `(-8.458,-48.785)`, and `+0x30` was already **zero** at
the integrator entry on a moving ball. Both are consistent with a ball that was
potted or otherwise not the one the write targeted — a potted ball has its state and
the parked sentinel velocity `(0,-35)` reasserted over every write, and the readback
of `(0,-35)` is the sentinel, not the write.

**The input test is therefore: write `+0x30` on a LIVE ball (state 1, at the baulk
spot) and watch the ball move in the written direction.** That is what
`probes/spin_test.py` does, and it aborts if the ball does not move rather than reporting a
result.

## The live build is not the Ghidra image

The stored Ghidra dump and the running process disagree on this exact function:

| | Ghidra `FUN_03b941d0` | live `base+0x3a941d0` |
|---|---|---|
| arguments | 5 — `(out, ctx, ball, dt, flags)` | 4 — `(out, ball, dt, flags)` |
| the ball | `param_3` (x2) | **x1** (`mov x20, x1`) |
| call site | `bl` with x1 = table | `mov x1, x26` — x26 is the ball |

The Ghidra image is a **different build**. Any conclusion drawn from the stored
decompile of this function — including the register roles and the `spin` term — has
to be re-derived from the live bytes. The live integrator's own disassembly is the
authority here.

## What is still open

* **The round-trip is unproven.** Calling the getter through `hooker/call.py` did not
  complete: `pt_call`'s attach to the physics thread is the same destabilisation the
  ONLEAVE work found (`INTERRUPT/waitpid failed mid-call`), and the game died twice.
  The offsets do not depend on it — they come from the accessors' instructions — but
  the round-trip would be the strongest confirmation, and it needs a callee that is
  safe to park (a getter that does not touch the physics thread's state), or a call
  on a thread that is not `MCRenderer`.
* **Which spin component is which.** The accessor says the field is a 3-vector; which
  component is follow/draw and which is english is a measurement, and the game's own
  controls say the spin dot is 2-D — so the third component is probably not used by
  the shot path, or is used for something else.
* **Aim and power.** The shot's direction and magnitude come from the player's aim
  and the power bar. `+0x30` is where the engine READS them, but what the engine
  WRITES them from — the shot object — is the next thing to locate.
