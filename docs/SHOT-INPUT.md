# The shot's inputs — aim, power, English — found by census

Date: 2026-10-21. This supersedes the assumption that the ball's own `+0x30` /
`+0x48` fields are the shot input. They are not: they are the integrator's *outputs*.

## What the census measured

The engine dispatches on Objective-C selectors. A dispatch is an `adrp x1, #page` +
`add x1, x1, #off` pair, where `page+off` is a **selref** — a pointer slot holding the
address of the selector string. Scanning the engine's whole 66 MB code mapping for
every such pair, and reading the selref table (13 MB) to name each slot, gives:

```
$ python3 probes/probe_selref_census.py
19908 dispatches, 2786 distinct selectors
```

The physics-relevant ones:

| selector | dispatches | note |
|---|---|---|
| `position` | 151 | |
| `setPosition:` | 319 | |
| `velocity` | 10 | the integrator reads this |
| `setVelocity:` | 4 | the integrator writes this |
| `radius` | 14 | |
| `balls` | 27 | |
| `objectAtIndex:` | 84 | |
| `setState:` | 16 | |
| `stop` | 4 | |
| `move:` | 2 | |
| `rotate:` | 2 | |
| **`spin`** | **2** | and see below |
| **`setSpin:`** | **0** | **nothing in 66 MB dispatches it** |
| **`setAimAngle:`** | **4** | |
| **`setPower:`** | **4** | |
| `aimAngle` | 2 | the getter |
| `animateToEnglish:time:` | 2 | the game calls the spin control *English* |
| `getCueBall` | 10 | |

### The spin is read in exactly ONE place, and only as a zero test

`spin` is dispatched twice, both at engine offset `0x3a954a4` / `0x3a954bc`, and the
result lands in `d0, d1, d2`:

```
0x77d05714bc  adrp x1, #0x77d18a2000   ; 'spin'
0x77d05714c0  add  x1, x1, #0xde8
0x77d05714c4  blr  x9                  ; the getter
0x77d05714c8  ldp  d2, d1, [sp, #0x70]
0x77d05714cc  ldr  d0, [sp, #0x80]
...
0x77d05714fc  adrp x8, #0x77d1e2d000
0x77d0571500  ldr  d3, [x8, #0x340]    ; an epsilon
0x77d0571504  fcmp d2, d3
0x77d0571508  b.ne  #0x77d057151c
0x77d057150c  fcmp d1, d3
0x77d0571510  b.ne  #0x77d057151c
0x77d0571514  fcmp d0, d3
0x77d0571518  b.eq  #0x77d0571554     ; ALL THREE ZERO -> skip
0x77d057151c  ldr  d0, [sp, #0x50]     ; otherwise -> rotate: with it
```

So the spin is used to decide whether to call `rotate:` — a **visual** rotation of the
ball — and for nothing else. The integrator never sees it.

### The integrator dispatches 17 selectors and `spin` is not one of them

```
velocity x4   balls x10   position x4   radius x4   tableBounds x6
setVelocity: x4   count x2   objectAtIndex: x2   indexOfObject: x2
setState: x2   stop x2   addToBallRunner:playSound: x2   move: x2
isFastComputationEnabled x2   tableProperties x2   getPockets x2
countByEnumeratingWithState:objects:count: x2   getLogicalFrameTime x2
```

`isMovingOrSpinning` reads `+0x48` and `+0x50`, but only as a **threshold test**
(`fcmp` against an epsilon) — it never hands the value to the integrator.

**Consequence.** `+0x48` is a live field (the engine's own `spin` getter reads it, and
`isMovingOrSpinning` reads it), but it is not the shot input. Something upstream turns
(aim, power, English) into the velocity the integrator reads, and that function is the
real input.

### Where aim and power live

`setAimAngle:` and `setPower:` are dispatched on **the object at `x20+0x4d0`** of
the shot controller, and both take a **pointer to a double** (`x2 = sp+...`):

```
0x77cfb4e1a0  mov  x0, x27          ; the shot object
0x77cfb4e1a4  adrp x1, #0x77d1205000 ; 'setAimAngle:'
0x77cfb4e1b4  add  x2, sp, #0x80    ; &angle
0x77cfb4e1c4  blr  x8

0x77cfb4e1d4  ldr  x27, [x20, #0x4d0]
0x77cfb4e1d8  str  d0, [sp, #0x70]  ; &power
0x77cfb4e1e0  adrp x1, #0x77d1205000 ; 'setPower:'
0x77cfb4e1f8  blr  x8
```

The value comes from the caller's frame: `ldur d0, [x29, #-0x50]` for the angle and
`ldur d0, [x29, #-0x48]` for the power — i.e. they are **arguments** to the function
that contains this code, not fields read from the shot object.

## What this kills

* **"the ball's `+0x30` is the shot input"** — the integrator reads velocity from the
  ball, but the ball's velocity is what the integrator *computed*. The input is
  upstream of it.
* **"the spin field is dead"** — it is not dead, it is *visual*. `rotate:` is a
  rendering call; the game's spin control animates the ball's spin, and the physics
  gets its curve from the aim/power/English triple instead.
* **"`setSpin:` is the setter to call"** — **no code in the engine dispatches it.**
  The engine's `setSpin:` implementation exists (engine offset `0x2c49918`) and writes
  `+0x48/+0x50/+0x58`, but nothing in the game calls it. It is dead code in this build.

## What this leaves, and the next step

The remaining question is the function that takes (aim, power, English) and produces
the velocity. The census names the pieces:

* the shot controller object at `x20+0x4d0`, with `setAimAngle:` / `setPower:`;
* `animateToEnglish:time:` — the English/spin control, animated;
* `getCueBall` — the ball the shot applies to.

The next step is a **live watchpoint on the cue ball's `+0x30`**, armed at the moment
the game fires a real shot, and the writer's `ip` is that function. That is the one
measurement that finds it directly, and it needs the game to fire a shot — the user's
cue.

## The tools

| file | what it does |
|---|---|
| `probes/probe_selref_census.py` | every selector the engine dispatches, with counts; `--name X` to annotate the callers |
| `probes/probe_selref_names.py` | name the selectors in a window of engine code |
| `probes/probe_spin_callers.py` | the narrower scan: who dispatches `spin` / `setSpin:` |
| `query_payload.c` + `query_call.S` + `probes/query_run.py` | call the engine's own getters with x8 set, so a struct return lands in a real buffer |

## Two traps, both paid for

* **The ADRP immediate must be decoded from the 32-bit word**, not from the instruction
  bytes: `immhi` is bits[23:5] and `immlo` is bits[30:29], which straddle four bytes.
  Decoding it the obvious way gives a different page, and every selref then resolves
  to garbage — which reads as "the engine dispatches nothing".
* **The selref table is 13 MB, not one page.** The physics code uses the page at
  `base+0x4B22000` and the shot code uses `base+0x4545000`; the page has to come from
  each `adrp`, and a scan of a single page misses the entire shot code.
