# The shot API — the engine's own names for aim, power and English

Date: 2026-10-21. Companion to `SHOT-INPUT.md`, which found the census; this is the
named API that came out of it.

## How the names were recovered

The engine dispatches on Objective-C selectors. A dispatch is
`adrp x1, #page` + `add x1, x1, #off`, where `page+off` is a **selref** — a pointer
slot holding the address of the selector string. Ghidra decompiles the dispatch as
`FUN_03dba2bc(obj, 0x4829750)`, a bare number, because the selref table is data Ghidra
does not follow.

But the selref slot's *contents* are a pointer to a string, and that string is in the
engine's own image. So the number Ghidra shows can be turned back into a name by
reading it out of the live process:

```python
slot = base + (0x4829750 - 0x100000)      # the selref
ptr  = struct.unpack("<Q", read(slot, 8))[0]
name = read(ptr, 48).split(b"\x00")[0]     # b'setAimAngle:'
```

`probes/probe_selref_names.py` does this for a window of code; the table below came from
running it over the shot controller's function.

## The shot controller

Two objects, found by the offsets the code reads them from:

| object | at | what it is |
|---|---|---|
| the **shot controller** | `param_1` | owns the shot; has `simulateShot:time:` |
| the **shot** | `param_1 + 0x4d0` | the aim/power/English state |
| the **cue animator** | `param_1 + 0x4e8` | animates the aim, power and English into place |
| the **English control** | `param_1 + 0x4e0` | the spin widget |

### The shot object (`+0x4d0`) — THE INPUTS

| selector | const | argument | meaning |
|---|---|---|---|
| **`setAimAngle:`** | `0x4829750` | `&double` | the aim, in radians |
| **`setPower:`** | `0x4829860` | `&double` | the power |
| **`setEnglish:`** | `0x48297d0` | `&double` | **the spin** |
| `setCueBallPosition:` | `0x48297b0` | `&double` (x,y) | |
| `setEnabled:` | `0x48297c0` | `int` | |
| `enabled` | `0x4828ed0` | — | getter |
| `visualGuide` | `0x4829500` | — | getter |
| `setState:` | `0x4829880` | `int` (5 or 8) | |
| `hideHand` / `showHand` / `isShowingHand` | `0x4828fc0` / `0x4829310` / `0x48290c0` | | |

**`setEnglish:` is the spin setter.** Not `setSpin:` — `setSpin:` exists on the ball
class and is dispatched nowhere; the shot's English goes through `setEnglish:` on the
shot object. That is why every write to the ball's `+0x48` did nothing: it is the
wrong object and the wrong method.

### The cue animator (`+0x4e8`) — the animated versions

`animateToAimAngle:time:`, `animateToPower:time:`, `animateToEnglish:time:`,
`animateCueBallToPosition:time:`. These take the same values and animate toward them,
which is why the game's controls feel like they ease into place.

### The controller (`param_1`)

| selector | const | meaning |
|---|---|---|
| **`simulateShot:time:`** | `0x4829df0` | **the oracle route** |
| `spectatorNominatedPocket:animationTime:` | `0x4829e20` | |

`simulateShot:time:` takes a float (the simulation time, in seconds) and a pointer to
an output. It is the engine's own shot simulation — the thing the project wanted to
build, already implemented.

## The aim formula

The aim comes from a **touch drag**, and the conversion is in the same function:

```c
fVar14 = (float)func_0x043f6850((float)(long)param_4 / -1000.0 + 0.25, 0);
```

`param_4` is a touch coordinate; it is scaled by -1/1000 and offset by 0.25, then
passed to a two-argument float function — almost certainly `atan2`. So the aim angle
is a function of the **drag position**, not of anything on the table. The game's aim is
a virtual-cue-steer, and the angle is computed from where the finger is.

The same function also reads two doubles from the caller's frame
(`[x29-0x50]` for the angle, `[x29-0x48]` for the power) and hands them to
`setAimAngle:` / `setPower:` — so the controller receives aim and power as
**arguments**, and passes them straight through.

## What this replaces

| was | is |
|---|---|
| write the ball's `+0x30` (velocity) | `setAimAngle:` + `setPower:` on the shot object |
| write the ball's `+0x48` (spin) | **`setEnglish:` on the shot object** |
| write `setSpin:` on the ball | nothing calls it |
| build a physics oracle from scratch | `simulateShot:time:` |

## The remaining unknown

**Who converts (aim, power, English) into the velocity?** The engine's `setVelocity:`
has **no direct caller** — it is dispatched only from inside the integrator, so the
shot release path goes through the selector. The write watchpoint on the cue's `+0x30`
is the way to find it: the writer's `ip` is inside that function.

The first watchpoint run caught the engine's `stop` (engine offset `0x2c48188`), which
**zeroes** the velocity and the spin — the shot resets the ball before it launches it.
So a watchpoint needs **many samples**, not one, and it has to be armed while a shot
is actually fired.

## The tools

| file | what it does |
|---|---|
| `probes/probe_selref_census.py` | every selector the engine dispatches, with counts |
| `probes/probe_selref_names.py` | name the selectors in a window of engine code |
| `probes/probe_bl_callers.py` | every caller of a known engine function, by scanning for BL |
| `probes/vel_watch.py` | write watchpoint on the cue's velocity — names the shot-release function |
