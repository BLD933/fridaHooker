# The plan for `.call` — running the engine's own code, in the engine's own process

Date: 2026-10-21. What `.call` is: `Call.load_so()` puts a compiled `.so` into the live
game and `Call.call()` runs a function inside it, in-process, with the real heap, the
real TLS and the real globals. No `.text` write, so AppDome's integrity check has
nothing to find.

## What `.call` is already good for

**1. The engine's own setters, in the target, with an instant read-back.** This is
done and it works. A payload calls `setVelocity:` / `setSpin:` / `setState:` on a
ball and reads the ball's fields back in the same instruction stream, so the
engine's reassertion cannot be mistaken for the write having failed:

```
before_vx 0.0   →  after_vx -30.0
before_sx 0.0   →  after_sx 100.0
before_state 1.0 → after_state 2.0
```

**2. The missing measurement, which is why the last two hours of chasing were
going in circles.** Every host-side attempt to see what the engine does with a
value has the same defect: the round trip is ~1.8 s, and the engine reasserts its
fields inside that window. The host measured the reassertion and called it "the
engine ignores the write". `.call` removes the round trip, and that single change
turned "the engine ignores velocity" into "the engine took velocity, and then
something else moved the ball".

**3. The getters are still not callable directly, and the reason is specific.**
They return their result through the AAPCS64 indirect-result register — **x8** for a
struct — and `pt_call` sets x0..x7 but not x8. The engine wrote its result to
`0x8`, and the process died with a fault at `0x8` on MCRenderer. A payload fixes
this: it can set x8 itself, because it is compiled code running in the target. That
turns "read the engine's own getter" from impossible into one instruction.

## What `.call` is for NEXT — in priority order

### 1. Find where the SHOT's aim and power live, by asking the engine

This is the open question, and it is now narrow. The live integrator dispatches the
`velocity` getter on **x19**, and the measurement says:

| register | what it is | velocity |
|---|---|---|
| **x19** | **array slot 2** — a real ball, halfwidth 136.0 | `(0, 0)` |
| x20 | **not in the array**, halfwidth reads 0.0 | — |

So the integrator integrates a ball it fetched from the **array**, and the object it
was handed is a different thing. The ball's own `+0x30` is where the engine reads
velocity for a ball — which means the original project guess was right, and the
confusing measurements were the reassertion, not a wrong offset.

**What is still missing is the aim and power**, because the shot's *direction* did
not come from the velocity write: writing `v=(200,0)` moved the cue to
`(-8.458,-48.785)`, and in the payload runs the ball flew the identical 227.847
units with velocity `(0,0)`, with spin `(0,0,0)`, and with state 2. Something other
than the ball's fields set that motion.

The way to find it, with `.call`:

* **Read the shot object.** The step's `param_1` is the table and the integrator
  dispatches `objectAtIndex:` on it. The shot's aim and power are in a shot object
  that the table hands out. A payload can walk the table's own accessors and
  enumerate them.
* **Then ask the table for the aim.** A payload can call the *getter* — with x8 set
  correctly, which is the thing the host cannot do — and read the aim angle and the
  power as the engine itself sees them.
* **Then write them**, with the same setters, and watch the trajectory change.

### 2. Make the spin a real input, and measure it

The spin is a 3-vector at `+0x48/+0x50/+0x58` on the ball, and the game's own spin
control does **not** write it — the only writer caught by a watchpoint was the
engine's `stop`, zeroing it. So the game holds the spin somewhere else, and the
integrator's selector list contains **no `spin`** at all, only `velocity`,
`position`, `radius`, `tableBounds`, `balls`, `count`, `objectAtIndex:`.

A payload can settle this by calling the `spin` getter (with x8 correct) on the
table and on each ball, and by calling `isMovingOrSpinning` — whose disassembly
already reads `+0x30`, `+0x48`, `+0x50` and compares them against a threshold. If
`isMovingOrSpinning` is true for a ball whose spin the payload wrote, then spin IS
read, and the reason the trajectory did not change is the shot path, not the field.

### 3. Read a returned struct, safely

`exit_at(struct=...)` accepts a `struct` argument and **silently ignores it** —
`ExitHook._decode` is never called, so `decoded` is permanently `None`. The audit
fixed a bug in a function that does not run.

A payload is the replacement: it can call the getter, catch the out-pointer, and
copy the struct into a buffer the host can read. That is the same trick the
`spin_payload` already uses, generalised.

### 4. Build the oracle: a payload that answers "would this shot pot?"

The end state, and it is what `.call` makes possible and nothing else can:

* the payload sits in the target, loaded once;
* the host asks it a question — "given this target, this pocket and this power,
  does it pot?" — and it answers by calling the engine's own **clone/simulate**
  path, which the game has (`simulateShot:time:`, `simulateRelease`,
  `simulateDragWithDistance:`) and which runs the REAL physics without touching
  the real table;
* the answer comes back in one call, in milliseconds, with no round trip and no
  reassertion to race.

The clone route's crash was never about the physics — it was that a clone copied
the ball's engine instance, and the engine freed it (`CRASH-LOCATED.md`). A payload
that calls the engine's own constructor gets a fresh instance and sidesteps the
whole class of bug.

## The constraints, and they are not negotiable

| constraint | why | consequence |
|---|---|---|
| **never call on the main thread** | the main thread has a ~3.5 s watchdog that kills the game | always the physics thread (MCRenderer) |
| **a call FREEZES that thread** | the call stops the thread until it returns | no long calls; keep the payload's work bounded |
| **getters need x8** | AAPCS64 indirect result | the host cannot call them; only a payload can |
| **payloads must import nothing** | an unresolved import is a payload that dies at the first call | `spin_payload.c` imports nothing, deliberately |
| **`Call.free()` after every load** | each `load_so` leaks a page | the payload is loaded once and kept, not per question |
| **`gadget_in(region=...)` is required** | the engine's mapping is `(deleted)`, so there is no name to match | the region is passed explicitly |
| **8 arguments maximum** | x0..x7 | the payload takes its arguments through a struct in memory instead |

## The first concrete step

Extend `spin_payload.c` into a **query payload** with three entry points:

```
query_spin(ball, out)      -- the engine's own spin getter, with x8 set correctly
query_shot(table, out)      -- the shot object's aim and power, via the table's
                               accessors
apply_shot(shot, vx, vy)    -- write the aim and power back through the engine's
                               own setters
```

`query_spin` is the cheapest and it settles the open question: if the engine's own
getter returns what the payload wrote to `+0x48`, then the field is live and the
trajectory problem is elsewhere. If it returns zero, the field is dead and the spin
lives somewhere else entirely — and the payload can search for it in one pass.

Both are one call each, on the physics thread, with the game alive afterwards — the
same shape as the `spin_payload` run that already worked.
