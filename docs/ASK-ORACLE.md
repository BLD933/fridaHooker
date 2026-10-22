# How 8 Ball Pool is actually played — and what it means for asking the engine

Date: 2026-10-20. Sources: Miniclip's own support articles, and the game's own
behaviour measured live.

## The three inputs, and nothing else

The game is played with exactly three inputs:

| input | how the player sets it | what it means physically |
|---|---|---|
| **aim** | drag the cue | the direction the cue ball leaves on |
| **power** | pull the power bar back | how hard the cue strikes |
| **spin** | drag a dot on the cue ball's face | where the tip strikes the ball |

The spin dot is 2-D, and that is the part that matters here: **topspin, backspin, and
side spin are one control, not three.** Off-centre high = follow, off-centre low =
draw, off-centre sideways = english. The two lateral components and the vertical one
are the same knob.

> "you can tap the Cue Ball icon ... to bring up a zoomed-in view of the white ball.
> Dragging the red dot changes where your cue tip strikes, applying different types
> of spin" — Miniclip, *Basic Controls*

## The rules that constrain a legal shot

From the standard eight-ball ruleset (Wikipedia's summary, and Miniclip's own
variant):

* hit **your** group first, every shot, until your group is clear
* after the cue strikes an object ball, **some ball must hit a cushion**
* **the cue ball may not be pocketed** — a scratch
* table is **open** until a player legally pockets a called ball; that assigns
  solids or stripes
* the 8 is potted **last**, in a **called pocket** — an uncalled 8, or the 8 early,
  loses the game
* the turn ends on a foul, or on failing to pocket a ball

## What the engine therefore has to hold

A shot is: a direction, a magnitude, and a **pair** of spin components. The
project's plan already assumed this — the integrator's moving case is

```
pos += (vel + spin * K) * dt * friction
```

with **two** spin components, one for x and one for y. That matches the spin dot
being 2-D.

**And the plan's second question — "is spin an input?" — is answered by the
game's own design: yes, it must be.** A 2-D dot on the cue ball cannot be a
decoration. The remaining uncertainty is *where* it lives in the struct, and that
is a measurement, not an inference.

## What this changes in the project

Nothing in the game's rules changes the harness. It sharpens three things:

1. **The search is 2-D in power only.** Ghost-ball fixes the direction (the cue must
   strike the target's centre), so the free parameters are power, and — if the player
   is allowed to choose it — spin. That makes a **3-D search** (power x spin-x x
   spin-y), not a 2-D one, and the plan's "1D in power" is only true for shots where
   the spin is pinned.

2. **A "pot" is not the whole question.** The engine answers "did the ball go in",
   but a *legal* shot also has to hit the right ball first and a cushion afterwards.
   The oracle has no notion of legality: it integrates whatever velocity it is given.
   Legality is a separate question, and one the harness can answer separately (which
   ball was struck first, did anything reach a rail).

3. **The aim is not free.** In the game the player aims a cue; the harness aims a
   velocity. Those agree only if the engine turns a direction + power into the
   velocity it integrates. Which is the thing the harness has been assuming and has
   not measured.

## The measured part: the oracle cycles

The re-register route — put a pocketed ball back with four fields and touch nothing
else — is what makes a repeatable oracle. It was documented as validated over eight
cycles; `reregister.py` did not exist in any branch, so the claim had no code behind
it.

Now it does, and the claim holds:

```
=== cycle 1 ===  16 on the table
  potted: [0]   on the table: 15
  re-registered 1 ball(s)
  after re-register: 16 on the table, still potted [], game alive: True
... (4 cycles)

  cycles completed        3
  balls potted            3
  balls re-registered     3
  cycles that ended whole 3
  THE ORACLE CYCLES
```

A ball was potted, re-registered, and the table was whole again, with the game
alive, three times out of three. That is the repeatable oracle the project needed.

**Why this is safe and the restore is not.** The re-register writes four fields:
position, velocity, state, and the ball's index. It does **not** write the ball's
0x180-byte snapshot over the struct, because a potted ball's memory has been
released and what now lives there is somebody else's — that is the crash
(`WHY-RESTORE-CRASHES.md`). And it does **not** touch the ball's engine instance at
+0x18: a live instance stays live, which is exactly what a clone gets wrong
(`CRASH-LOCATED.md`).

## The clone is still the wrong shape

The clone copies the instance pointer, so the clone and the real ball share one
engine object, and the engine frees it. Giving each clone its own instance needs
the engine's own constructor — which is still the open item.

**The class descriptor is now located.** All sixteen balls share one class pointer,
and on this build it reads at engine offset `0x4b522f0` (Ghidra `0x4c522f0` — the
data mappings carry the +0x100000 shift; so do the code mappings, as two independent
measurements confirm: the step is at `base+0x3a94dd4` and Ghidra calls it
`FUN_03b94dd4`). That is where the constructor and the teardown live.

## What is still open

* **Where the spin is.** The docs disagree — `docs/CONSOLIDATED.md` says +0x48,
  `LIVE-PHYSICS.md` says +0x84 — and neither was measured. The scan that would
  measure it is written (`ask/ask_unknowns.py`); it is blocked on a harness bug, recorded
  in that file's header, that makes a control failure look like a result.
* **Whether the engine clamps a velocity.** The plan's third unknown. A first
  measurement is in `ask/ask_unknowns.py`, and it is not yet trustworthy for the same
  reason: it fired at a potted ball.
* **The clone's own engine instance.**
