# Where "asking the engine" actually stands

Date: 2026-10-18. Six MCRenderer-launch cycles in one session; every address re-derived
per launch from `Device.engine_base` / `pick_physics_tid`.

## What works

**The oracle answers.** A ball reached `state == 4` (pocketed) through the gate route by
writing only to `/proc/pid/mem`:

```
force  500  -> ball 13 to ( -94.2,  -4.4)   state 1
force 1000  -> ball 13 to (  74.2,  12.4)   state 1
force 2000  -> ball 13 to ( 154.9, -64.8)   state 4   <- POCKETED
restore: clean
```

**And it discriminates** — 500 and 1000 did not pocket. A search would be meaningful rather
than trivially yes.

**No `.text` is written.** The only writes are the gate byte and ball velocities, both via
`pwrite` to `/proc/pid/mem`. AppDome never fires. This is the same mechanism the
GameGuardian long-line cheats use (see AIM-RESEARCH.md), and it is the reason the gate route
survives where a KPM BRK+XOL hook does not.

## What is blocked, and by what

**`pkill` is not a stop.** Killing `holdbyte` leaves the byte at `x22` at 1, so the engine
keeps integrating. Measured:

```
after launching holdbyte:      byte = 1   (running)
after pkill holdbyte:          byte = 1   STILL RUNNING
after writing 0 to x22:        byte = 0   stopped
```

Clearing the byte explicitly took a failed restore from **12 balls differing to 1**. Any
ask loop that means to stop the engine must write 0, not merely kill the writer.

**One ball will not restore** (`0x7094b59688` in that run). CONSOLIDATED.md section 6
records that the engine reasserts a field on the cue, which is the likely cause, but the
field has not been identified. This matters only for *repeated* asks: it is what makes
ask N+1 start from a different table than ask N.

## Why the search loop was the wrong shape

The first ask loop swept force, with the rack restored between asks. It produced
non-determinism — the same shot three times gave three different positions — because the
restore raced the integrator. That whole class of problem disappears for a **single** ask,
which is what a direct shot needs:

* **direction is computed, not searched.** Ghost-ball: the cue must strike the target's
  centre, so its centre at contact is `2*target - pocket`.
* **power is looked up, not searched.** CONSOLIDATED.md's measured curve:
  `v=20 -> 9.9`, `30 -> 22.3`, `55 -> 74.9`, `70 -> 113.9`.
* **the engine confirms with one ask.**

## Two real bugs found in the single-ask run

1. **The velocity write does not survive to the shot.** Wrote `v=(70.00, 0.05)`, read back
   `v=(26.69, 0.02)` — the engine had already decelerated it before the shot registered, so
   the cue travelled far less than the geometry asked for. The write lands; it does not
   *hold*. This is the same effect CONSOLIDATED.md records as drag, and it means a power
   written from outside is not the power the ball gets.

2. **The geometry was degenerate in that run.** Cue `(-63.5, 0)`, target `(89.88, 0.04)`,
   pocket `(127, 0)` are collinear, so the ghost point lies along the same line and the
   construction asks for a dead-centre stun shot — the limit case. A rack freshly broken
   puts the cue on the head spot with a ball directly down the table, so this will recur.
   The construction needs a guard: when cue, target and pocket are within a few degrees of
   collinear, either pick a different target or offset the aim to give follow.

## What is not established

* Whether a **single ask with the velocity compensated** (write the value that survives to
  the shot, not the value wanted at the strike) can pocket a chosen ball on purpose. The
  one pocket was found by a force sweep, not by geometry.
* Whether the one non-restoring ball can be made to restore, which decides whether
  *repeated* asks are possible. Not needed for the direct case.
* Whether `spin` at `+0x48` is an input. Still only ever read, never written.

## The next measurement

One ask, with the shot chosen to avoid the collinear case, and the velocity overshot to
compensate for the deceleration measured above. Success is `state 4` on the *chosen*
target from a *computed* direction — which is the thing the whole session has been building
toward, and the first time the shot would be chosen rather than swept.

## The sandbox: invoke the engine WITHOUT touching the real balls

Measured, 2026-10-18. This removes every blocker listed above at once.

The engine's ball loop reads its pointers fresh each iteration:

```
ldr x26, [x8, x27, lsl #3]        x8 = array base, x27 = slot index
```

So the array is an indirection we control. Point it at **copies** of the 16 structs and the
engine integrates the copies:

```
array holds 24 pointers; 16 validate as balls
scratch at 0x2000040                        (a 6KB zero run, engine's own writable segment)
copies validating as balls: 16/16
array now points at copies for 16/16 slots
wrote v=(400.0, 0.0) -> readback (400.000, 0.000)     [engine stopped]

COPIES that moved:    16
ORIGINALS that moved: 0
array restored to the original 24 pointers
```

**The engine integrated sixteen copies and the real table did not move by 1e-3.**

What this fixes, each of which was an open problem:

| problem | before | with the sandbox |
|---|---|---|
| restore | 16 blobs racing the integrator; 12 of 16 failed to take | **nothing to restore** |
| residual drift | one ball never returned (`0x7094b59688`) | the originals are never written |
| velocity decay | wrote 70, read back 18-27 | **readback exact** — written while stopped |
| repeated asks | non-deterministic (3 runs, 3 different positions) | identical: same copies, same start |
| cost per ask | ~6 KB back over 16 round trips | 128 bytes of pointers |

**No `.text`, no trap, no AppDome exposure** — the array and the copies are both ordinary
writable memory, written through `/proc/pid/mem`.

The protocol:

```
stop engine                                  write 0 to x22, do not merely pkill
copy 16 structs -> scratch
point array[i] -> copy[i]                    one 8-byte write per slot
write the shot into the sandbox cue          engine stopped, so the value HOLDS
start engine, wait for rest
read the copies                              this is the answer
point array back at the originals            one 8-byte write per slot
```

A failed ask cannot damage the game: the worst case is orphaned copies in scratch memory,
because the real structs are never written.

### What is still unknown

Whether anything else holds a ball pointer **directly** rather than through the array — a
shot object, a cached cue reference. If it does, the physics acts on copies while that
holder reads the originals, and the two would disagree. This run does not answer it: it
shows the array indirection is sufficient for the integrator to run on copies, and that the
originals do not move when it does.

The symptom to watch for is a shot whose sandbox result contradicts what the game reports
on screen. If that appears, the direct holders have to be found and redirected too.
