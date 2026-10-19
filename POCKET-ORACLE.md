# POCKET-ORACLE.md — the oracle answers, and then the game dies

The question the user wanted: *can this ball be pocketed, and with what force and angle.*
The engine answers it. Getting the answer crashes the game.

## What works

**1. The engine simulates real shots.** `trajectory.py`, three identical runs:

```
shot: vel (0, 300) at state 1
   t(ms)    pos_x      pos_y      vel_x     vel_y    state
     189  -63.5000    19.2897     0.0000 -164.9874     1
     930  -63.5000   -35.1267     0.0000   74.8695     1  <- BOUNCE, bottom rail
    2701  -63.5000    54.9055     0.0000  -21.9196     1  <- BOUNCE, top rail
    4894  -63.5000    32.7663     0.0000   -0.0000     1  -> at rest
```

`32.7663` on all three. The user could see the ball being fired.

**2. `state 4` is genuine pocketing, not only the state-2 artifact.** `pocket_map.py`:
aiming at a head corner reaches state 4; aiming at the head rail *between* the pockets does
not. That control is what makes the reading mean anything.

**3. Ghost-ball aim reaches the object ball.** The first oracle aimed 45 deg — the geometry was
`ghost = 2*object - pocket`, which is the right direction at the wrong distance, putting the
target 89.8 units behind the ball instead of one ball diameter. The cue sailed past without
touching it (`collision.py`: cue travelled 164 units, object `path_len` stayed `0.00`).

Corrected to

```
u       = normalize(pocket - object)      # the line the object must leave on
contact = object - u * 2r                 # r = radius 3.80048
aim     = normalize(contact - cue)
```

the aim becomes **2.5 deg** instead of 45, and the object ball moves — 55.98, 67.80, 161.35,
190.28 across trials. The strike is real.

**4. The oracle returned a positive.** `pocket_oracle2.py`, corrected geometry, power 1600:

```
ghost, power 1600   obj state 4   moved 107.99   pocketed=YES   gone:[11, 14]
```

The object ball reached state 4 and two balls were reported gone. The engine answered
"yes, this ball can be pocketed, at this power and angle".

## What breaks

It does not reproduce, and the game dies.

```
repro.py, 3 trials, power 1600, same rack:
  trial 1: object state=1  moved 55.98  state4 balls: [10]   game alive True
  trial 2: object state=None           state4 balls: none   game alive False
```

Tombstones 06 through 11 were all SIGSEGV on the MCRenderer physics thread, fault addresses
`0x16af10`, `0x0`, `0x40`, `0x40` — null-ish dereferences deep in the physics.

## The isolation: it is pocketing, not power or repetition

`crash_iso.py` fired the same shot five times at rising power, straight down +y (a direction
that reaches the far rail and bounces but does not hit the rack):

```
power   cue moved  pocketed   game after
300     32.8       none       alive
600     0.0        none       alive
1000    4.3        none       alive
1600    0.0        none       alive
2500    43.6       none       alive
```

Five shots, up to power 2500, no pockets — **the game survived every one.**

## CORRECTION — the first conclusion was too simple

The conclusion drawn from that was "the crashes track pocketing". `settle.py` then refuted it:

```
trial 1: object state=4   pocketed while running [3, 4, 9, 14]   game alive True
trial 2: object state=1   pocketed while running none            game alive False
         *** the game died on trial 2 ***
```

Trial 1 pocketed **four** balls and survived. Trial 2 pocketed **nothing** and the game died.

So pocketing alone is not the cause, and neither is the restore timing — `settle.py` left the
engine running a further 8 seconds after the pocket before freezing, precisely to let any
pocket sequence finish, and it still died on the next cycle.

What separates the two trials is what came *before* trial 2: **a restore that put four
pocketed balls back on the table.** The death lands on the cycle AFTER that restore, not in it.

The refined reading:

- a shot that pockets and is left alone is survivable (trial 1, and the single positive in
  `pocket_oracle2.py`)
- a restore that returns pocketed balls to the rack leaves the game in a state that fails on
  the next shot (trial 2, and every multi-trial run this session)

That is consistent with `WHY-RESTORE-CRASHES.md` and `RESTORE-VERIFIED.md` being about
*different* restores: restoring balls that never left their spots is byte-clean (measured,
0/16 differ), while restoring a ball that has entered the game's pocket handling is not the
same operation at all.

## CORRECTION 2 — the clone run refutes the restore theory as well

`clone_ask.py` runs the asks on `malloc`-owned copies with the array redirected, so the real
ball structs are **never written** -- there is nothing to un-pocket, and no restore of pocketed
balls happens at all. It died anyway:

```
asks on CLONES (real balls never written):
  power   obj state  obj moved    pocketed   game alive
  600     1          81.25        no         True
  1200    1          152.86       no         False   <- died, nothing pocketed
```

So the restore theory is dead too: no pocket, no real-ball write, game still died.

## What survives every refutation so far

Three theories have now been refuted by the next experiment, so the honest position is that the
cause is **not yet identified**. What is on record:

| run | what it did | outcome |
|---|---|---|
| `crash_iso.py` | 5 shots straight +y, cue never touches another ball | **survived all 5** |
| `settle.py` trial 1 | shot pocketed 4 balls, left running 8s | **survived** |
| `settle.py` trial 2 | no pocket at all | died |
| `clone_ask.py` 600 | cue struck the object ball, no pocket, clones only | **survived** |
| `clone_ask.py` 1200 | same, object travelled further | died |
| `repro.py` trial 2 | no pocket | died |

The one thing every **survivor** has in common and every **death** lacks: the cue never
travelled far enough to disturb the rack. `crash_iso` bounced off a rail down an empty lane;
`clone_ask` at 600 moved the object 81 units, at 1200 it moved 152 and died. That points at
**multi-ball cascades** -- a ball reaching the rack and setting off many collisions -- rather
than at pocketing, restoring, or power.

That is a hypothesis, not a result, and it is written down as one. It should be tested by
driving a single ball into the rack at increasing speed with no pocket nearby, and watching
which trial kills it.

## Where that leaves the oracle

- It **answers**. `state 4` is set by real physics and the object ball reaches it.
- A **single** ask works and the game survives it.
- A **sequence** of asks does not, and the reason is not yet known -- restoring pocketed balls
  and writing the real structs have both been ruled out.
- The answer for one shot is obtainable; a sweep is not.

## The path forward

Two candidates, and the clone work bears directly on both:

1. **Never write the real balls.** `CLONE-ORACLE.md` redirects the ball-array pointers to
   `malloc`-owned copies, runs the shot on those, and restores only the 16 pointers — the real
   structs are never written, so there is nothing to un-pocket. That is the only approach tried
   that leaves the real table *provably* untouched. It was attempted before the shot protocol
   was understood (it wrote state 2, per `SHOT-PRIMITIVE.md`), so its distances were wrong and
   it was set aside. With the protocol now known — velocity at state 1, freeze/write/release,
   result read while running — it is worth re-running.

2. **Make the game start the shot itself**, via the `Call` primitive, so the game sets up its
   own shot state and does its own pocket handling. More faithful, but it needs the shot-entry
   function found first.

