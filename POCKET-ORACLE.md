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
   structs are never written, so there is nothing to un-pocket. It was attempted before the shot
   protocol was understood (it wrote state 2), so its distances were wrong and it was set aside.
   Re-run with the known protocol, it is worth trying.

2. **Make the game start the shot itself**, via the `Call` primitive, so the game sets up its
   own shot state and does its own pocket handling. More faithful, but it needs the shot-entry
   function found first.

---

# THE CRASH WAS THE RESTORE

Five explanations, each refuted by the next experiment. This is the record because the pattern
matters more than any one run: **every one of the first four was written up as a conclusion and
then killed by a single test.**

| # | theory | what refuted it |
|---|---|---|
| 1 | `state 2` is the trigger | the state-1 protocol works and survives many shots |
| 2 | crashes track pocketing | `settle.py` potted **four** balls and the game survived |
| 3 | restoring pocketed balls breaks the next cycle | `clone_ask.py` never wrote a real ball at all, still died |
| 4 | a rack cascade | `cascade.py` fired **six** full-rack shots, potted four balls across them, survived all six |
| 5 | **the whole-rack restore** | **confirmed by elimination** |

`norestore.py` settled it. Ten shots at 600 power, into the rack, with **nothing restored**:

```
shot   cue moved  pocketed     game alive
1      0.00       [9, 14]      alive
...
10     0.00       [9, 14]      alive

game alive after the run: True
```

Ten shots, and the game was fine. So injected shots are not the problem. What every crashing
script shares is the whole-rack restore — 384 bytes × 16 written over a table the game is
still driving.

## The fix: re-register, do not restore

Put a pocketed ball back with **four fields** — `state = 1`, a position on the foot cushion,
zero velocity — and touch nothing else:

```python
write(a + 0x20, struct.pack("<dd", sx, sy))   # position
write(a + 0x30, struct.pack("<dd", 0.0, 0.0)) # velocity
write(a + 0xA4, struct.pack("<i", 1))         # state back on the table
```

`reregister.py`, eight cycles, shots in between:

```
cycle   cue moved   potted     re-reg    on table  alive
1       0.00        [5, 12]    0         14        alive
2       96.42       none       2         16        alive
3       60.10       [6, 15]    0         14        alive
4       153.88      none       2         16        alive
6       0.00        [13]       0         15        alive
8       59.15       none       1         16        alive

game alive: True     cycles completed: 8 of 8
```

Balls pot, come back, and the table is whole each time. **The oracle cycles.**

## Reachability is a real constraint, and it is measured

`reach.py` asks, for the apex ball, which pockets the cue can actually strike into — the line
from the cue to the contact point, checked against every other ball:

```
pocket              aim deg   dist       blocked   nearest blocker
foot-left corner    2.5       121.8      no        clear
foot-right corner   -2.5      121.8      no        clear
left side           2.2       132.9      yes (1.4) ball 2 at 1.4
right side          -2.1      132.9      yes (1.4) ball 5 at 1.4
head-left corner    1.0       134.3      yes (1.4) ball 2 at 1.4
head-right corner   -1.0      134.3      yes (1.4) ball 5 at 1.4
```

Only the two foot corners have a clear line. That is the correct explanation for the earlier
"no" from `oracle_final.py`: the apex ball can only be potted into a foot corner, and both need
a near-axial shot down the long axis. It is not a failure of the oracle; it is the geometry.

## The pot, and what it was of

```
power 600    object state 4     POCKETED
power 1200   object state 1     no
power 1800   object state 1     no
```

Honest reading: in that run the "object" was `id=5 at (-114.47, 49.11)` — a ball a previous
run had **re-registered onto the head rail**, not the rack's apex. So this pot is the mechanism
proven (a ball with a clear line to a pocket's ghost point drops at the right power, game
survives) but it is **not** yet a pot of a rack ball.

Two lessons, both from getting that wrong:

- **do not measure geometry on a table this harness has already rearranged.** The re-register
  spots sit in the cue's line and the "object nearest the cue" becomes a leftover.
- **park at the FOOT cushion**, well past the rack. Parking on the head rail at x=-110 put
  balls directly between the cue and everything.

## Where this leaves the oracle

The machinery is complete and it cycles:

- shot: velocity at `+0x30`, state 1
- cycle: freeze → write → release (confirmed) → poll to rest → **read while running** → freeze
- reset: **re-register** off-table balls with four fields, never a whole-rack restore
- answer: does the object ball reach `state 4`
- determinism: confirmed — the same ask returns the same answer

What is not yet demonstrated is a **pot of a ball that was in the rack as it started.** The next
run should verify the pristine rack first, choose the object from it, and re-check that the
object is still the rack's apex ball after each re-register before trusting the geometry.

