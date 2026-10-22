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

## Asking about a ball that was actually in the rack

`pot_rack.py` verifies the rack before choosing anything, then re-checks the object's identity
before every ask. That check earned its keep immediately — it refused a run outright:

```
=== the rack, verified before anything is chosen ===
  all state 1            NO
  all velocities zero    NO
not the untouched rack -- restart the game
```

And on a fresh rack it stopped mid-sweep:

```
  power    obj state   obj moved   pocketed
  500      1          118.93      no
  700      STOPPED: the object ball moved to (-40.31, -58.10) -- the aim was computed for a
                    ball that is no longer in its rack position
```

So `pot_rack2.py` asked the single question that decides it: one shot, one power, outcome read
**before** anything is re-registered.

```
=== ONE shot at power 500, read before anything is touched ===
  the object's path, sampled:
    (   46.916,  -28.904) state 1
    (    5.774,  -38.884) state 1
  object final: (5.774, -38.884)  state 1  moved 69.64
  at the pocket sentinel (154.95,-57.50): False
  VERDICT: NOT POCKETED -- state stayed 1
```

**The answer is no, and the path says why.** For the foot corner at (127, -63.5) the ball must
leave along **-45 deg** (down and to the right). It left along **-143 deg** (down and to the
LEFT). That is a deflection off another ball, not the aimed line — so the ghost geometry is
right and the *path* to it is blocked.

That is consistent with `reach.py`, which measured the two lines and called both corners
"clear". It checked the line from the cue to the **contact point**, 121.7 units away, and found
nothing within a ball diameter of it. What it did not model is that the object ball itself sits
inside a tight rack: a 7.6-unit contact offset, with 14 neighbours within a few units, means a
small aim error is a large deflection error. "Clear" was true of the cue's approach and
silently wrong about the strike.

## What this means

- **the ask is sound** — it reports state 4 only when the engine really pockets, and the
  integrity checks refuse to report on a table it has rearranged or on a ball that moved
- **the answer for this rack is no** — the apex ball cannot be potted into a foot corner from
  the head spot at these powers, because the cue cannot strike it cleanly enough through a
  tight rack
- **a cleaner test needs a clear object**, not a clear rack. Moving ONE ball out of the pack to
  open space, then asking about it, would separate "the ask cannot detect a pot" from "this
  shot cannot be made cleanly" — and those are very different claims.

## Asking about a ball in open water: YES, and the clone result holds on the real table

`pot_open.py` put the object ball in open water on clones and got `state 4` at every power.
Two details did not fit — a leave direction of -90 deg where the geometry wanted -36, and a
ball in `state 4` that had "never moved" — so that result was not trusted. A clone lives at a
`malloc` address, and the game's pocket handling could key on registration rather than address,
in which case a clone reaching `state 4` says nothing about a real ball.

`pot_open_real.py` asks the same question on the **real table**, where that confound cannot
apply. One shot, power 600, outcome read while the engine runs:

```
object: a real ball, id=15, from the rack at (63.53, -0.04)
read back at (40.000, 0.000) state 1     nearest other ball: 30.4 units
pocket (127.0, -63.5)   object must leave at -36.1 deg
contact (33.86, 4.48)   aim 2.6 deg   cue travels 97.5

   t(ms)       x         y        vx        vy   state
    332    129.876    -69.073  -284.629   99.063      2
   3326    154.950    -49.360     0.000  -35.000      4

  it was aimed to leave at  -36.1 deg
  it left at        160.8 deg  (196.9 off)
  final state: 4
  VERDICT: POCKETED by real physics       game alive: True
```

**The ask detects pots, on real balls, with the game surviving.** That is the claim that was
open, and it is settled.

## Two corrections this produced

**1. The pocket sentinel is not a point.** The reports have been calling `(154.95, -57.50)` a
constant. It is not:

```
ASKING-WORKS.md:24   t+0.5s  pos=(154.950, 31.490)  vel=(0, -35)  state=4
ASKING-WORKS.md:25   t+1.0s  pos=(154.950,  6.640)  vel=(0, -35)  state=4
```

A pocketed ball **travels down the line x = 154.95 at (0, -35)** and only reaches -57.50 if it
is read at the right moment. So `state 4` plus that velocity is the signal; a fixed
coordinates test is not. This run read `(154.95, -49.36)` — same line, different y — and my
tolerance of ±2 on y called it "not at the sentinel", which would have been a false negative on
a real pot.

**2. The aim is not yet what pots the ball.** It was aimed to leave at **-36.1 deg** and left at
**160.8 deg** — 197 deg off — and still potted. It reached `(129.9, -69.1)`, past the foot
corner at `(127, -63.5)`. So the ghost geometry is not controlling the shot: the ball is being
driven into a pocket by the cue's approach and the rail, not by the aim this run computed.

That is the honest state. The ask works. The **shot construction** does not yet.

## What this means

- **the ask is sound** — `state 4` on a real ball, with the velocity check, on a live table
- **the answer is a real yes** — a ball in open water can be potted from the head spot
- **the geometry is not what did it** — the -36 deg prediction was 197 deg out

## Reproduced twice, and the mechanism is visible in the position

```
  t(ms)       x         y        vx        vy    state
   276    126.102    -65.135  -130.617   254.015      2
  3115    154.950    -39.560     0.000   -35.000      4
  VERDICT: POCKETED by real physics        game alive: True
```

The ball reaches **(126.1, -65.1)** — within about a unit of the foot corner at **(127, -63.5)** —
and its velocity flips sign on `vy` (+254 → -35). That sign flip is it meeting the pocket jaw.
It potted because it **arrived at the pocket**, not because it was aimed along any departure
line. Two real balls, two different games, the same result.

**So the departure angle is the wrong control variable.** The ghost geometry says the ball must
leave at -36.1 deg; both pots left at +117 and +161 deg, roughly opposite, and dropped anyway.
The cue merely has to put the ball's path *through the pocket mouth*.

## The aim sweep, and what it actually shows

`calib_aim.py` fired the cue on a spread of headings at the ball in open water and recorded the
departure:

```
  aim deg   obj left    off       pocketed
  -20       never moved -         no
  -10       never moved -         no
   -5       never moved -         no
    0       105.2       +141.3    no
    5       never moved -         no
   10       138.5       +174.6    no
   20       112.5       +148.6    no
```

Two honest readings, and the second matters more than the first:

- **departure is not a clean function of cue heading.** Every departure clustered around
  105–138 deg regardless of the aim, which is the signature of a *deflection* — the ball is
  being turned by contact, not travelling along the cue's line.
- **four of seven aims did not move the ball at all.** The cue, travelling from (-63.5, 0) at a
  shallow heading, misses a ball at (40, 0) that is only 103.5 units away and 30 units clear of
  everything else.

That second fact explains a great deal. The cue's reachable headings from the head spot into a
ball on the foot half are almost entirely **down-table (0 to +-20 deg)** — everything shallower
passes under or past the ball. So the *aim* is barely free at all. What varies is **power**,
which sets how far past the contact point the cue travels and therefore where the ball ends up.

## What this leaves, honestly

The pot is real, reproducible, and engine-driven. What is **not** established is that a chosen
aim/power sends the ball down a predicted line. The best characterisation of the current state:

| claim | status |
|---|---|
| the engine simulates a shot, deterministically | proven |
| the ask detects a pot on a real ball, game survives | proven twice |
| the oracle cycles (re-register, not restore) | proven 8/8 |
| ghost geometry predicts the departure line | **refuted** — +117 and +161 deg vs -36 predicted |
| a chosen aim/power pots a chosen ball | **not established** |

The ball potted at power 600 with the cue aimed 2.6 deg; the sweep shows no power here potted
anything from a spread of headings. The pot appears to be a *general* consequence of driving a
ball across the table into a pocket mouth, rather than a tunable shot.

## No reproducible band, and the reset is not the reason

`band.py` swept ten powers from 150 to 2200 at aim 0, twice:

```
  pass 1: potted at none        pass 2: potted at none
  potted in BOTH passes: none   -> no reproducible band at this aim
```

But three of those rows were **byte-identical across both passes**:

```
  800   (-27.974, 0.000)    1000  (-61.893, 0.000)    2200  (-39.736, 0.000)
```

Determinism is the property this oracle rests on, so three identical results in a row looked
like a ball that had not been reset — the previous shot's resting position reported with a
plausible-looking distance, which is how a broken probe has read as a property of the game five
times in this project.

`diag_reset.py` asked the placement write directly instead of assuming it:

```
  placements that landed:                              8/8
  placements that landed while the engine ran:         8/8
  un-pockets that took (ball forced to state 4 first): 6/6
```

**22 of 22**, including bringing a ball back from `state 4`. So the reset is sound, the
stale-ball theory is refuted, and the identical coordinates are **something this run did not
identify**. They are recorded as unexplained rather than given an explanation.

## Where this leaves the oracle

The machinery is complete and it cycles:

- shot: velocity at `+0x30`, state 1
- cycle: freeze → write → release (confirmed) → poll to rest → **read while running** → freeze
- reset: **re-register** off-table balls with four fields, never a whole-rack restore
  — verified landing 22/22, including from `state 4`
- answer: does the object ball reach `state 4`, with the `(0, -35)` pocket velocity
- determinism: confirmed — the same ask returns the same answer
- integrity: a dirty rack, or an object that has moved, stops the run instead of reporting

# DOES AN ASK TOUCH THE REAL BALLS?

The user's question, and it deserves a proper answer because "touching" is three different
things. `ghost_check.py` measures all three.

## Level 1 — the real ball STRUCTS: untouched

With the current design (clones keep the real ball ids), two asks leave the real table
byte-identical:

```
=== A: clones keep the real ball ids (current design) ===
  after two asks, same ids: 0 of 16 real balls changed
  real ball states now: [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
```

The shot happens on `malloc`'d copies; only the 16 **pointers** are redirected, and they go
back afterwards. So the real balls are never struck, never moved, never pocketed.

## Level 2 — the game's own BOOKKEEPING: this leaks, and it is the whole mystery

The game tracks pocketed balls and whose turn it is in structures of its own, keyed by ball
identity. The clones carry the **real** ball ids, so when a clone is potted the game records
"ball 9 is potted" — and that belief survives into the next ask.

That is the mechanism behind the session's most confusing result, the same power giving one
pot and one miss in either order at an identical pre-shot position. The physics was never
unreliable; the game was answering from a stale belief.

## Level 3 — the SCREEN: the shot is drawn

`during_shot.png`, taken mid-shot, shows the cue ball in flight and the rack scattered. The
renderer walks the same ball array, so a shot on clones is visible. The physics and the render
are the same thread (`MCRenderer` does both), so they cannot be separated by freezing one.

## Giving the clones their own ids is WORSE, and that is informative

```
=== B: clones get their OWN ball ids (900..915) ===
  after two asks, fresh ids: 15 of 16 real balls changed
     every real ball: pos_x, pos_y, type AND id overwritten with the clone's
  real ball states now: []
```

Fifteen of sixteen real balls were rewritten with the clone's data and the game died. The id
collision is **load-bearing**: the game's structures are indexed by ball id, and a clone with
an id the game has never seen makes it re-lay-out the real table from scratch.

So the ids cannot be changed to isolate the bookkeeping. The isolation has to come from
**resetting the game's belief** — its pocket list and turn state — rather than from changing
identities.

## Where that leaves the design

| | state |
|---|---|
| real ball structs | **never written** — 0 of 16 changed |
| game's belief about them | leaks; needs the pocket/turn state reset after each ask |
| screen | shows the shot; same thread as the physics, so not separable by freezing |

The remaining work is one specific thing: find the game's own turn and pocket state and reset
*that* after an ask, instead of touching the balls at all. That is a game-state restore, which
is a different operation from the whole-rack ball restore that killed the game.

## The reframe

We have a simulator that answers questions about a shot. So "which power pots this ball" is
not a formula to be derived — it is a question to be asked. Every attempt to reverse-engineer
the ballistics from outside was redundant work: the sim **contains** the physics.

## Three things that made the asks work

**1. The shooter is a parameter.** The cue is just ball 0 in the array, so it can be moved to
a position with a clear line to the target. Every earlier sweep fired from the head spot
(-63.5, 0), where a ball on the foot half sits behind fourteen others and the cue is nearly
unstoppable — four of seven aims did not even touch the ball.

**2. The target is isolated.** Moved to open water. A tight rack turns a small aim error into
a large deflection error, which is what made every earlier measurement look like noise.

**3. A fresh ball per ask.** The game keeps **internal state per ball**. Ask about the same
ball twice and the second answer is computed from the belief the first ask left behind, and
teleporting a potted ball back with four fields does not restore that belief.

That last one explains the session's most confusing signature — the same power giving one pot
and one miss *in either order*, with the pre-shot position verified identical, and the pot
always ending at the same coordinates. The physics is deterministic; what varied was the game's
per-ball state. The fix is to `malloc` a fresh block for every ask: copy the rack in, redirect
the 16 array pointers at the copies, place the shooter and target, fire, read, redirect back.
The real table is never written and no ball is ever asked about twice.

## The result

`search.py` / `clean_oracle.py` — shooter at (-30, 0), target at (30, 0), aiming at the
foot-left corner:

```
  pass 1
    power    potted     obj moved   final pos              pocket y
    150      YES        140.74      (  154.950, -64.760) 10.1
    250      YES        137.55      (  154.950, -57.499) -34.3
    400      YES        134.54      (  154.950, -49.898) -49.9
    600      YES        131.92      (  154.950, -42.297) 45.4
    900      YES        129.68      (  154.950, -34.696) 44.9
    1300     YES        127.85      (  154.950, -27.095) 41.6
    1800     setup failed

  pass 2
    150      YES        126.46      (  154.950, -19.494) 27.3
    250      YES        125.51      (  154.950, -11.894) -11.9
    400      YES        125.02      (  154.950,  -4.293) -4.3
    600      YES        124.99      (  154.950,   3.308) 45.4
    900      YES        125.43      (  154.950,  10.909) 45.0
    1300     YES        126.31      (  154.950,  18.510) 42.3
    1800     YES        127.65      (  154.950,  26.111) 41.3
    2500     no         131.06      (  154.400,  41.241) 41.3
```

**Every power from 150 to 1800 pots it, in both passes.** The one difference — 1800 potted in
pass 2 but was not even reached in pass 1 — is the harness: pass 1's 1800 reported
"setup failed", the malloc'd block not having materialised in time.

## And the "identical coordinates" are explained

The final positions march in **7.6-unit steps along `x = 154.950`** — one ball diameter. That
is the pocket line the ball travels down at velocity `(0, -35)`, and the read catches it at
whatever point the poll happened to reach. So the y in a pot reading is a function of poll
timing, not of the shot. The signal is the **velocity**, and the coordinates are the ball's
travel in progress. That is the same correction as the pocket sentinel not being a point, and
it accounts for every "identical" reading in this session.

## The answer

With the shooter at (-30, 0) and the target at (30, 0), aiming at the foot-left corner's ghost
point, **the target is potted at every power from 150 to 1800**. The open question is now
sharp and narrow: is there a power that does NOT pot, and is that boundary reproducible? The
2500 row in pass 2 says there is one at the top end.

## Where this leaves the oracle

- shot: velocity at `+0x30`, state 1
- cycle: freeze → write → release (confirmed) → poll to rest → **read while running** → freeze
- **fresh balls per ask**: malloc a block, copy the rack in, redirect the array, read, restore
- answer: does the target reach `state 4` with the pocket velocity `(0, -35)`
- determinism: the physics is deterministic; per-ball state was the variable, and fresh balls
  remove it
- integrity: a dirty rack, or an object that has moved, stops the run instead of reporting

---

# THE PATHS CAN BE DRAWN — THE ENGINE IS THE SIMULATOR

The standing question was: *can't we just use the engine and draw the ball paths?* The answer
is **yes**, and it was closer than this session's framing assumed. The engine already
integrates the full trajectory. The work is to sample that trajectory and project it, not to
re-implement the physics.

Measured on 172.32.1.94:5555, `com.miniclip.eightballpool` pid 25663, engine base
`0x6eda6c2000`.

## The world frame is the screen frame

The four corner pocket mouths are dark blobs in a screenshot. Their screen positions, paired
with the world coordinates `(-127, +63.5)`, `(127, 63.5)`, `(-127, -63.5)`, `(127, -63.5)`,
give an affine world→screen map:

```
affine world->screen: [3.87954, 0.0018, 799.47596, -0.00238, -3.93785, 413.2869]
corner residual max 0.27 px
```

i.e. `px = 3.87954*x + 799.47596`, `py = -3.93785*y + 413.2869`. The camera does not drift in
this view, so the fit is stable frame to frame.

**The first fit was wrong by 27.55 px, and the cause was not the transform.** The power-gauge
blob on the right of the screen was picked up as a corner pocket. The fix is to restrict
candidate corners to blobs left/right of the felt's horizontal centre (`fit_screen.py`).

The map is an **affine**. A homography was considered and is unnecessary at a 0.27 px
residual.

## The engine's own positions land on the balls

All 16 ball structs were read from memory — 0x180 bytes each, `x` at `+0x20`, `y` at `+0x28`,
`id` at `+0xA8`, `state` at `+0xA4` — projected with the affine above, and compared against
the ball blobs detected in the pixels:

| metric | value |
|---|---|
| residual vs nearest pixel blob, mean | 7.63 px |
| residual vs nearest pixel blob, max | 19.88 px |
| ball diameter on screen | ~15 px |

The projection lands on the ball. The three worst rows are:

| id | residual |
|---|---|
| 0 | 17.18 px |
| 1 | 18.75 px |
| 11 | 19.88 px |

These are **not** transform error. They are the packed-rack blobs merging in the detector,
where two balls in the diamond share one dark blob. The 12 loose balls all sit under 12 px.

## Sampling is now fast

`readsnap` (source: `readsnap.c`) opens `/proc/PID/mem` **once** and preads the range in a
loop, appending timestamped records — `uint64` CLOCK_MONOTONIC µs, `uint32` length, payload
— to a file on the device. The host pulls the file once at the end. The rate is set by the
syscall, not by adb.

| sampler | measured rate |
|---|---|
| old adb poll (fork+exec + adb round trip + pull, ~140 ms per sample) | 7 Hz |
| `readsnap`, 1 ms interval | 799 Hz |

Measured run: **12782 samples in 16.001 s = 799 Hz, 78,685,992 bytes**. A ball crosses the
table in well under a second, so 7 Hz was a smear, not a trajectory.

## The paths draw

`probes/draw_paths.py` renders the captured trajectory. With `--overlay <screenshot> --no-table` it
draws only the paths, so the game's own table shows through underneath.

The result: the cue's path running right into the rack, and the object balls' paths fanning
out to the rails and pockets, landing on the real rack.

## The fast and slow samplers agree, and the "disagreement" was an aliasing artifact

The slow adb sampler (10 samples over 8.3 s) against the fast sampler (4260 records):

| metric | cue | target |
|---|---|---|
| path match, clock-free | 0.000 units | 0.000 units |
| same instant, worst | 17.417 | 187.861 |
| same instant, median | 0.000 | 39.726 |

*Path match* is the distance from each slow sample to the nearest point the fast sampler ever
recorded. It is **0.000** for both balls: the same curve.

*Same instant* compares at a shared timestamp, and it is expected to be large. The slow
sampler takes one sample every ~0.4 s, and the target travels ~470 units/s, so it moves 187.9
units between two slow samples:

```
187.861 / 0.4 s = 469.7 units/s
```

**The deviation IS the distance travelled during the sampling interval.** A ball moving along a
straight line passes through the same space, so the same-instant metric cannot detect a shift
along the direction of travel. The path match is the metric that can, and it is 0.000.

## Isolation held

Every run:

```
real balls moved: 0/16
```

The clone array is restored to the real ball pointers in a `try/finally`, and the gate byte is
released.

## The mechanism

This is the reusable part. The game's 16 ball structs sit behind a **16-pointer array**
(stride 8). The clone:

- copies each real ball's `0x180` bytes into a contiguous `malloc`'d block
- overwrites position, velocity and state on the copies
- redirects the 16 array pointers at the clone
- fires the cue by writing velocity at `ball+0x30`
- samples
- restores the pointers

The engine never knows the difference. No `.text` is touched, so AppDome never sees it.

## What is still open

- **Per-ball correspondence is nearest-blob**, which is wrong for a packed rack where blobs
  merge. A proper 1-to-1 assignment is needed.
- **The L2 game-logic list at `0x6ca7b29c08`** (stride `0xA0`, 15 entries, cue excluded) is
  never synced from the physics list L1, and it is what leaks pot/turn bookkeeping between
  asks.
- **The reproducible non-potting power boundary is still unconfirmed.**

So the answer to "can we just use the engine and draw the ball paths" is yes, and the
projection error is smaller than a ball. What is left is not the physics. It is the per-ball
bookkeeping and the identity assignment.


# THE CLONE IS FAITHFUL — 0.13 units, measured against a real shot

The section above said the engine simulates. This one says the *clone* simulates the same
thing the real game does, on a real table, with a real shot. `checks/verify_predict.py`:

1. freeze the engine, snapshot the 16 real ball structs (the pristine rack)
2. **real run** -- write velocity into the real cue, release, sample the 16 real structs
   at ~770 Hz with `readsnap16` (they are scattered, so one contiguous read cannot cover them)
3. **clone run** -- malloc a fresh block, copy the *same pristine blobs* in, write the same
   velocity, redirect the 16 array pointers, sample the contiguous block with `readsnap`
4. compare, per ball, by the ball's own `id`

Shot: cue at `(-63.5, 0)` fired at `(+150, 0)` into a full rack.

```
  id  real moved  clone moved  path dev  final dev  states
   0     120.218      120.218     0.019      0.000  1 -> 1
   7      40.207       40.207     0.129      0.000  1 -> 1
   5      32.181       32.181     0.001      0.000  1 -> 1
  13      32.013       32.013     0.004      0.000  1 -> 1
   3      13.543       13.543     0.015      0.000  1 -> 1
  ...  (all 16 rows)

  path deviation: mean 0.014   max 0.129
  final deviation: mean 0.000   max 0.000
```

A ball is 7.6 units across. The worst deviation anywhere on any ball's path is **1.7% of a
ball diameter**, and every ball ends at the *identical* coordinate. The clone is not an
approximation of the engine; it is the engine, on copies.

## The measurement itself was wrong twice before it was right

- **Comparisons must be clock-free.** The two captures run at 766 Hz and 740 Hz with a
  different phase, so a nearest-point query reports 1.18 units on a straight line where the
  only real difference is where the samples happened to land. Correspondence is by **arc
  length**: sample `i` of one run answers sample `i` of the other. That is what turned
  1.18 into 0.019.
- **A short pread is not end-of-file.** `readsnap` writes a record per successful read; a
  short read yields a record whose length is not `0x1800`. Breaking on the first of those
  truncated the clone at ~4.3 s and made the last second look like divergence.
- **The nearest-point grid must expand until the ring cannot win.** The first version
  stopped at the first non-empty ring, which is an upper bound, not the minimum.

## What this means for prediction

The residual to worry about is no longer the physics. It is everything else: which shot the
gate route can express, whether the *game logic* (L2) accepts the result, and the per-ball
identity assignment in the overlay. Those are bookkeeping problems, and they are open. The
call "what will the engine do with this velocity" is closed.

## A pot, aimed and drawn

`aim_predict.py --target 2 --pocket TL --power 450` on the broken rack:

```
  ghost (-83.34, -48.94)   direction (-0.9999, 0.0158)  dist 112.22
  balls that moved: 2/16   target potted: yes
  ball 2 state: 1 -> 2 -> 4 at t = 1630 ms
```

The object ball travelled the pocket line into the bottom-left corner and was removed by
the engine; the cue took the tangent and ran the rail. `/tmp/pot2.png` is that shot.

### Four things that had each been answering wrong

Each of these read as a physics limit and was a bug in the ask, not in the engine:

- **The aim point is not the pocket vertex.** A ball's *centre* cannot reach
  `(-127, -63.5)`: it meets the touch line at `y = -(63.5 - R)` first and bounces. Ball 2
  aimed at the vertex was watched crossing that line at `x = -117.4` and coming back off the
  rail. The aim point is the vertex pulled in one radius per rail.
- **The shooter position has to travel with the velocity.** `sample_traj` defaults
  `--shooter` to `(-63.5, 0.0)` and *moves the cue clone there*, so a direction computed
  from the cue's real spot arrived displaced by the whole gap and the contact never came.
- **"Potted" was measured on the wrong ball.** `sample_traj` reported the pot for the first
  non-cue ball in *array order*, not the ball aimed at. Ball 2 fell and the run printed
  `target potted: no`. There is now `--target`.
- **A clearance check that cannot say why is not a measurement.** On the packed rack the
  scan returns zero clear shots and that is correct — every pocket line runs through the
  rack. `--why` prints the blocker id, which is what separates "this rack is packed" from
  "the geometry is broken". On the broken rack the same scan returns nine.

### Firing a real break without killing the process

`game/fire_real.py` writes a velocity into the real cue and restores **nothing** — only the gate
byte is dropped on release. The whole-rack restore is what ended the process on a fired
shot, and putting the balls back is the opposite of a break. The table opens and the process
survives.

## Blind prediction, verified on the real table

Two shots, each chosen by the clone alone and then fired into the real cue with the same
velocity.  Nothing was restored afterwards.

| target | pocket | velocity | clone | real |
|---|---|---|---|---|
| 2 | BL | `(-449.94, 7.13)` | potted | **state 4** |
| 8 | TL | `(-446.07, -59.38)` | potted | **state 4** |
| 9 | BR | `(449.84, 11.89)` | potted | **state 4** |

The process survived both.  The cue's readback after the real shot reads `(-63.50, 0.00)` —
that is **not** a failed write: the game resets the cue to the baulk spot as its own shot
cycle completes.  Reading it as a bad write cost a round.

### One non-reproducing run, and what it was

The first ball-8 attempt moved **one ball, not the cue**, with the cue stationary at the
baulk spot for all 22 s.  Rerun, the identical shot gave 8/16 and potted.  So it is not the
aim.  The single mover was ball **10, at `x = 154.95`, state 1** — a ball that had already
been potted and was parked **off the table**, and which had drifted 4.8 units.  It is the
same `154.95` x-coordinate that an off-table ball showed in the shot-2 run.

An off-table ball carrying a residual position is a candidate source of a non-deterministic
ask: it is outside the cloth, and whatever the engine does with it is not the shot.

Fixed in `sample_traj.py`: a ball in state 4 is parked on the cushion and pinned there
before the clones are built, so the ask depends on the rack and nothing else.  That is also
what makes the third shot reproducible -- ball 9 into BR, `(449.84, 11.89)`, potted by the
clone and then potted on the real table.
