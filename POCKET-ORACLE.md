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

Five shots, up to power 2500, no pockets — **the game survived every one.** Every run that
killed it had pocketed a ball (`[10]`, `[11,14]`, `[14]`).

So the crashes track pocketing, not power and not the number of shots.

## Why, most likely

The velocity is written directly. The game never started a shot, so it has no shot state: no
turn, no shot clock, no "ball in flight" flag. When a ball then drops into a pocket, the
pocket routine runs against that missing state and dereferences into nothing — which is what
`0x40` / `0x0` fault addresses look like.

This is consistent with `SHOT-PRIMITIVE.md`: `state 2` is not "moving", it is a lever that
makes the engine *dispose* of a ball. Direct injection bypasses whatever sets up a shot; the
engine integrates the motion fine, and falls over when the shot produces a game event it was
never told about.

## Where that leaves the oracle

- It **answers**. `state 4` is set by real physics and the object ball reaches it.
- It **crashes the game** afterwards, so it cannot be used for repeated asks — and a predictor
  needs repeats.
- The answer for a single shot is obtainable before the death, but a sweep is not.

## The path forward

Injecting a velocity is the wrong level. The right one is to make the game start a shot
itself, so it sets up its own state and handles pockets normally.

That is what the `Call` primitive is for: it can invoke a function inside the target with
arguments in `x0`-`x7`, with no code written. The missing piece is the game's shot-entry
function and its signature (ball, direction, power) — a research problem about finding the
function, not a capability problem. `CALL-PRIMITIVE.md` establishes the capability works on
the live game.
