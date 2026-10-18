# The asking route works — velocity, state, and a chosen ball pocketed

Date: 2026-10-18. pid 20880, engine base `0x6edfce3000`, verified live dump.

## The result

Two writes to one ball, gate held, measured every 500ms.

**Velocity alone** — written `(200, 0)`, gate held:

```
t+0.5s  pos=(  -8.458, -48.785)  vel=(0, 0)  state=1
```

The ball moved ~100 units, hit a cushion and stopped, and the velocity was zeroed by the
engine. **It was never ignoring the write.** My earlier "nothing moved" run wrote `55`
with the engine stopped and then started it -- and the ball travelled too little to reach
anything, which is a different thing entirely.

**Velocity + `state=2`** — written `(200, 0)` and state 2:

```
before: pos=(  90.007, -15.241)  vel=(0, 0)  state=1
t+0.5s  pos=( 154.950,  31.490)  vel=(0, -35)  state=4   <- POCKETED
t+1.0s  pos=( 154.950,   6.640)  vel=(0, -35)  state=4
...
```

`state` went **1 -> 4** on the ball that was chosen, at the position that was chosen. That
is the second independent pocketing this session, and the first where the shot was picked
rather than swept.

The `(0, -35)` velocity after pocketing is the sentinel CONSOLIDATED.md recorded: six balls
sitting at an identical `(0, -35)` is a pocketed ball marker, not physics.

## What this establishes

* **A ball's velocity at `+0x30` is a real input.** The engine reads it and moves the ball.
  The earlier conclusion that it "does not land immediately" was measuring too soon, or
  writing while the shot was already resolved.
* **`state` at `+0xA4` is writable and honoured.** Setting 2 makes the ball integrate;
  reaching a pocket sets 4.
* **The gate route can answer a question.** Write a shot, hold the gate, read the state.
  No `.text`, no trap, no AppDome.
* **`state=4` is the pocket signal** and it is reachable on demand.

## What I got wrong, twice, in the same run

The first attempt wrote `55` while the engine was stopped, started it, and reported
"0 of 16 balls moved". That was read as the engine ignoring the shot. It was not: `55` is
below what the ball needed to travel 63 units, and a cushion absorbed it.

Before that I concluded that "writing to a genuinely resting ball does not land
immediately" from CONSOLIDATED.md and built a test around it. The test shows the opposite --
the write lands at once, the ball moves, and the engine zeroes the velocity when it stops.

## A field that is NOT what the decompiler suggested

The integrator branches on `*(int *)(param_3 + 0xa0) == 9`. The live rack reads:

```
type histogram (+0xA0): {0: 1, 1: 7, 2: 7, 4: 1}
```

**No ball has type 9.** So either `+0xA0` is not a ball type, or that branch handles
something absent from an idle rack (a cue-ball-in-hand state, a ball being placed). It
should not be named until something measures it. `hooker/types.py` does not name it, which
is correct.

## The route forward, now that asking works

```
stop engine            write 0 to x22 (pkill alone leaves it at 1 -- measured)
restore the rack       whole rack, verified
write the shot         velocity at +0x30, and state=2 if the ball is resting
start engine           hold the gate
wait                   until all velocities are zero and no state is 2
read                   a ball's state is 4 iff it pocketed
```

Each ask is one cycle, ~5-7s, and answers "does this shot pocket this ball" for the ball
and velocity given. Geometry proposes the direction and the measured curve proposes the
power, so a search is over the *few* parameters geometry leaves free, not a grid.
