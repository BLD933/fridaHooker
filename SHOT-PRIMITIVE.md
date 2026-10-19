# SHOT-PRIMITIVE.md — the shot is a velocity at state 1; state 2 is poison

This corrects the primitive every earlier prediction attempt was built on. Two things were
wrong, and both made the engine look like it was lying.

## The primitive

Write `vx, vy` at ball `+0x30` and **leave `state` at 1**. Run the engine. Freeze. Read.

That is a shot. Measured, `shot_diff.py`, pid 13157:

```
shot: vel (0, 50) written at state 1
   t(ms)   pos_x      pos_y     vel_x    vel_y   state
     136  -63.5000    38.1521    0.000   22.692     1
     516  -63.5000    45.0571    0.000   19.102     1
     950  -63.5000    53.0556    0.000   13.827     1
    1614  -63.5000    59.5184    0.000    7.137     1
    1772  -63.5000    59.2950    0.000   -1.328     1   <- rail bounce
    1935  -63.5000    59.2105   -0.000     -0.000     1
  -> at rest at 1935ms
  final pos (-63.5000, 59.2105)  travelled 59.21
```

A real roll: the cue travels in the direction written, decelerates under the game's own drag,
bounces off the far rail, and settles on the table. `path_len` advanced `0 -> 60.19`, so the
engine is counting distance travelled — it integrated the ball, it did not snap it.

The whole shot changed exactly two fields:

```
id=0: pos_y 0.0 -> 59.2105 ; path_len 0.0 -> 60.1885
```

## State 2 is not "moving"

`isolate_state.py` separated the two fields, pid 11252:

| trial | written | result |
|---|---|---|
| A | vel(0,2) + state 2 | flung to (142.5, 45.4) vel(35,0) **POCKETED** |
| B | vel(0,0) + state 2 | flung to (141.1, 45.4) vel(35,0) **POCKETED** |
| C | vel(0,2) + state 1 | moves +y, settles at (-63.5, 0.10), state 1 |

Trial B is the decisive one: **no velocity at all**, and the ball is still flung 220 units and
pocketed. Writing state 2 makes the engine relocate the ball and pot it. The velocity is
irrelevant to that. So state 2 is not a "this ball is moving" flag to be set alongside a
velocity — setting it triggers a different code path entirely.

Consequences, both of which cost real time in this session:

- **Path B was never firing a shot.** It wrote state 2, read the engine's disposal of that
  ball, and reported the result as a shot outcome. Every `state 4` it produced came from there.
- **The `-35.0 state 4` readings** in `clone_sweep2` — on the *first read* of every trial —
  were this, not a pocket. The constant (154.95, -57.50) "final position" earlier sweeps
  measured was the pocket sentinel, which is why distance stopped meaning anything.

## The crash, and its likely cause

pid 11252 died at 00:41 with

```
signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0000008000000021
pid 11252, tid 11595, name: MCRenderer      <- the physics thread
#00 pc 0x3cb957c   (in the deleted engine mapping)
#11 libart art_quick_generic_jni_trampoline
#12 com.miniclip.utils.NativeRunnable.run
```

`tombstone_02`, a day earlier, faulted at engine offset `0x3cba348` — the *same region*,
about `0xE00` away, on the same thread. Different experiments, same fault site.

The fault is `0x8000000021`: data (`0x8000...`) where an address should be, with `0x21` in low
bits. That is a ball whose fields were left in the shape the engine only gets from a state-2
write. The state-1 shot above did not crash; the runs that wrote state 2 did.

So: **do not write state 2.** The crash is not from running the engine or from freezing it.

## Gate handling

The gate byte is used only to bracket reads and writes — frozen long enough to write a
velocity and read a result, released to let the engine run. Holding it against a running sim
is what produced the earlier instability. In the run above the freeze was applied, the shot
written, the engine released, the ball allowed to come fully to rest, and the freeze
re-applied — and the restore was clean and the game survived.

## Restore

`restore`, verified field by field over the whole `0x180` struct, **0/16 balls differ** after
this shot. The earlier "N differ" counts came from restoring onto a table the engine was
mid-integration on, or onto gold that was never the pristine rack. Both are avoided by:
verify the rack before snapshotting, and freeze before restoring.

## What this unlocks

The ask is now: write a velocity, let the engine run the shot, read where every ball ended
up, restore. The gate route answers real physics, and the answer survives being read.
