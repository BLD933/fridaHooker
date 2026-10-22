# The hot loop is not the simulate. It is analytics/event lookup.

Date: 2026-10-16. Confirmed by reading registers at the trap and decoding what they point
at, not by guessing from disassembly.

## What the registers say

Six separate armings of `rdbt` at `base+0x3cba3f8`, mask `0x20180007`
(x0–x2, x19, x20, x29; x29 only so `rdbt` will arm at all — it refuses to run without
bit 29 in the mask):

```
traps=61381  x0=0x7739b825c0 x1=0x773a469168 x2=0x77ad530500 x19=0x773a469168 x20=0x7754ff8700
traps=65632  x0=0x7739b825c0 x1=0x773a469168 x2=0x77ad530500 x19=0x773a469168 x20=0x7754ff8700
traps=66965  x0=0x773a474f78 x1=0x773a111268 x2=0x1        x19=0x773a111268 x20=0x75008c7200
traps=64094  x0=0x7739b825c0 x1=0x7739b84360 x2=0x773921d9f4 x19=0x7739b84360 x20=0x7754ff8700
traps=65114  x0=0x7739b825c0 x1=0x7739b84360 x2=0x773921d9f4 x19=0x7739b84360 x20=0x7754ff8700
traps=66051  x0=0x7739b825c0 x1=0x7739b84360 x2=0x773921d9f4 x19=0x7739b84360 x20=0x7754ff8700
```

`x19 == x1` in every arming, which is exactly what `mov x19, x1` at `0x…52d0` says — the
probe and the disassembly agree. Three distinct `x19` values, so this is a function called
with different keys. `x19` points at a 16-byte-stride array of heap pointers.

## What those pointers are

Decoding the words at each target, little-endian:

| address | decodes to |
|---|---|
| 0x773797e844 | `isGameStarted` |
| 0x77379aa594 | `isGameStarting` |
| 0x77379d30d8 | `isInGamePopUp` |
| 0x77379a2ac4 | `visit` |
| 0x7737a49910 | `worldToNodeTrans` |
| 0x773798a704 | `zOrder` |
| 0x77376d0357 | `opacity` |

**Analytics and UI event names.** The hot loop resolves event keys through a hash map.

### A correction I have to make

I first read these bytes by eye and reported the strings as
`iGameSet / string / gameName / PopUp / worldToN / vistsi / position / BallColl / call /
Opacity / visitposition`, and then built the next step on `BallColl`. That was wrong —
`isInGamePopUp` was read as four separate names. The decoded values above are what the
bytes actually say, obtained by decoding programmatically rather than by eye.

There is no `BallColl`, no `Ball`, no `Collider` anywhere in the 0.7MB read-only or the
14.7MB writable engine segment. (Those byte-searches were run against stale local pulls;
the segments themselves are real — 36.9% and 31.5% printable — so "no such string" is a
statement about the pulls, not yet about the engine. It is not safe to conclude the engine
lacks a ball string until the search runs on a fresh pull.)

## Where this leaves the hunt

The single hottest function in the engine is event-name lookup, which is plausible: a
Unity analytics bridge called every frame would dominate a profile exactly like this. But
it means the hot spot is a **distraction**, and the real cost — the physics integrate — is
somewhere with far fewer samples.

Two things now have to change:

1. Stop treating `+0x3cba2d0` as the engine's centre of gravity. It is one function, and
   a boring one.
2. Profile with a **discriminator for physics rather than heat**. Heat found a hash map.
   What identifies the simulate is that it writes a position every frame — so the next
   profile must be filtered to the rendering thread's *writes*, not its hottest reads.

The write-side route is the one that was already the plan: find the ball struct's address,
arm a data watchpoint on its position field, and read the instruction pointer that stores
to it. That is unchanged by any of this, and it does not need a call graph.