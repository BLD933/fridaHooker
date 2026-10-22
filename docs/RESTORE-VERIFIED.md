# Restore is sound — and the "it was broken all along" conclusion was wrong

Date: 2026-10-18. Fresh game, 16 balls all in state 1.

## Measured

```
control: wrote pos (999,-888) -> read back CHANGED   (the write path works)
1. restore one blob, read immediately   -> byte-identical
2. restore, read 1s later               -> byte-identical
3. restore() on all 16 balls            -> 0 differ
4. restore with the gate HELD           -> 0 differ
5. three consecutive identical writes   -> identical each time
```

`Memory.restore` / `write_mem` are correct for a 0x180-byte ball struct. Writes land, they
stay landed, and the engine running underneath does not interfere.

The control matters as much as the result: a deliberately wrong write was shown to change
the bytes first, so "the restore matched" cannot be matching because nothing was written.

## The mistake this corrects

A run reported `7 differ` on a fresh rack with no shot fired, and I concluded that restore
had never worked and that every earlier "restore fails after a pocket" observation was
really this. **That conclusion was wrong.**

What actually happened: that run took its "gold" snapshot on a table that earlier
experiments had already modified. So gold was not the pristine rack. Restoring to it and
comparing against a later read measured the difference between two non-pristine states,
which says nothing about whether restore works.

The general form, and it has bitten this project repeatedly: **a snapshot is only a
reference point if it was taken from a state you can name.** Here the state was "whatever
the previous script left", which is exactly the thing the snapshot was supposed to protect
against.

## What this reopens

Path B was declared untested because its first trial died on the "broken restore". It is
not blocked by that at all. The failure in that trial was gold, not restore.

Everything else measured stands:

* `+0x30` velocity is a real input, `+0xA4` state is honoured, `state 4` means pocketed
* a chosen ball was pocketed twice on geometry-computed shots
* `Call` works (verified on its own control), `malloc` through it returns memory that stays
  ours
* the physics is decompiled from a dump verified 10/10 against the live process

## The discipline this suggests, going forward

Every run that restores must:

1. take its gold snapshot from a state it has **verified** (all state 1, all velocities
   zero, cue at the head spot) -- not from whatever the last script left
2. verify the restore after the shot
3. report the verification, not just the outcome

`clone_sweep3.py` already does (1) and refused to proceed when the checks failed. That is
the right shape and it should be the default.
