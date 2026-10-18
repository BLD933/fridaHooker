# The clone oracle: ask the engine without touching the real table

Date: 2026-10-18. Game pid 23445, engine base `0x6ed8e01000`.

## It works

```
malloc(6144) -> 0x6f4db86800              the game's own allocator
16/16 copies validate at halfwidth == 136.0
16/16 slots now point at copies
cue (-63.50, 0.00) -> (154.95, -64.76)   the CUE moved -- in the clone
target id=14 state -> 1                   (did not pocket)

array restored to the original 16 pointers
16 of 16 real ball structs byte-identical to before the ask
NOTHING TOUCHED.
```

The last two lines are the whole design: **the real balls are provably untouched**, because
they were never written. Every previous attempt mutated the real table and then tried to put
it back, and the restores failed by 1, then 3, then 12 balls once a pocket had happened.

## Why it works now and could not before

| ingredient | how it was obtained | what it cost to find |
|---|---|---|
| run code in-process | `hooker/call.py` — `PTRACE_SETREGSET`, no `.text` write | verified on its own control target first |
| memory we own | `malloc` through that call | three failed guesses before it |
| the ball array | `x8` at the fetch, trapped | known since the first profiling run |

The guesses are worth remembering because each looked reasonable and each was wrong: a
zero-run scan (reclaimed inside 5s, game died), the array's "spare" slots (code addresses),
and a page 90% into the 402 MB arena (survived 28s, then overwritten). `malloc` is different
in kind, not in degree: the allocator records the block as in use.

## What the first ask showed, and what it did not

The cue travelled 218 units on a `55` power shot, against the measured curve's ~75 for that
power. **Two candidate explanations, not yet distinguished:**

* the clone does not have the drag the real table applies, because the velocity was written
  while the engine was stopped and nothing reasserted it;
* the direction was slightly off and the cue clipped past the target into the corner, where
  the numbers no longer mean "distance travelled".

The target did not pocket. That is not a failure of the oracle -- it answered, and the
answer was "no". It IS a failure of using the real table's power curve on a clone, which
has to be measured separately.

## Why this is the right primitive going forward

* an ask cannot damage the game: the real structs are never written
* an ask is repeatable: the clones start from the same copies every time
* the array is one pointer per slot to restore, not 6 KB of object bytes
* no `.text` is written, so AppDome's file-versus-memory check has nothing to find
