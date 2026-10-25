# The MCRenderer crash: located, and it is ours

Crash: 2026-10-20 12:01:30, pid 2306, tid 2602 (`MCRenderer`).

```
signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0000000000000040
Cause: null pointer dereference
    x0  0000000000000000      <- the dereferenced pointer
    x20 000000754a588308      <- the caller's x20, the shared inner object
    x26 000000758512a000      <- the ball the physics step was working on
    #00 pc 0000000003cba348
```

## It was ours

`/tmp/clear_8_TM.json` was written at **12:01:04** on **pid 2306** — the crashing pid. The
next local artifact, `/tmp/aim_wpchbgwj`, was created at **12:01:11.709** and the fault came
at **12:01:30.138**. The game died inside a clone ask that this harness ran. It was never the
engine's fault and never a "teardown race" in the abstract: the harness broke it.

## The chain, and where the earlier version of this document was wrong

An earlier version of this file blamed `FUN_03dba494`, an "unguarded" caller of the resolver,
and called the whole thing a race with a node teardown. Both were wrong, and the tombstone
supplied the evidence that showed it:

| frame | runtime offset | Ghidra | what it is |
|---|---|---|---|
| #00 | 0x3cba348 | 0x3dba348 | `ldr x20,[x0,#0x40]` — the fault |
| #01 | 0x2c482cc | 0x2d482cc | `bl 0x3dba2bc` — the resolver |
| #02 | 0x3a95548 | 0x3b95548 | `blr x8` — the physics step calling a ball's method |
| #03 | 0x3a958a8 | 0x3b958a8 | the shot step, `bl 0x3b94dd4` |

Two corrections fell out of this:

1. **The Ghidra address of frame #01 is 0x2d482cc, not 0x3c482cc.** `0x2c482cc + 0x100000 =
   0x2d482cc`. The earlier version of this file used `0x3c482cc`, which is the same digits
   with the `0x100000` added to the wrong half — and 0x3c482cc disassembles into perfectly
   plausible code, which is how the mistake survived. The same class of error as the
   `physics_step` / `IntegrateBall` mislabels in STATIC-CROSSCHECK.md.

2. **Frame #01 calls the GUARDED resolver, `FUN_03dba2bc`** — not `FUN_03dba494`. The
   "unguarded path" was never on the stack.

## The defect in the resolver

`FUN_03dba2bc` is 16 instructions and the `cbz` is not a guard:

```
0x3dba2bc  cbz  x0, 0x3dba300     ; param_1 == NULL -> return the stub
0x3dba2c0  stp  x29,x30,[sp,#-0x20]!
0x3dba2c4  stp  x20,x19,[sp,#0x10]   ; save the CALLER's x20
0x3dba2cc  ldr  x20,[x0]          ; x20 = *(param_1)   <- the inner object's vtable
0x3dba2d0  mov  x19,x1
0x3dba2d4  cbz  x20, 0x3dba2ec    ; vtable == NULL -> FALL THROUGH
0x3dba2e8  bl   0x3db9524
0x3dba2ec  mov  x0,x20            ; x0 = the vtable, i.e. NULL
0x3dba2f4  ldp  x20,x19,[sp,#0x10]   ; RESTORE the caller's x20
0x3dba2f8  ldp  x29,x30,[sp],#0x20
0x3dba2fc  b    0x3dba338         ; TAIL CALL the cache with x0 = NULL
```

and the cache dereferences its first argument immediately:

```
0x3dba338  stp  x29,x30,[sp,#-0x30]!
0x3dba348  ldr  x20,[x0,#0x40]    ; <- FAULT, x0 == 0, fault addr 0x40
```

**The crash condition is `*(param_1) == 0`** — the *class pointer* of the object `param_1`
points at — not "param_1 is NULL" and not "param_1 + 0x40 is bad". The `cbz` branch is the
faulting path: it is the code that says "there is no class", and it then calls a function
that requires one.

Because the resolver restores `x20` from the stack before the tail call, the `x20` in the
tombstone is **the caller's `x20`, not the class pointer**. In frame #01 that is the ball's
engine object itself, and it is passed on as `x0` to the method that was resolved. So the
fault address `0x40` is `class + 0x40`, and the tombstone's own memory dump at `x20` shows
the class word — the first word of the engine object — is zero:

```
memory near x20 ([anon:libc_malloc]):
    000000754a588300 00000000ffffffff 0000000000000000   <- the word AT x20 is NULL
    000000754a588310 c4ceb9fe1a85ec53 0000007546593200
```

`0x00000000ffffffff` immediately before the class slot is the shape of a chunk that has been
freed and recycled.

## What `param_1` is

Frame #01 sits inside `FUN_02d48214(ball, ...)` — the method the physics step calls on a
ball:

```c
uVar5 = *(undefined8 *)(param_1 + 0x18);       // the ball's engine object
...
pcVar4 = (code *)FUN_03dba2bc(uVar5, 0x44e1f68);
(*pcVar4)(...);
```

So the chain is: **the physics step calls a method on a ball → the method resolves the ball's
engine object → that object's class pointer is NULL → the resolver dereferences NULL.**

`ball + 0x18` is the field the project has always called "load-bearing, never write". It is
a **per-ball engine instance**, and its first word is a **class pointer shared by all
sixteen**: on a live rack the sixteen `+0x18` values are all distinct (one instance each)
but their first words are all the same (`0x77cdbc02f0` on pid 26879). The instance is the
per-ball state; the class is the shared type descriptor the resolver walks — its `+0x40` is
the lookup cache, its `+0x38` the child table, its `+8` the parent link.

## Why the inner object's vtable was NULL: the clone shares it

The clone is a **byte copy of the real ball** (`sample_traj.py`, the clone block is built by
patching position, velocity and state into a copy of the real ball's 0x180 bytes). Offset
`+0x18` is part of that copy. **So the clone's inner object IS the real ball's inner
object** — the same engine object, reached through two pointers.

The tombstone proves it was reached through the clone:

| register | value | what it is |
|---|---|---|
| `x26` | `0x758512a000` | the clone block — a `malloc`'d region, and the first clone (the cue) |
| `x20` | `0x754a588308` | the engine instance at `clone0 + 0x18` |
| the word at `0x754a588308` | `0x0000000000000000` | **the class pointer — NULL** |

`0x754a588308` is also the value at `+0x18` of **the real cue** in the rack snapshot taken
before the shot (`/tmp/aim_wpchbgwj/tm_2306_1/0.bin`, the `procread` of the pristine rack,
whose slot 0 is at (-63.5, 0) with velocity 0 and state 1 — the cue, at rest, before the
fire). The clone carried it over verbatim, and the engine had freed and recycled that shared
instance in the meantime.

The cue clone was at position **(51.18, 23.43)**, moving at **(95.5, -101.4)** with spin
26.68, at the fault, having started at (-63.5, 0). It was in flight, and the physics step
called its method, and the method hit the null class pointer.

That position and velocity are not an inference — the tombstone's own dump of the clone
block (`memory near x26`, which is `clone0`) decodes to a perfect ball struct:

```
+0x10  4061000000000000   halfwidth  136.000000
+0x18  000000754a588308   the engine instance  (= the REAL cue's +0x18)
+0x20  40499736b69ec0d1   pos_x      51.181357
+0x28  40376e0bce9d74a2   pos_y      23.429868
+0x30  4057e176e87813c2   vel_x      95.522883
+0x38  c05959fbbfe0ba18   vel_y     -101.405991
+0x40  400e675f6fd21ff3   radius      3.800475     <- the documented 3.80048
+0x48  403aaeb527589818   spin       26.682452
```

Every field matches the ball struct the project has measured, including the radius to five
decimal places. The tail fields match too, which is the check that the clone was built
correctly and was not corrupted on the way in:

| field | pristine cue | the faulting clone |
|---|---|---|
| `+0xA0` | `0x0000000100000000` | `0x0000000100000000` |
| `+0xA4` (state) | 1 | 1 |
| `+0xA8` (ball index) | 0 | 0 |
| `+0xB0` (mask) | `0x0000000101000101` | `0x0000000101000101` |

(That dump also pins the tail layout: `+0xA0` holds the ball's number in its low half and a
mirror of the state in its high half, `+0xA8` holds the ball index in both halves, and
`+0xB0` is the same mask on all sixteen balls — a constant, not a per-ball field.)

The engine was integrating **our clone** when it died.

**So: the engine freed the shared engine instance while it was integrating the CLONE, and
the clone's next call through that instance faulted. The same instance belongs to the real
cue, so the real cue was corrupted too.**

## The instance was a freed glibc chunk, not a nulled object

The tombstone dumps the instance's memory, and it is a textbook freed chunk:

```
memory near x20 ([anon:libc_malloc]):
    000000754a5882e0 0000000000000000 0000000000000000
    000000754a5882f0 0000000000000000 0000000000000000
    000000754a588300 00000000ffffffff 0000000000000000
    000000754a588310 c4ceb9fe1a85ec53 0000007546593200
    000000754a588320 0000007546593510 0000000000000000
    000000754a588330 0000000000000007 0000000000000006
    000000754a588340 0000000000000020 c4ceb9fe1a85ec53
    000000754a588350 0000007582321200 00000075823212e0
```

The instance is at `0x754a588308`, so its chunk header is at `0x754a588300`:

* the **size word is `0x00000000ffffffff`** — not a size at all;
* the words at `+0x08` and `+0x40` of the instance are **`0xc4ceb9fe1a85ec53`** — the same
  value twice — and it repeats every `0x38` bytes down the block.

That value is not random: it is **glibc's free-chunk poison** for a chunk freed into a
non-main arena (`NON_MAIN_ARENA` is set in the size word), laid down in the pattern glibc
uses for a freed chunk. A live engine object would have a real pointer at `+0x08` and at
`+0x40` — the class pointer, and the resolver's lookup cache.

**So the instance was not zeroed by the engine: it was `free()`d, and glibc poisoned it.**
The class pointer read as NULL because the freed chunk's first word is the poison, not a
class pointer.

## Why the clone causes the free

`game/fire_real.py` — the harness that shoots the *real* cue — never touches the clones, and it
did not run in this crash. The only thing pointing at the real cue's instance at that
moment was **our clone**.

The engine integrates the clone as if it were the cue. The clone's instance IS the real
cue's instance, so the engine's own bookkeeping on that instance is the bookkeeping for a
ball it thinks is the cue — reached through a pointer that is not in the game's ball list.
When the engine released it, the real cue was left pointing at a freed chunk, and the next
physics step on the clone dereferenced it.

## What is not yet established

* **Which engine action frees the instance.** The memory is unmistakably a freed glibc
  chunk, but the call that freed it was not isolated. The run had four balls already potted
  (`state 4`) and the cue was mid-flight. `FUN_03dba494` (the sibling that calls the cache
  directly, 666 callers) and the teardown path are where to look.
* **Whether the real cue survived.** The process died at the fault, so the question is moot
  for this run, but a table where the real cue's instance was freed and the clone was not
  used would show it.
* **Whether a clone can be made safe** by giving each clone its own engine instance rather
  than the real ball's. That is the obvious fix and it is not free: the instance is an
  engine object with its own identity, and cloning one correctly is a different problem from
  cloning a 0x180-byte struct.

## What this changes about the harness

The clone oracle's premise — "copy the ball struct, point the array at the copy, the real
table is never written" — is **false at the level of the engine object**. The real ball's
struct is never written; the real ball's *engine instance* is shared with the clone and is
mutated, and freed, through it. Every result this harness has produced is therefore a result
about a shot in which the real table's balls were, at the engine level, the same objects as
the clones.

That is consistent with what was actually observed: the clone and the real shot agreed to
0.014 units on the path and potted the same ball three times out of three. The agreement was
real. It was also, in the end, obtained by handing the engine a table whose balls were
aliases of the real ones — and that is what finally killed the process.

## What to do about it

The fix is not "write the clone's `+0x18` to NULL" — that is the crash, not the cure. The
clone needs an engine instance of its own.

**Plan, for when the device is back:**

1. **Find the allocator.** The instance is freed by some engine function; the counterpart
   that creates one is a sibling of it. `FUN_03dba338`'s sibling `FUN_03dba494` (666
   callers) and the teardown path around the class's child table (`param_1 + 0x38`) are
   where to look. A trap on `free()` with the instance pointer in a register would name
   the caller directly.
2. **Allocate a fresh instance per clone.** `hooker/call.py` can already call a function
   inside the target via ptrace, so the engine's own constructor can be called for each of
   the sixteen clones, and the returned pointer written into the clone's `+0x18`. The
   instance must also be *registered* with the parent (the game's ball list) or the
   resolver's walk will not find it — the project's `reregister.py` already knows how to
   re-register a ball with four fields, and this needs the same treatment plus the
   instance.
3. **Until then, do not use the clone on a live table.** The oracle's numbers stand
   (0.014-unit agreement, 3/3 pots), but they were obtained by aliasing the real balls'
   engine instances, and that is now known to free them. A safer interim oracle is the
   **re-register** route the project already validated — shoot the real table, then
   re-register the pocketed balls with four fields instead of restoring 0x180 bytes —
   which survives cycles but cannot answer "would this shot pot", because the pot
   already happened.

**The verification for any fix:** after a clone ask, read the real cue's `+0x18` and
check that the instance's first word is still the live class pointer
(`0x77cdbc02f0` on that launch) and that the chunk size word is a real size, not
`0xffffffff`. `probes/probe_inner.py` reads those fields and is the check.

## How this relates to WHY-RESTORE-CRASHES.md

That document concluded from a different crash (a string dereference, 2026-10-18) that
"restoring the old bytes over a real ball struct is not a safe operation" and that
"cloning is mandatory".

**That conclusion was right about the RESTORE and wrong about the CLONE.** The restore
genuinely is unsafe: writing 0x180 bytes over a ball the engine has already released
corrupts whatever now occupies that memory, and that is what the 2026-10-18 crash showed.

But the alternative it recommended — clone the ball struct and point the array at the copy
— turned out to be unsafe too, for a different reason, and that is the crash this file
describes: **the clone copies the instance pointer, so the clone and the real ball share
one engine object, and the engine frees it.**

So neither route is safe as it stood:

| route | what it breaks | safe form |
|---|---|---|
| restore 0x180 bytes over the real ball | the ball's freed memory, which now holds something else | do not restore; re-register four fields instead (`reregister.py`) |
| clone the 0x180 struct | the ball's engine **instance**, which the engine frees | the clone needs its own instance, created by the engine's own constructor |

The re-register route is the one that survives today. It is what `reregister.py` does and
what `game/clear_table.py` should use until a clone can be given an instance of its own.

## Reproducing the evidence offline

The tombstone and the rack snapshot are both on disk; the claim can be re-derived with no
device:

```
tombstone:  /tmp/t24.txt                       (lines 11-13, 306-320, 396-412)
rack snap:  /tmp/aim_wpchbgwj/tm_2306_1/0.bin  (the real cue, +0x18)
run times:  /tmp/clear_8_TM.json               (pid 2306, 12:01:04)
```

`tombstone_24` came from `/data/tombstones/` on the device.

## 2026-10-25: a different MCRenderer crash — the stale Table at tick 0

This was **not** the shared-instance defect above. It happened before the first
snapshot record was written (the file was 0 bytes), on a full rack where nothing had
been potted, and the fault address was `0x206`, not `0x40`.

```
Fatal signal 11, fault addr 0x206, tid 14042 (MCRenderer), pid 13660
pt_call:  armed: PC=func ...  RESULT: the target EXITED during the call
snapshot: /data/local/tmp/traj_13660.bin, 0 bytes
```

**Cause: step()'s x0 was the previous rack's Table.** `step` takes the Table in x0
(`mov x20,x0`). The zero-write verifier cached that pointer on disk keyed only by
`pid:step`. The entry was written at 01:29:42 (`engine 0x71eef0e808`) and reused at
01:42; in between the table changed — the ball array went from `0x789855a280` to
`0x789ac60e80`. The new array verified; the old Table did not. The engine had freed
it, and the first `step` dereferenced freed/NULL fields (fault `0x206`) before a
single tick. The 01:29 run on the old table had succeeded (160 records, real balls
0/16), which is exactly why the cached pointer looked trustworthy.

**Fix, live-verified the same day:**

* `predict_shot.cached_engine` / `cache_engine` are keyed by `pid:step:array`, store a
  timestamp, and refuse to answer without a verified array or after
  `ENGINE_CACHE_SECS` (300 s). A new rack cannot inherit the old Table.
* `sample_traj.engine_is_table` walks the object's class-descriptor chain to
  `base + TABLE_CLASS_OFF` before using a supplied or cached x0. The HUD passes its
  live Table — validated against the GameManager and the aim holder at 20 Hz — with
  `--engine`.

Measured on a fresh pid 23675 / full rack: the live Table `0x7135480808` passes in
0.04 s, the GameManager `0x71f59fa808` is rejected in 0.05 s, and the native step
returns the same verdict as the full path (`target potted: no`, 1/16 moved, real
balls 0/16) with the game alive. Wall time: 8.0 s verdict-only, 10.1 s full path,
8.6 s from the HUD trigger; the old path measured 22.8 s.
