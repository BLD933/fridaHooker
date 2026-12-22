# In-phone HUD

A GLES2 overlay drawn by the game itself: rings on every ball, a ghost ball and a
line to the chosen pocket. No second window, no surface, no compositor work --
the drawing happens inside `eglSwapBuffers`, on the frame the game is about to
present.

## Pipeline

1. **Load** (`game/hud_inject.py`). `bin/hud_arm64.so` is pushed to
   `/data/data/com.miniclip.eightballpool/libhud.so` and loaded with the real
   linker: a `dlopen` call is forced into a stopped thread through ptrace
   register setup, then `dlsym("hud_boot")` and a call to it. `Call.load_so` is
   not used -- it leaves an anonymous RWX mapping behind and AppDome kills the
   process about 12 s later. A file-backed `.so` maps r--/r-x/rw like any normal
   library and survives.

2. **Hook** (`src/hud/hud_hook.c`, tier D). `eglSwapBuffers` in
   `/system/lib64/libEGL.so` resolves its implementation once:

       adrp x8, page
       ldr  x8, [x8, #off1]     ; egl_impl table
       ldr  x8, [x8, #off2]     ; eglSwapBuffersWithDamageKHRImpl
       blr  x8

   The payload decodes that prologue, follows the table into the heap, and
   rewrites the one function pointer. Both `eglSwapBuffers` and
   `eglSwapBuffersWithDamageKHR` end in the same `blr`, so one slot intercepts
   every swap with the original arguments. Nothing in the engine module is
   touched -- that is what AppDome watches.

   Fallbacks exist and are tried in order: value scan of the engine module
   (tier A), the module's own relocation slots (tier B), a whole-process value
   scan, and finally an inline branch at the libEGL entry (tier C). The engine
   GOT path is opt-in (`--flags 1`) because it is the tamper-visible one.

3. **Draw** (`src/hud/hud_gl.c`). GL entry points come from
   `dlopen("libEGL.so", RTLD_NOLOAD) + dlsym("glDrawArrays")` etc. -- the
   payload does not link against GLES. One ES2 program, one preallocated VBO of
   triangles; rings are triangle fans, lines are quads (no `glLineWidth`, which
   many drivers cap at 1). FBO 0 is bound, depth/stencil/scissor are off,
   blending on, and the whole GL state is saved and restored around the draw.

4. **Data** (`src/hud/hud_scan.c`). A discovery thread finds the engine base,
   validates the game-manager object, then locates the 16-slot ball-pointer
   array and publishes an immutable `HudSnap` through a seqlock. The render
   thread only ever reads that snapshot.

## Running it

    make hud_arm64.so
    python3 game/hud_inject.py --no-capture
    python3 game/hud_inject.py --no-capture --group stripes   # exact, if known

Inject with `--transport adb` (the default in this script).  The hookerd
daemon is faster but its execute path failing leaves the thread traced and the
app exits -- measured 2026-10-27, pid 27108, `am_proc_died` with no `am_kill`.
The pushed probe costs ~0.3 s per call and runs three times.

If the array could not be captured at injection (no shot inside `--wait`), it
can be handed over later without restarting anything:

    python3 game/hud_array.py        # root-side rdwatch, writes hud.array

The payload polls `/data/local/tmp/hud.array` once a second and adopts the
address only after `read_balls` finds 16 live ball pointers, so a stale line
from the last match costs a second, not a wrong snapshot.  Both routes are
hardware breakpoints: the engine module is never written.

Then, on the device:

    adb push scripts/hud_device.sh /data/local/tmp/
    adb shell su -c 'sh /data/local/tmp/hud_device.sh log'
    adb shell su -c 'sh /data/local/tmp/hud_device.sh off'   # kill switch
    adb shell su -c 'sh /data/local/tmp/hud_device.sh on'

`hud.off` next to the log stops all drawing within a second without touching the
hook, so the game keeps running normally.

Useful flags:

- `--flags 1` allow the engine-GOT fallback (tamper-visible, off by default)
- `--flags 2` GL self-test: a solid magenta block plus a pixel read-back, to
  separate "GL is broken" from "the solver has nothing to say"
- `--remote <path>` load the payload under a second name (a second copy in the
  same process)
- **the array is normally captured with a hardware breakpoint, which writes
  nothing.**  `game/hud_inject.py` without `--no-capture` calls
  `predict_shot.capture_array` -> `rdwatch` ->
  `perf_event_open(PERF_TYPE_BREAKPOINT)` on `physics_step+0x17C`, reads `x8`
  out of the debug trap and passes it in `HudCfg.array`.  The kernel programs
  the arm64 debug registers: no byte of the engine module changes and no signal
  reaches the game.  The catch is the gate -- the engine skips the fetch on an
  idle table, so the capture needs a shot in flight inside `--wait` seconds
  ("take a shot now").  A rack that is standing still still costs a sweep.
  Measured 2026-10-27: the same trap cannot be armed from *inside* the payload.
  `perf_event_open` returns EACCES (13) from the app's SELinux domain even
  though `/proc/sys/kernel/perf_event_paranoid` is -1, so it has to come from
  the host, which is where `rdwatch` runs.
- `--flags 8` **DO NOT USE IN A MATCH — it trips the app's tamper check.**  It
  takes the rack from the engine's own ball fetch: a 4-byte branch
  at `physics_step+0x17C` (`ldr x26,[x8,x27,lsl#3]`) into a stub that records
  `x8` in the payload's bss and replays the displaced instruction.  Nothing is
  scanned, and the array is the one the engine is dereferencing.  The stub page
  is made RX after the code is written; the install refuses unless the
  instruction at the offset is the documented one.  Measured 2026-10-27: the
  game shows a security notice and kills itself ~2 minutes into a match
  (`prcp TOP`, SIGKILL with no lmkd and no `am_kill` in the log).  Tier D
  exists precisely because "nothing in the engine module is touched"; this
  flag touches it.
- `--hunt LO,HI [--hunt-mode 0|1|2]` value-scan every writable mapping for a
  number in the range and log the hits. This is a debugging aid: the sweep
  faults in a lot of heap and has been observed to get the process killed, so
  do not leave it running during a match.
- `--group auto|solids|stripes|all` whose balls the ghost may target
  (see "Whose balls are whose").

## Why the preview could be wrong, and what is exact

The preview is a real engine run, but it takes ~250 ms, so the line on screen
was always for the power the gauge had a quarter second earlier.  Measured:
preview built at raw 0.404/0.810 while the game fired at 1.000 -- the cue left
44-77% short of the drawn line (audit lines, 2026-10-27).  Direction was exact
(aimdot 1.000); only the power lagged.  The preview's power step is therefore
0.001 (was 0.01), and at the moment of fire the payload re-runs the shot from
the at-rest snapshot with the power and aim the game actually used, and draws
that (trace kind 2, full brightness).  It appears ~250 ms into the shot and is
exact by construction: same engine, same structs, same velocity.

## Geometry

Screen mapping is affine, fitted by least squares against 11 measured ball
centres (residuals < 2 px), on a 1600x720 basis and rescaled to the real
viewport:

    sx = wx * 3.86762 + 799.808
    sy = 413.066 - wy * 3.90276

Table half-length 127, half-width 63.5, ball radius 3.80048.

Rings are drawn at the ball's *collision* radius (R_BALL * scale, ~14.7 px at
1600 wide), which is exactly where the ball touches another ball. A larger
radius reads as a halo floating off the ball, which is what "not centred"
looked like; 40 segments keep the circle smooth at that size.

### Freshness

The discovery thread publishes a snapshot every 20 ms, which is fine for the
slow state (game manager, aim, group) but far too coarse for the overlay: at
60 Hz the rings visibly lag and step. So the render thread re-reads the 16 ball
objects itself inside hudSwapBuffers (hud_refresh_balls) -- 17 small
process_vm_readv calls per frame, and every double is 8-byte aligned so a
concurrent physics write cannot tear one. Rings, ghost and solver all use those
live positions.

## The rack array is not indexed by ball id

Slots go NULL as balls are potted, and even at a full rack slot 0 can be empty
while the cue ball sits in slot 1. Every entry therefore carries its own `id`
read from `ball+0xA8`, and an empty slot is initialised with `id = -1`. A zeroed
slot with `id = 0` made `find_ball(s, 0)` return the dead entry, so the solver
concluded the cue ball was missing and drew nothing while every ring still
looked right.

## Whose balls are whose

A legal shot hits your own group first, and the 8 goes last, so the ghost line
must not point at the opponent's ball. The engine does not publish the
assignment anywhere reachable: no per-ball owner field (only `+0xA0` = 1 solids
/ 2 stripes, which is the ball's own type), and no player record with a group
inside the game manager, table or shot object.

So the group is inferred, and the inference is explicit about what it knows:

| table state | `my_group` | effect |
|---|---|---|
| 7 solids + 7 stripes | 0 | open table -- every ball except the 8 is legal |
| strict difference (e.g. 5 solids, 6 stripes) | 1 or 2 | the side with fewer balls is being cleared |
| tied after pots (e.g. 6-6), or one group cleared | -1 | **no ghost line at all** |

The last row is the important one: a tie cannot be resolved from the table, so
the HUD says nothing instead of pointing at a ball that may be the opponent's.
The rings still show every ball.

`--group stripes` (or `solids`) overrides the inference and is the exact
answer whenever the player's group is known -- the top bar shows it, e.g.
Player One holding 9, 10, 11, 13, 14, 15 means stripes. The decision is logged
once per change:

    group: stripes (solids 6 stripes 5, cfg 2)

## Verified

- tier D hook installs and survives; frames counted at ~60/s for minutes
- rings track a ball while it is dragged (ball-in-hand), cue ball ring is yellow
- full solution drawn: yellow cue -> ghost line with a ghost ring, green target ->
  pocket line with a pocket ring, matching the host solver's output exactly
  (pocket 2, ghost -83.52/-42.62 -> screen 476/581)
- kill switch: ring pixel goes from `#fff3db` to table colour and back
- `tools/hud_solver_check.py`: 300 seeded racks, 0 mismatches against the
  Python reference

## The path after the shot

Two separate lines exist, and conflating them is what made the post-shot path
look wrong:

- **kind 0, the preview** -- built from the last power sample while you aim. It
  is always for an earlier power than the one you fire with; measured pairs
  `raw=0.440` drawn against `0.645` fired, `0.487` against `0.855`.
- **kind 2, the exact path** -- at the moment the table starts moving, the shot
  that was actually fired is re-run from the at-rest snapshot and drawn over
  the preview (`exact_path`, `hud_sim.c`). This is the line the player judges.

The release inputs are **latched, not read at the fire frame**. The game resets
the shot holder and the power gauge in the same frame the table starts moving,
so the first moving snapshot can carry a zeroed power or a reset-pose aim. The
last at-rest sample with a real pull is the release sample; it is kept in
`g_fire_*` and cleared when the pull is released or the rack changes.

**Measured 2026-11-07** (SM-A037G, live match, `hud.log` `exact:` lines, which
compare the kind-2 finals against where the balls actually came to rest):

| latched raw | `exact maxerr` | `exact cue_along` |
|---|---|---|
| 0.396 | 0.07 | -0.02 |
| 0.450 | 0.69 | -0.35 |
| 0.510 | 0.78 | 0.56 |
| 1.000 | **30.40** | -14.99 |

So the path is exact through mid power and **wrong at full power**. The inputs
are not the cause: on those same shots `aimdot=1.000` and `vpred` equals `vact`
to the unit, i.e. the direction and launch speed match the game's own. English
was zero. The residual is in the integration of a fast shot, and it is **not**
the tick rate -- P6 measured dt=1/30 against dt=1/60 at only **0.008 units**
even at `raw=1.00`, so halving the step cannot account for 30. Do not "fix" a
power-dependent miss that way; it only doubles wall time.

The `audit:` line still reports the *preview* against the game, so it reads as
an error even when the drawn exact path was right. Compare `exact:` for the
line the player saw.

## Known gaps

- **Aim line is disabled.** The aim chain from the old session
  (`Shot+0x20` -> holder, `holder+0x28` -> radians) reads NULL in this build, so
  `have_aim` stays 0 and no aim line is drawn. A wrong line is worse than none;
  the game draws its own guide anyway. The ghost/pocket lines do not need it.
- **The exact path drifts at full power** (30 units at raw=1.0, table above).
  Mid-power shots are exact. Cause not yet located; the tick rate is excluded.
- **The rack is found by sweeping the heap**, which takes 20-40 s after a new
  match starts. The mapping that held the array is remembered and scanned first
  on the next match. The sweep runs top-down because the newest allocations are
  at the highest addresses.
- Drawing is skipped for one frame if the snapshot is mid-publish; the seqlock
  reader retries four times first.

## Re-injecting a rebuilt payload

Two hazards, both measured on 2026-11-07 and both fixed in `game/hud_inject.py`:

- **Never `cp` over the mapped `.so`.** The running game has that inode mapped
  executable; truncating it faults the live code pages. Two crashes this way --
  `SEGV_ACCERR` executing `libhud+0x11200`, and a jump to `pc=0x16020` from
  `hud_snapshot_read`. `push_lib` now writes `libhud.so.new` and `mv`s it over
  the name, leaving the mapped copy intact. The same `0x16xxx` fault family
  appears in tombstones from 2026-10-31 and 2026-11-06, i.e. this predates the
  code that was first suspected.
- **`dlopen` caches by path string.** Re-injecting the same path returns the
  already-mapped copy and runs `hud_boot` in the *old* build, so a rebuild
  silently does nothing. The payload is now loaded as
  `libhud-<sha256[:8]>.so`, and `hud_boot` logs `build=<date> <time>` so the log
  names the build that is actually live.

