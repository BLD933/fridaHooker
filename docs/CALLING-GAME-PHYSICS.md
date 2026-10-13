# Calling the game's physics — how it is done

Goal: predict a shot by **running the game's own integrator** for each candidate
cue direction, instead of reconstructing the physics in Python.

This file records the mechanism and, more importantly, the failures that each cost
an afternoon. Every one of them fails *silently*: you get plausible-looking
numbers, not an error.

## Status: perf hardware breakpoints win; the ptrace injection is superseded

The sections below describe the original ptrace/BRK route, which is **no longer
the way this is done**. It is kept because two of its findings are still load-bearing.

The working route is `predict_shot.py`: arm a hardware execute breakpoint with
`perf_event_open` (`PERF_TYPE_BREAKPOINT`, `HW_BREAKPOINT_X`, `bp_len=8`), which
programs only the arm64 debug registers, then **change game state through
`/proc/<pid>/mem`** and let the game's own integrator run. No `.text` is patched
and no signal is delivered to the game, so the anti-tamper layer has nothing to
object to.

This ordering matters and is not an optimisation:

- A **software** breakpoint is a real edit to `.text`. AppDome SIGKILLs the process
  while one sits there — observed directly as `thread gone (status 0x9)` from
  `objcall`. It does not matter how briefly the patch is installed.
- A **hardware** breakpoint written through ptrace (`NT_ARM_HW_BREAK`) patches
  only debug registers, but it still stops the thread and the trap is delivered as
  a signal the game can see.

perf hw breakpoints plus `/proc/<pid>/mem` writes avoid both. See
`predict_shot.py` for the measured working cycle, and `docs/PREDICTION-CONSTANTS.md`
for the ball layout.

Trap #1 below is still true and still explains why the original design needed
ptrace at all.

## Trap #1: perf cannot stop userspace

`PERF_TYPE_BREAKPOINT` delivers pre-call registers correctly — `x0` = ball,
`x20` = shot object, `x30` = caller return address — but **the trap is consumed
entirely in the kernel and the thread runs on**. The sample appears in the ring
asynchronously; by the time the record is read, the thread has executed millions
of instructions.

Measured: perf reported the trap at `pc=0x74c3681198`, and `PTRACE_GETREGSET` on
the same thread returned `pc=0x7672cd4e00` — nowhere near it.

So perf can never hand you a stopped thread. That is exactly why the working route
does not need one: it changes state through memory and lets the game run.

## Trap #2: arm64 has no PTRACE_GETREGS

`PTRACE_GETREGS` returns **EIO** on aarch64 even on a cleanly ptrace-stopped
thread — the request is not implemented for this ABI. Attach and wait succeed, so
the failure looks like a permissions problem when it is an ABI one.

Use `PTRACE_GETREGSET` / `PTRACE_SETREGSET` with `NT_PRSTATUS`. The aarch64
NT_PRSTATUS regset is **272 bytes**, larger than `struct user_pt_regs`; the local
buffer must be padded to hold it.

## Trap #3: the hardware-breakpoint control word

`user_hwdebug_state.dbg_regs[0].ctrl` is decoded by
`arch/arm64/kernel/hw_breakpoint.c` as:

```
type    = ctrl >> 30      must be 1  (hardware execute breakpoint)
payload = ctrl & 0x3f     bit 0 = enable
```

so an enabled *instruction* breakpoint is `(1<<30)|1` = **0x40000001**. Writing
just `1` (enable, type 0) is accepted and installs nothing: `PTRACE_SETREGSET`
returns success and the address never traps — indistinguishable from "that code
never runs". `arm_hwbp()` now reads the regset back and refuses to continue
unless the address and enable bit are actually set.

## Trap #4: a hardware breakpoint stops with SIGTRAP, not SIGTRAP|0x80

Matching only `SIGTRAP|0x80` (which is `PTRACE_EVENT_STOP`) means a real
breakpoint stop falls into the pass-through branch, which re-signals SIGTRAP and
continues **straight past the breakpoint**. It armed, verified by readback, and
never once fired. Match plain `SIGTRAP`.

## perf sample record layout (measured, build 4035)

A 9-register sample is 104 bytes:

```
+0x00  u64  type=9 (PERF_RECORD_SAMPLE) | misc | size=104
+0x08  u64  ip
+0x10  u64  pid:tid packed as two u32 (low = pid, high = tid)
+0x18  u64  regs_mask -- constant 0x2 on this kernel, NOT the layout
+0x20  ...  register slots, 8 bytes each, in increasing set-bit order
```

The in-record `regs_mask` is a decoy. Decode positionally by `popcnt` of the
requested mask. Register slots come back in **increasing bit order**, so a table
used to request them must be sorted by register number — listing `{19,20,0,1,2}`
and reading it positionally reads x20 where x0 was wanted, which is how two
unrelated addresses came to report the same "x0".

## Reading game memory on this device

`process_vm_readv` fails with **EPERM**: the `su` shell has an empty capability
set (`CapEff: 0`), so there is no `CAP_SYS_PTRACE`. Open `/proc/<pid>/mem` and use
`lseek` + `read`. (`pread` on it returns EINVAL.)

Do not read it through `adb shell dd`. dd's `skip` counts **blocks**, so
`bs=4096 skip=addr/4096` silently reads the wrong address for any unaligned
target, and the error is invisible — it produced a phantom "the binary drifted"
chase that had nothing to do with the binary. `tools/procread.c` does it correctly
and can print structs directly (`--struct <pid> <addr> Q4d2`).

## Firing a shot (so `move:` actually runs)

`move:` only executes while balls are moving, so an idle table gives zero traps —
which looks exactly like a broken breakpoint. The gesture that works:

```sh
input swipe 105 200 105 600 800     # drag the LEFT power bar (x~105) down
input swipe 750 620 900 200 80      # flick across the table
```

The left bar is power; the right bar is the spin widget. Charge first, then flick.
Single drags on the cue ball only rotate aim and never commit the shot.

## Trap #5: there are TWO indexed ball loads, and only one runs

The step function walks the rack with two separate indexed loads, and the one that
looks like "the" fetch is dead code in practice:

```
step+0x17c   ldr x26, [x8, x27, lsl #3]    <- traps 200-380 per shot
step+0x3e8   ldr x28, [x8, x25, lsl #3]    <- traps 0, always
```

The step opens with a gate that skips the entire body, both loops included:

```
ldr d0, [x22, #8]        ; timestep accumulator
b.le substep_tail        ; skip everything unless the timestep advanced
```

Measured on a live table: the step entry itself gives ~13 traps in 4 s while the
balls are at rest, the first loop gives 0 at rest and 200-380 during a shot, and
the second loop gives **0 even while the balls are visibly moving across the
table**. Probing the second one is why this reported "no trap at the ball fetch"
for hours against a healthy engine. Trap the first.

The gate also dictates the ordering of the whole cycle: the balls only integrate
while the timestep advances, and the game rewrites every ball's velocity as it
consumes a shot. So a velocity written *before* the gesture is silently
discarded. Start the shot, let it get going, then inject — the inverse of the
obvious order, and the reason the first working version reported "0 balls moved".

## Trap #6: the gesture that opens the loop is a real shot

A direct consequence of the gate above, and the one that most quietly corrupts the
numbers. The ball loop is only reachable while the table is moving, so reaching it
requires firing a shot — and that shot is a **real shot that really moves balls**.
There is no way to capture the array at rest.

So the measurement window opens with a break, and both ends of the comparison have to
be taken *after* it has finished:

- **BEFORE** sampled immediately after capture shows the capture break still in
  flight — measured `id=4 vel=(-227.314,-117.929)`, not zero.
- **AFTER** sampled on a fixed `--settle` sleep lands mid-motion too, because balls
  that were moving still were 4 s later.

Either way every reported delta is a blend of that break and the injected impulse.
The symptom is a cue ball reported 74 units away from where it was a moment ago, and
a prediction that looks plausible and is wrong.

`wait_rest()` polls until every ball reads `|v| < 1e-3` and is used for **both** ends.
A fixed sleep is not a settle. The same reasoning applies to any comparison that holds
state fixed between runs: the state has to be put back *and* allowed to come to rest
before the next impulse, or the next run inherits the previous run's motion.

## Trap #7: the game dies in a vendor GL teardown race

The ball fetch runs ~700 times a second, so a probe left armed for a long window would
put thousands of traps on MCRenderer — which is also the game's render thread. The
assumption was that starving it that way delayed GL teardown past the driver's destroy.

**That was wrong, and two separate mistakes produced the claim.** First, `rdwatch`
exits as soon as it has `n_want` samples, so a probe was never armed longer than ~0.2 s:

| form | traps per probe | wall time | hit |
|------|-----------------|-----------|-----|
| armed-for-window | 192, 144 (mean 112) | 0.18 s | yes |
| `n_want=1` | 160, 160 | 0.20 s | yes |

Second — and this is the one that made the whole diagnosis pointless — **`max_secs` was a
poll count, not seconds.** `rdwatch` polls at `POLLS_PER_SEC = 20`, and the bound was
computed as `maxs * POLLS_PER_SEC`, so the argument that had been read as "8 seconds"
was 160 seconds. Every "armed for the whole window" run in this table was in fact a
~0.2 s probe. The trap-storm hypothesis was never under test at all: there was no
storm, no long arming, and no render-thread starvation to explain.

The `n_want` argument and the 50 ms poll interval are kept — strictly less work, and a
tighter injection point — but they are **not** the fix for this crash, and the crash is
not solved.

The game did abort on MCRenderer at 19:36:39:

```
FORTIFY: pthread_mutex_lock called on a destroyed mutex (0x748c7b3a90)
  #00 abort   #01 __fortify_fatal   #02 HandleUsingDestroyedMutex   #03 pthread_mutex_lock
  #04 /vendor/lib64/libsrv_um.so
  #05 /vendor/lib64/egl/libGLESv2_mtk.so
  #06 /vendor/lib64/egl/libGLESv2_mtk.so
  #07 ENGINE
```

A MediaTek GL mutex the driver had already destroyed, locked from an EGL call on the
MCRenderer thread. The backtrace is entirely vendor + engine; nothing in it is our code
or our breakpoint.

What the same measurement does establish is the real shape of the intermittent failures:

- a **hit** returns in ~0.2 s, having caught the loop;
- a **miss** returns in ~0.63 s — 10 polls at the 50 ms interval, i.e. `rdwatch`
  exhausting its loop, *not* the 10 s timeout.

So on a miss the gated loop genuinely never ran for the length of the probe. But **a miss
does not mean the shot failed** — measured on a healthy process, a probe that reported
`fired=False` was followed by `moving=8 changed=yes`: the table was very much alive. The
probe simply was not armed when the loop ran.

`fire_shot.sh` waits **2 s** charging the power bar before the flick, and callers open the
probe after a 0.2 s sleep, so the probe is armed long before the shot. With `max_secs`
really meaning seconds this is finally testable rather than merely plausible; a miss is
now a miss because the loop did not run, and the gate below is why that can happen while
the table is plainly alive.

## The gate, exactly

The whole reason the loop is reachable only mid-shot is three instructions, at
`step+0x7c`:

```
0x74c7ebae48  movi  d8, #0            ; d8 = 0 on the null-x0 path
0x74c7ebae50  ldr   d0, [x22, #8]     ; accumulator
0x74c7ebae54  fcmp  d0, d8
0x74c7ebae58  b.le  #0x74c7ebb678     ; <= 0 skips the entire body
```

`x22` is the timestep struct and `+8` its accumulator. But `d8` is **not** a constant —
reading its source makes the whole thing obvious:

```
0x74c7ebae28  bl    #...              ; virtual call through the vtable at +0xd18
0x74c7ebae40  ldr   d8, [sp, #0x40]   ; out-param of that call IS the threshold
0x74c7ebae48  movi  d8, #0            ; only on the null-x0 path
```

So `d8` is the return of a vtable call and the accumulator is compared against it.

### The driver that feeds it

The caller makes it unambiguous. The shot driver, immediately before `bl step`:

```
0x..d74  ldrb  w8, [x20, #0x18]!   ; post-increment: x20 = shot_obj + 0x18
0x..d78  cbz   w8, #0x..da8        ; <-- THE REAL GATE: no shot, skip the whole step
0x..d7c  fmov  d8, #1.0
0x..d84  ldr   d0, [x19, #0x20]    ; alpha
0x..d94  fadd  d0, d0, d8          ; alpha += 1.0
0x..d98  str   d0, [x19, #0x20]
0x..d9c  bl    step                ; x0 = table, x1 = shot_obj, w2 = 0
0x..da0  ldrb  w8, [x19, #0x18]
0x..da4  tbnz  w8, #0, #0x..d84    ; loop while the shot flag is set
```

**The physics is a `while (shot->active) { alpha += 1.0; step(); }` loop.** The gate is
one byte at `shot_obj + 0x18`, and the accumulator is a counter the engine increments to
satisfy its own threshold — not a clock. That is why it samples as ~0.0005 to ~0.0045 on
an idle table: it is leftover, drained, and nothing re-arms it.

### There are three drivers, not one

Scanning all 87 MB of the engine's `.text` for direct branches to `step` finds exactly
three `bl` sites and no `b`:

```
0x74ccf2cd9c    the loop above, w2 = 0
0x74ccf2d810    single step,      w2 = 0
0x74ccf2d8a8    single step,      w2 = 1
```

All three pass `x1` from the same helper and check the same gate byte. The two single-step
sites differ from each other in exactly one instruction — `mov w2, wzr` versus
`mov w2, #1` — and both **write** the accumulator first:

```
0x74ccf2d88c  ldr   d0, [x0, #0x20]
0x74ccf2d894  add   x1, x0, #0x18
0x74ccf2d898  mov   w2, #1
0x74ccf2d89c  fadd  d0, d0, d8
0x74ccf2d8a0  str   d0, [x0, #0x20]
0x74ccf2d8a4  mov   x0, x8
0x74ccf2d8a8  bl    step
```

So the counter the loop feeds incrementally is fed *once*, by argument, elsewhere — and
`w2` is the only thing distinguishing the two. Inside `step`, `w2` is consumed at exactly
one place:

```
0x74ccf2cf84  and   w3, w21, #1     ; w21 = w2 at entry
0x74ccf2cf90  bl    #0x74ccf2c1d0    ; the per-ball integrator
```

and the target keeps it as `w28`. So `w2` is not a "mode bit" for the whole step; it is a
flag handed to **each ball's integrate call**. That is the real difference between the
drivers: one loops and passes 0, the others fire once and pass 1 or 0.

Neither single-step site was reachable at rest (`traps=0` on both the driver loop's
`mov x20,x0` and, separately, on the loop's own entry at `0x74ccf2cd70`), so it is not
established which of the three the game uses for a normal break. Not guessed here.

This closes the loop on every open question:

- **`traps=0` is the resting state.** The flag is clear, `cbz` skips the whole step, the
  body is never entered. Not a bad address, ever.
- **The gate cannot be written open.** ~~The accumulator is engine-owned — the driver
  rewrites `alpha` every iteration — and the threshold `d8` is a vtable return.~~ **False:
  this measured the timestep, not the flag.** The flag is `x22+0` and it *can* be held.
- **The predictor's only external dependency is one pointer-up from a trusted source.**
  ~~and it is unavoidable~~ **False: `predict_open.py` predicts with no gesture at all.**

`predict_shot.py` gates on the probe's trap count rather than on whether an address came
back — conflating the two is what made every miss read as an address bug.

> **Two of those bullets were wrong, and the correction is the whole result.** The next
> section replaces them. Keep the disassembly above; distrust the conclusions.

### The gate is one byte, and it is writable

`open.py`, `hold.py` and `imp.py` all wrote **the wrong field**. They wrote `x22+8`, which
is the timestep — read at rest as 0.0022, a small positive number trending down, and
rewritten by the engine every frame. Of course it stayed shut. Every "the gate cannot be
written open" was measuring a field nobody was reading.

The body's first instruction is the gate:

```
0x74ccf2ce7c  ldrb  w8, [x22]
0x74ccf2ce80  cbz   w8, #0x..ea0   ; flag == 0 -> the ENTIRE body is skipped
```

That byte is `0x00` at rest, and it is ordinary heap memory — not a vtable return, not
engine-computed. Measured on an idle table:

```
x22 = 0x74db156cf8
  byte[+0] = 0x00        <-- the flag
  +0x08    = 0.004899326  <-- dt, what everyone was writing
  +0x10    = 0
  +0x18    = 1
  +0x20    = 0x74ce435f00
  +0x28    = 8
```

Two measurements were needed to reach it at all.

**`step` is entered on an idle table.** Measured 3 traps at the step entry, giving
`x1 = x22`. The earlier `traps=0` at rest readings were taken *while an armed watcher held
the same thread's debug registers* — two perf events on one tid contend for the arm64
debug registers, and my own probes were corrupting each other's results. Once the watcher
was stopped, step fired at rest. **Do not run two probes against one tid at once.** That
artifact produced a confidently wrong answer twice: once here, and once when site B
appeared to fire continuously when it was really only being disturbed by the watcher.

**`procwrite` cannot win the race.** It forks and execs per write and the engine resets
the flag at ~700 Hz; five samples caught exactly one landed write. `holdbyte.c` does the
`pwrite(2)` in-process — **1,385,625 writes in 3 s, ~460k/s** — and held the byte high
across six consecutive samples. It is bounded by `SIGALRM` on purpose: `hold.py` once
outlived its own timeout and drained a 1e6 counter to 90860.

With the byte held, the fetch traps **48 times**, `x8 = 0x74956b0480`, 16 balls decode,
the cue is injected, and all 16 move. `predict_open.py` does the whole thing — capture,
inject, read, restore — with no gesture at all.

**One honest limit — and a correction to it.** The first version of this section said
the injected velocity is overwritten before it can be read back, and that `vx/vy` only
*seed* the shot rather than parameterise it. **That was wrong**, and the reason it looked
wrong is that I mistook drag for rejection.

`BALL_POS` (`+0x20`/`+0x28`) and `BALL_VEL` (`+0x30`/`+0x38`) are both correct — confirmed
by diffing the struct while the ball travels, where exactly those four doubles change and
`+0x48` shows the drag term (`-1.755`). The engine decelerates every frame, so a write
reads back lower a moment later:

```
wrote   50.0 ->  35.1  33.2  31.2  29.3  27.2  25.5    smooth decay, pure drag
wrote  220.0 -> 195.5 162.2 155.4 153.6   1.9  25.5    cue reached the rack
wrote 2000.0 -> -249.9 -188.5 68.8  43.0 -30.5 35.0    chaotic, as expected
```

The velocity is a real input, and it controls **distance** through a monotonic curve
measured over open table:

```
 20.0 ->   9.9      30.0 ->  22.3      55.0 ->  74.9      70.0 -> 113.9
```

Past ~40 the cue reaches the rack, collisions take over, and the result stops being a
clean function of the write. That is not a limitation of the hook — that is a real
break, which is the more interesting thing to be able to ask for.

### On calling the engine directly

Calling `step` yourself is the obvious design and it does not work here: `objcall` has
to plant a BRK in `.text` (a real code patch, not the debug registers) and AppDome
SIGKILLs the process — reproduced twice. But the question behind it has a better answer
than the direct call, and it is already running: hold the gate byte and the engine calls
its own integrator, on the engine's own thread, as fast as it wants to. The only thing
given up is *when* it runs, not *what* it computes.

So the engine is the oracle either way. The difference is that holding the byte asks the
real question — "where does this rack end up from this impulse" — instead of
manufacturing one.

### No synthetic shot: measured, not assumed

> **Superseded.** Everything below is still true of the *gesture* — no touch synthesis
> reaches the release — but the gesture is no longer required. The gate byte can be held
> open directly, so the array is captured and the prediction runs on an idle table.

Since the loop is only reachable mid-shot, and the array can only be captured mid-shot,
every measurement depends on firing one. That was tried from four directions and every
one reaches the game's shot state **without ever committing the shot**:

| gesture | what changed | fired |
|---------|--------------|-------|
| `input swipe` across the cue | `dX`/`dY` moved, aim line rotated | no — `Prs` stuck at 0.0 |
| `motionevent` DOWN/MOVE on the cue | `Prs: 1.0`, `Size: 1.0`, cue drawn back, aim crosshairs | no — `Prs` back to 0.0 on UP |
| long holds before release (0.15 / 2 / 4 s) | charge held | no |
| drag the **power bar** (1478,250)→(1478,620) | `Prs 1.0→0.0`, `Size 0.32→1.0`, `dY: 370.0` | no — `traps=0` over 45 s |

That last one is the cleanest evidence that this is not a matter of finding the right
gesture. The bar drag demonstrably **grabbed the bar and moved it** — the HUD registers
`dY: 370.0`, which is the game's own aim field, and `Size` went to full — and yet a full
45 s probe over the ball fetch reported `traps=0` with the rack visually untouched. The
events reach the game; the release does not commit.

The conclusion that survives all four: **`input` synthesised events do not satisfy this
game's shot-release path.** It is not the geometry, the step count, or the hold duration —
those all demonstrably register. So a shot has to be fired by hand.

### Raw evdev gets further, and still cannot fire

`input` injects at the InputManager layer, so "the game ignores it" could have been an
injection-trust decision. It is not: **raw `sendevent` on `/dev/input/event8` (`mtk-tpd`)
goes below InputManager entirely**, and it reaches strictly further.

The panel is portrait (`X 0..720`, `Y 0..1600`) while the game is landscape 1600x720, so
the axes are rotated. Raw `(360, 800)` is the empirically known point that grabs the cue
ball — found by tapping and screenshotting, because the game snaps a touch to the nearest
ball and a solved mapping would be wrong anyway.

| raw gesture | what changed | fired |
|-------------|--------------|-------|
| tap at `(360,800)` | `Size 0.32 → 0.64`, cue drawn back, charged aim | no |
| tap at `(100,1400)` | aim target placed, full `Prs: 1.0` bar | no |
| drag panel −X, +300/450/600, −300/450 | `dY: 259.6`, `dX: 599.5` | no — `traps=0` |
| clean slot-0 drag, 20 slow MOVEs | `dX: 239.8`, `Size` **still 0.64** | no |

The last row is the informative one: **`Size` never moved off 0.64 across every drag, and
`dX`/`dY` changed instead.** So a single finger drag is read as *aim rotation*, never as
*cue power* — the game's own UI treats aiming and power as two phases, and one drag lands
in the aim phase every time. Pulling power is a second gesture on the already-pulled cue,
which none of these reproduce.

### And the gate cannot be written open

Two writes were tried against the body gate, both from outside:

- write the accumulator at `x22+8` once — `traps=0`. The field is engine-owned; the
  substep driver does `ldr d0,[x19,#0x20]` / `fadd d0,d0,1.0` / `str` every frame.
- hold it there from a device-side write loop (verified actually looping: the restore
  read back 90860, i.e. 1e6 partially drained) — `traps=0` across 5 probes.

The threshold `d8` is the **return value of a vtable call** (`blr x9` through the vtable
at `0x74ca218d18`, out-param at `[sp,#0x40]`), so it is not writable either. The body is
gated on engine state that only the engine can advance.

`objcall` — the injection harness that would call the integrator directly — is confirmed
dead, and by its own failure mode rather than by its comments: inside a root shell it
attaches and validates its breakpoint site (`0x9400000e` = `bl step`, correct), and the
game is then **SIGKILLed by AppDome** for the BRK sitting in `.text`. `ptrace` from a
non-root context is refused outright (`attach: Operation not permitted`). Both failure
modes reproduce exactly as `objcall.c` documents.

So the honest end state: **every measurement up to the release works; the release itself
is not reachable from a shell on this build.** `wait_and_predict.py` is the operational
result — it arms, reports the slot order, and reports `traps=0` honestly when no shot
happened. Fire a shot by hand and it captures the array and predicts in one step.

The crash also invalidates one earlier result: the 2/6 hit rate in `armfirst.py` was
measured against pid 19763, which aborted at 19:36:39 partway through. Those probes are
void and need retaking on a healthy process.

The `n_want` change is kept regardless, for the injection-point reason rather than the
crash: `wait_for_break` now takes a single sample and disarms, so it returns at a
specific iteration of the engine's loop instead of somewhere inside a window. That is
the difference between a reproducible injection point and a wall-clock guess.

Nothing here suggests the crash is caused by the hardware breakpoint being detected.
Nothing in `.text` is written and no signal reaches the game's userspace, so AppDome has
nothing to see; the abort is a plain race in the vendor GL driver.

## Measured: a velocity write does NOT open the gate

The obvious simplification, and it does not work. If the gate were merely "are any balls
moving", writing the cue velocity at rest would start the loop by itself — no power-bar
charge, no spin widget (`Xv 1.875 Yv -5.250`), no moving-table precondition, and a
prediction with no uncontrolled input at all. Worth trying before assuming the gesture is
required.

```
cue 0x748920b788  pos=(-100.837,-5.965) v=(-0.000000,-0.000000)
[1] zeroed: v=(0.000000,0.000000)  at_rest=True
    balls still moving: [3, 6, 14, 15]
[2] writing v=(250.0,120.0)
    readback v=(250.000,120.000) survived=True
[3] gated loop entered: False in 0.53s
```

The write **succeeds and persists** (`survived=True`) and the loop still does not run. So
the timestep accumulator advances only when the engine itself decides to step, which is
the same conclusion as the `dt+8` round-trip above, arrived at from the other side.

Note the `[1]` line: four balls (ids 3, 6, 14, 15) were still rolling while the cue sat
at rest, and the loop *still* did not run. The gate is therefore not a test of whether
balls are moving — something the engine alone tracks decides it.

**The conclusion drawn here — "the gesture is unavoidable" — was wrong, and the reason is
above: every write in this section went to `x22+8`, the timestep, not to the flag byte at
`x22+0` that the body actually tests.** The gate *is* opened from outside; see "The gate
is one byte, and it is writable".

## Measured: the engine is deterministic, and the gate cannot be opened from outside

> **Title superseded.** The determinism result below stands. The second half does not:
> the gate *can* be opened, by holding `x22+0`.

Two results that decide how the predictor has to be built. Both measured on the
Practice Offline table, and both worth having in writing because together they rule out
the obvious design (drive the integrator directly) and justify the one that was built.

**1. A fixed rack settles bit-for-bit identically, run to run.** Same 16 balls written
back byte for byte, same shot gesture, no impulse:

```
identical: 16/16   worst divergence: 0.000000
```

Zero, not "small". The engine is deterministic, so a prediction is only as reproducible
as the *injection point*.

**2. The timestep gate is engine-owned and not writable.** The step opens with
`ldr d0, [x22, #8]` / `b.le substep_tail`, and `x22+8` is what the whole ball loop hangs
off. Writing it should open the gate. It does not — round-trip:

| offset | wrote | read back |
|--------|-------|-----------|
| `dt+0` | 0.654321 | 0.654321 |
| `dt+8` | 0.123456 | **0.000238** |

`dt+0` sticks. `dt+8` is recomputed by the engine every tick, so the accumulator cannot
be driven from outside. There is no way in but a real shot, which is why `wait_for_break`
exists.

**Why the old fixed sleep produced scattered results.** Injecting after a wall-clock
sleep gave 2/16 balls identical and the rest up to 165 units apart, with several
agreeing to 1e-5. That is *not* chaos — chaos cannot produce exact agreement on some
balls and 165-unit disagreement on others. It is a deterministic engine whose first
collision is seeded by frame timing: the balls that agreed are the ones the cue never
reached, and everything downstream of the first collision split because the cue met a
different ball. Gating the injection on the engine's own loop entry (Trap #7's
`n_want=1`) replaces the clock with a position the engine defines.

## Ball pointer array: capturing x8 at the fetch

To snapshot the rack you need the **array of 16 ball pointers**, not a single ball. That
array is `x8` at the fetch, and it is captured rather than recomputed:

```
mask 0x4400100 = (1<<8)|(1<<22)|(1<<26)      ->  slot order: x8 x22 x26
  ip=0x74c7ebaf50 x8=0x748ea32880 x22=0x74f25d7068 x26=0x753be1ab30
  ip=0x74c7ebaf50 x8=0x748ea32880 x22=0x74f25d7068 x26=0
traps=160
```

Roles, measured: **x8** is the ball-pointer array base (reading it yields 16 live ball
pointers, and `snapshot()` decodes 16/16 at `halfw=136.0`, `r=3.800`); **x22** is the
timestep struct whose `+8` accumulator is the gate; **x26** is the live per-ball struct
for this iteration, and goes to 0 as the loop terminates.

### What x8 is, exactly, and what it is not

Dumping the engine's `.text` and disassembling the fetch settles the slot arithmetic,
and corrects two things this section previously got wrong:

```
0x74ccf2cf24  ldur  x8, [x29, #-0x50]
0x74ccf2cf2c  ldr   x28, [x8]
0x74ccf2cf30  mov   x27, xzr           ; <-- index starts at 0
0x74ccf2cf4c  ldur  x8, [x29, #-0x58] ; <-- array base, from the frame
0x74ccf2cf50  ldr   x26, [x8, x27, lsl #3]   ; slot 0 on the first iteration
0x74ccf2cf54  mov   x0, x26
0x74ccf2cf58  mov   x1, x24
0x74ccf2cf5c  bl    #0x74cd1522bc      ; resolver: x20 = [x0]; returns x20
0x74ccf2cf60  mov   x8, x0             ; x8 becomes the RESOLVED object
0x74ccf2cf6c  blr   x8                 ; a virtual call on it
```

So at the fetch, `x8` is the array base and `x27` is 0 — the first slot. Two corrections
follow, and neither is cosmetic:

- **The array is 8 bytes per slot** (`lsl #3`), not `BALL_SIZE`. The old `snapshot()`
  read `0x180` bytes and unpacked every qword in it, walking **48** slots to find 16
  balls, discarding the rest only because they failed the ball validator. The count was
  a side effect of the filter rather than a known fact. `snapshot()` now steps slot by
  slot, stops at the first pointer outside the heap, and caps at 16.
- **`x8` is not the array on the far side of the fetch.** The resolver at
  `0x74cd1522bc` is a smart-pointer deref (`ldr x20, [x0]`, returns `x20`), so at
  `0x74ccf2cf50` `x8` is still the base — but the *value* the loop is resolving is
  dereferenced before use. Reading the captured `x8` as if it were itself the pointer
  table returns heap objects that hold no ball fields.

### A dead slot is not a lost prediction

A shot fired while the watcher was armed and the capture succeeded — `traps=2108`,
array `0x75b1843a80` — then died three lines later:

```
RuntimeError: short read at 0x7400000000: wanted 384, got 0
```

`0x7400000000` is inside `MIN_POS..MAX_POS`, so the range check passed, but it is not
mapped. One dead slot in the middle of the array threw away a capture that had already
worked. `read_mem` now returns `None` for a short read — that is what "not mapped"
looks like, and a caller walking pointers needs it as a value, not an exception. The
two `.text` reads, which are always mapped, still raise rather than handing `None` to
capstone. `snapshot()` skips an unmapped slot and continues to the next one.

By the time that array was inspected the shot had finished and the engine had recycled
it: the slots held the integers `1`, `0x11`, `0x20` and a 0x180-byte read at the first
in-range slot returned `-1.6e+276` where `tableHalfWidth` should be `136.0`. So the
capture could not be replayed after the fact. **The window is short: a prediction has to
run inside the shot, not after it.** That is the argument for `wait_and_predict.py`
doing the whole thing — capture, inject, read, restore — in one pass, with the probe as
the clock rather than a sleep.

**Build the mask arithmetically, never by hand.** `(1<<8)|(1<<22)|(1<<26)` is `0x4400100`.
A hand-written `0x4040004` is bits 2, 18 and 26 — and `rdwatch` does exactly what it is
told, so it dutifully reported `slot order: x2 x18 x26`, returned `traps=128`, and
captured no x8 at all. There is no hidden 3-register cap: `nslot` is `popcnt(regs)`, so
asking for more slots than bits set is how that mistake hid. **Always read back the
`slot order:` line** — it is printed before any sample and it is the only thing standing
between a wrong mask and a silently empty result.

The array is only capturable mid-shot, because the gate above is shut at rest. That is
the whole reason `capture_array` exists as a separate step from `snapshot()`.

## Root access over adb

There is no cached `su` credential for the adb shell, so **every root command must feed
the superkey on stdin**:

```sh
adb shell "su -c 'sh -s'" <<< "$SUKEY"     # or: input=f"{key}\n{cmd}\n" from python
```

`su -c CMD` with no stdin cannot authenticate: su prompts, gets EOF, and returns
`su: Authentication failure` — for *every* call, which looks like a broken probe rather
than an auth failure. `predict_shot.py` centralises this in `root()`; `enter_table.sh`
collapses its nine root commands into one shell for the same reason (one authentication,
whole script from stdin).

## Ball pointer

At `move:`'s entry, `x0` (and `x28`, in the caller's loop) is the ball. Confirmed
live against `rdwatch`, which is the reference decoder:

```
x0  = 0x753dc459c8   ball
x20 = 0x74d9d42008   shot object
x30 = 0x74c44ce224   caller return address (vaddr 0x3a95224)
```

Ball fields: `+0x20` position, `+0x30` velocity, `+0x40` radius, `+0xa8` ball
number, `+0xa4` state. The struct is 0x180 bytes and the pointer array holds 16 of
them, stride 0x180, in ball-number order — slot *i* holds ball *i*, so ball 0 is
the white cue and no "which one is the cue" heuristic is needed. Validate a
candidate by value instead: a real ball reads `tableHalfWidth` 136.0 at `+0x10`
and radius 3.800 at `+0x40`.

`+0xa0` looks like an id field and is not; it reads 1 for every ball except one.
`+0xa8` is the real one.

## Build

Both halves of the working route:

```sh
make procwrite_arm64 procread_arm64
adb push procwrite_arm64 /data/local/tmp/procwrite
adb push procread_arm64  /data/local/tmp/procread
python3 predict_shot.py --cue 0 --vx 250 --vy 120 --settle 3
```

`--settle` is the seconds of real physics to run after the impulse, so the
prediction is the game's own result, not a model of it. `--no-restore` leaves the
impulse in place; by default every ball is written back byte for byte.

### Superseded: the ptrace injector

```sh
CC=/home/bld/android-ndk-r27c/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android33-clang
$CC -O2 -Wall -o objcall_arm64 objcall.c && adb push objcall_arm64 /data/local/tmp/objcall
adb shell "su -c 'GAME_PID=<pid> /data/local/tmp/objcall call <tid> <move_addr>'"
```

`<tid>` is the MCRenderer thread, not the pid — arm64 breakpoints are per-thread
and physics runs only on that thread. Kept for reference only; do not use it.

Two threads are named `MCRenderer` and only one reaches the step, and which one
changes between launches, so it has to be picked by hit count rather than by
name.

## Safety

- Never leave the game thread stopped. Every exit path runs through `release()`,
  which restores the context, disarms the breakpoint and detaches. A stopped game
  thread hangs the game.
- Every wait is bounded by a wall clock deadline for the same reason.
- The injected call must be the game's own leaf integrator. It runs on the game's
  thread inside the game's time budget, so anything that allocates, locks or
  blocks will stall or hang the game.
## What the engine owns, and what it does not

Both measured with a no-injection control (zero balls moved over 12 s, so any movement
is ours), released with no restore so reconciliation could be observed, then restored.

**Cue ball, injected `v=(60,0)` with the gate held:**

```
t+1.5s   0 differ   cue (25.573, 0.000)    our write, standing
t+3.0s   1 differ   cue (-63.500, 0.000)    reverted to its exact start
...stable 12s        15/16 other balls untouched
```

**Two object balls, written with the gate held:**

```
A  BALL_STATE -> 4    held 4.5 s, reverted to 1 at t+6.0     NOT committable
B  BALL_POS   ->(0,0) held 13.5 s, unchanged                 committable
```

So the first correction is that the boundary is **not** cue-versus-object, which is what
the cue result alone suggested. It is per-field: `BALL_POS` is data the engine reads and
never reconciles at rest, while `BALL_STATE` is derived state it reasserts roughly 6 s
after the gate is released.

**The second correction is that the cue's position is not owned either.** A later run
injected `v=(120,0)` into the cue and watched the struct tick by tick:

```
injected  pos=(104.807, 9.752)  vel=(-13.510, 0.000)
t+1s      pos=(100.883,  9.752)  vel=( -9.866, 0.000)
          +0x020 104.8 -> 100.9      position, decelerating
          +0x030 -13.51 -> -9.866    velocity, decaying
          +0x050 3.555 -> 2.596      drag coefficient
          +0x070 594.4 -> 598.3      something cumulative
t+2s .. t+8s   no change at all
```

The cue came to rest at `100.883` and **stayed there for 8 s**. So the revert in
`commit_test.py` was not a standing rule about the cue; something specific to that run
put it back, and the most likely candidate is that it was aimed back to where the game
expected it. `BALL_POS` written for a cue that is not in a shot may simply be read as
"place the cue here" once, while one written during motion is taken as the integrator's
output.

That distinction is the whole of the commit story, and it is not settled: the honest
statement is that a position written *and released* persists, and that which holds was
not isolated to a rule. Only `BALL_STATE` has been shown to be actively reasserted.

### Correction: BALL_STATE may not be engine-owned at all

The previous section says `BALL_STATE` is "the one blocking field" and "the engine
reasserts it ~6 s after release". That was measured once, and the measurement has a flaw
in it.

`commit_balls.py` reported:

```
cue  = id 6 @0x749647d288 at (-111.421, 9.752)
ball A = id 0 @0x744cb57588   <-- reverted 4 -> 1 at t+6.0
ball B = id 2 @0x749647cc88   <-- position held 13.5 s
```

`0x744cb57588` is the cue address every earlier run treated as the cue. The selector
picked `id 0` as an "object ball", and `id 0` is the cue. So the revert in that run was
the **cue** reverting — which is precisely what `commit_test.py` already showed — and it
was recorded as a property of `BALL_STATE` for every ball.

Re-tested on a genuinely distinct object ball (`id 1 @0x74d829d248`, chosen by position,
not by id):

```
phase 1  wrote state=4, gate HELD -> state=4
phase 2  t+ 0.3 .. 28.1s        state=4       held 30 s
phase 3  t+ 0.3 .. 19.5s        state=4       survived 20 s after release
```

No revert. So the working conclusion is narrower and more useful than the one it
replaces:

- **`BALL_STATE` on an object ball persists**, held or released.
- **The cue is the ball the engine reasserts.** Not because positions are special, but
  because the cue's state is derived from where the game thinks it is, and the game
  owns that.

That removes the last claimed blocker on writing a rack: positions and states are both
writable on object balls, and only the cue needs the engine's own shot path.

Two mistakes in this section worth keeping visible, because both produced a confident
wrong answer:

- The `b["id"] == slot` selector. Slot order was already known not to equal ball id, and
  the selector still shipped, and silently picked the cue.
- Trusting `id 0` because that is what the cue address reports, without asking whether
  the selection logic could reach it.

### Exit history: what actually kills the game

From `dumpsys activity exit-info com.miniclip.eightballpool`, newest first:

```
2026-10-13 11:51:03  pid=4679   EXIT_SELF                 (this session)
2026-10-13 10:26:19  pid=27304  EXIT_SELF
2026-10-13 08:34:06  pid=14221  OTHER KILLS BY SYSTEM     Chimera #0
2026-10-13 07:28:42  pid=8607   OTHER KILLS BY SYSTEM     AL_Kill : over 3 sec
2026-10-13 01:41:54  pid=24780  EXCESSIVE RESOURCE USAGE  excessive cpu 323760
2026-10-13 01:31:01  pid=21463  EXIT_SELF  "scheduleCrash for 'can't deliver broadcast' failed"
2026-10-12 20:45:05  pid=12598  SIGNALED   status=9       <- AppDome, the objcall BRK
```

Exactly one `SIGNALED status=9` in the whole history, at **20:45 on 2026-10-12** — hours
before the hardware-breakpoint work began. That is the AppDome kill reproduced when a
BRK sat in the game's `.text`, and it belongs to `objcall`, not to anything since.

Everything from this session is `EXIT_SELF`: the app quitting itself, with no signal and
no tombstone. Both occurrences happened while the game sat idle at a table, so they are
not caused by a write. They cost an hour of re-deriving addresses, because every address
in this project is per-process.

Practical consequence: **before attributing a vanished process to the work, read
`exit-info`.** A missing pid on its own is ambiguous — it looks identical to a crash, to a
kill, and to the app closing normally.

## Task #9: the pocketed state was never validated

This section exists because the win/pocket detection was never found, and because
searching for it exposed a wrong belief that had been load-bearing.

**The belief.** `BALL_STATE == 4` meant "pocketed". Where that came from: the first
snapshot on the first successful run showed three balls with `state=4` and the rest `1`,
and 4 was written next to a comment saying 1 = on table, 4 = pocketed. Everything since
has been built on it — including the claim that the engine reasserts `BALL_STATE`, which
turned out to be the cue reverting.

**It is not established.** Three measurements, each with the gate verified up:

1. *Is 4 ever produced by the engine?* No. Across three shots and 48 samples of every
   ball's state, the only value the engine ever wrote was `1`.
   ```
   state values seen during resolution: [1]
   counts: {1: 48}
   final state of every ball: [1, 1, 1, ... 16 times]
   ```
2. *Did the cue actually reach the rack?* Yes — the negative in (1) would otherwise be a
   fact about aim rather than about pocket detection.
   ```
   v=( 70,   0)  travel 119.4   object balls displaced: 12   non-on-table states: 0
   v=(110,   0)  travel 119.4   object balls displaced: 15   non-on-table states: 0
   ```
3. *Does any code compare state against 4?* No. Scanning all 70 MB for `cmp #4` returns
   **two** instructions, and probing both across six threads with the gate open returns
   **zero** traps — while the control, the ball fetch, returns **64**.

So: the engine runs full collision physics, displaces 15 balls over 119 units of travel,
and never transitions a single ball off the table. `state=4` is a value the struct
tolerates. It is not the game's pocketed state, and treating a successful write as proof
of an enum's meaning was the error — the write proves only that the field accepts the
value.

Two methods closed off here, worth recording so they are not re-attempted:

- **Strings are exhausted.** All 82 readable mappings, 184 hits, every one Kotlin, Java or
  ad SDK (`isVXWinner`, `WPACKET_`, `OMX.`). Shot resolution goes through enums and a
  vtable, never through text.
- **`cmp #4` is exhausted.** Two sites in the whole engine, neither reachable.

What is left for #9 is not a scan. It is an observation: a ball has to be pocketed *by
the game*, and the game only pockets a ball it believes was aimed at a pocket. Three
blind shots displaced the rack and potted nothing. Getting a genuine pocket needs the
aim, and the aim is the same problem as task #7 — which is why #7 stopped being optional.

Consequence for the larger goal: **"win 100%" has no definition yet.** Not because the
detection is hard to find, but because it has never been seen happen. Everything
downstream — what state a pocketed ball takes, what the win check reads, whether a
committed rack is recognised — is unknown until one real pocket is captured.

## BALL_VEL is an output, not an input

This invalidates `aim_solver.py` and corrects the "velocity is a real input" claim made
two commits ago. That claim rested on a readback taken 150 ms later, and the mistake has
now been traced to its cause.

**The measurement.** Write a velocity at `+0x30`, read it back within 3 ms, and compare
what was written with where the ball actually goes:

```
   write       readback 0ms        settled delta
 (  0, -70)    (  0.0,  0.0)       (  0.00, -19.44)   correct sign
 (  0,-110)    (  0.0,  8.0)       (  0.00, +19.78)   REVERSED
 (  0,-160)    (  0.0, 19.2)       (  0.00, +78.85)   REVERSED
 (  0, +70)    (  0.0,  0.0)       (  0.00, +72.78)   correct
 (-70,  0)     (  0.0,  0.0)       (+16.03,  0.00)   REVERSED
```

The readback does not match the write, and it is wrong in sign within three milliseconds.
A write of `-110` comes back `+8.0`. Drag reduces magnitude; it does not invert sign, and
it does not run that fast. **The engine overwrites `BALL_VEL`, and what is written there
is discarded.**

**Not a bounce, and not geometry.** The reversal looked like a cushion strike, so the path
was sampled at 5 ms to look for the turn:

```
  |v|=110   t+ 0.11s  y=-4.24  vy= 6.90  vy_obs= +160.7   direction changes: 0
```

Zero direction changes, and the ball never left `x = -114.34` while the rails are at
`±132.2`. It was never near a rail. The ball simply travelled the other way.

**Not the ball struct.** Diffing the whole struct at launch across two opposite shots
found one field with opposite signs, `+0x28` at `-2.04` and `+17.53` — and `+0x28` is
`BALL_POS.y`. That is where the ball came to rest, not what launched it. The inference
that a sign-flipping field is a launch vector was wrong; a field that depends on shot
direction because the ball *ends* there depends on it too.

And the struct is **byte-stable at rest** while the gate is held, so the engine is not
animating it and it carries no stored aim. The direction is not held in the ball at all.

### What this costs

The earlier claim — "the velocity IS an input, drag is what you saw" — is wrong, and the
symptom that produced it, a readback lower than the write, is exactly what an overridden
field looks like too. Both explanations fit that observation; only an immediate readback
distinguishes them, and that is what should have been done the first time.

`aim_solver.py` bisects on a quantity the engine does not accept. Its verdict
("residual 40.7, target unreachable") was never a statement about the table, only about
a discarded write.

### What is actually true

| field | writable? | evidence |
|---|---|---|
| `BALL_POS` | yes | held exactly 10 s at three interior points |
| `BALL_STATE` | yes | held 30 s gate-up, 20 s after release |
| `BALL_VEL` | **no — an output** | overwritten in <3 ms, sign inverted |

So the aim direction lives outside the ball, in the shot/aim object — and that object has
already been located. The driver reads its flag as `shot_obj + 0x18`, and **that byte is
the gate byte that `holdbyte` writes**. The same object holds the direction the engine
launches from.

This is the shortest path to aiming, and it is a continuation rather than a restart: the
object is `x22`, already known, already written to successfully 48 times per second.
