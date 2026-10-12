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