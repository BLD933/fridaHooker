# Calling the game's physics — how it is done

Goal: predict a shot by **running the game's own integrator** for each candidate
cue direction, instead of reconstructing the physics in Python.

This file records the mechanism and, more importantly, the four failures that each
cost an afternoon. Every one of them fails *silently*: you get plausible-looking
numbers, not an error.

## The mechanism

The game must run the call itself — the integrator dereferences pointers into the
game's heap and reads its constants block, so it has to execute in the game's
address space, on the game's own thread.

```
1. ptrace ATTACH the MCRenderer thread, stop it
2. arm a HARDWARE breakpoint at move: via PTRACE_SETREGSET/NT_ARM_HW_BREAK
3. PTRACE_CONT; the game runs until it calls move: -> SIGTRAP -> we hold the
   thread exactly at move:'s first instruction, x0 = the ball, x2 = dt pointer
4. rewrite the context to call move:(x0=ball, x2=dt) with x30 = SENTINEL and a
   borrowed stack; DISARM the breakpoint; CONT
5. the call returns into SENTINEL (unmapped) -> fault -> proof it returned
6. restore the exact pre-injection context, detach; the game resumes and
   completes its own move: call as if nothing happened
```

`objcall.c` implements this. One injection per run.

## Trap #1: perf cannot stop userspace

The first version used `PERF_TYPE_BREAKPOINT`. perf delivers pre-call registers
correctly — `x0` = ball, `x20` = shot object, `x30` = caller return address — but
**the trap is consumed entirely in the kernel and the thread runs on**. The sample
appears in the ring asynchronously; by the time the record is read and
`PTRACE_ATTACH` lands, the thread has executed millions of instructions.

Measured: perf reported the trap at `pc=0x74c3681198`, and `PTRACE_GETREGSET` on
the same thread returned `pc=0x7672cd4e00` — nowhere near it.

So **perf can discover the ball, but it can never hand you a stopped thread.**
Breakpoints used for injection must be armed through ptrace.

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

## Ball pointer

At `move:`'s entry, `x0` (and `x28`, in the caller's loop) is the ball. Confirmed
live against `rdwatch`, which is the reference decoder:

```
x0  = 0x753dc459c8   ball
x20 = 0x74d9d42008   shot object
x30 = 0x74c44ce224   caller return address (vaddr 0x3a95224)
```

Ball fields: `+0x20` position, `+0x30` velocity, `+0x40` radius, `+0xa4` state.
Pointers are only valid while that shot is live — balls are freed when they settle,
so snapshots must be taken inside the same stop, never cached.

## Build

```sh
CC=/home/bld/android-ndk-r27c/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android33-clang
$CC -O2 -Wall -o objcall_arm64 objcall.c && adb push objcall_arm64 /data/local/tmp/objcall
adb shell "su -c 'GAME_PID=<pid> /data/local/tmp/objcall call <tid> <move_addr>'"
```

`<tid>` is the MCRenderer thread, not the pid — arm64 breakpoints are per-thread
and physics runs only on that thread.

## Safety

- Never leave the game thread stopped. Every exit path runs through `release()`,
  which restores the context, disarms the breakpoint and detaches. A stopped game
  thread hangs the game.
- Every wait is bounded by a wall clock deadline for the same reason.
- The injected call must be the game's own leaf integrator. It runs on the game's
  thread inside the game's time budget, so anything that allocates, locks or
  blocks will stall or hang the game.