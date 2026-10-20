# What is actually solid

Everything below was measured on the live game with a hardware breakpoint or a
device-side watcher. Anything not measured is marked as such. Retracted claims are
listed at the end so they are not repeated.

Session: 2026-10-13, Samsung SM-A037G (Android 13, APatch), com.miniclip.eightballpool.

> **This document is the 2026-10-13 baseline, not the current state.** It is still
> accurate on the mechanism (§1), the ball struct (§3), the physics chain (§4) and
> Ghidra (§8). Three things here have since been corrected or superseded:
>
> 1. **§5, restore.** Restoring over a real ball struct is not a safe operation once a
>    ball has pocketed — the block is freed and reused, and the write corrupts its new
>    occupant. Measured, with a crash log. See [`WHY-RESTORE-CRASHES.md`](../WHY-RESTORE-CRASHES.md).
> 2. **§9, where the aim is.** The three converging zero-trap probes may survive as
>    evidence about those code paths; the conclusion drawn from them — that the aim
>    computation is out-of-process — does not follow, and [`AIM-RESEARCH.md`](../AIM-RESEARCH.md) §3 refutes it.
> 3. **§4, `IntegrateBall`.** `0x3A90FD8` is **not** the integrator on the current build
>    (it decodes as a destructor epilogue). The pinned per-ball integrator is
>    `engine+0x2C4856C`, read from the engine's own `blr` and confirmed by 144 traps on
>    three separate launches. See [`SIM-FUNCTION.md`](../SIM-FUNCTION.md).
>
> For the current state start with [`ASKING-WORKS.md`](../ASKING-WORKS.md), then
> [`CONTROL-STATE.md`](../CONTROL-STATE.md).
> The retractions section at the end is still the most useful part of this file.

---

## 1. The mechanism that works

**`perf_event_open` with a hardware breakpoint is the only viable instrumentation here.**
It programs the arm64 debug registers, so nothing is written to the game's `.text` and no
signal reaches its userspace. Measured at 48-64 clean traps per run, repeatedly.

Routes that are closed, and why:

| route | status |
|---|---|
| BRK in `.text` (`objcall`) | AppDome SIGKILLs the process. Reproduced twice; `exit-info` shows exactly one `SIGNALED status=9`, at 2026-10-12 20:45, hours before this work. |
| ptrace attach | `Operation not permitted` from non-root. |
| uprobe | Not established; superseded by the hardware path. |
| kernel perf counter | **Panicked the device.** `perf_event_create_kernel_counter` -> `ipanic_die`. |
| `MDSCR_EL1` / `DBGBCR*_EL1` | **Trapped on this device.** Never touch. |

**Two traps to guard, both hit repeatedly:**

- **Never run two probes on one tid.** They contend for the debug registers and both
  report nonsense. This produced two confidently wrong answers.
- **A silent control invalidates a run.** If the control does not fire, the result is not
  evidence of absence. Two null results were really this.

---

## 2. Opening the physics gate

The physics body is skipped by one byte:

```
0x...ce7c  ldrb w8, [x22]      ; x22 = timestep struct
0x...ce80  cbz  w8, #skip      ; byte == 0 -> the ENTIRE body is skipped
```

Measured at rest: `x22 = 0x74db156cf8`, `byte[+0] = 0x00`, `[+8] = 0.0049` (the timestep).

Holding that byte high makes the physics body run on an idle table:

- **`holdbyte`** rewrites the byte in-process with `pwrite(2)`: **1,385,625 writes in 3 s**,
  about 460k/s. `procwrite` cannot win the race -- it forks and execs per write, and the
  engine resets the flag at ~700 Hz; five samples caught exactly one landed write.
- `holdbyte` is bounded by `SIGALRM`. Not optional: an earlier hold loop outlived its own
  timeout and drained a counter from 1e6 to 90860.
- The flag clears to `0x00` on the very next read after the holder is killed, so a fetch
  trap does prove the engine is simulating *at that moment*.

With the gate held, the ball fetch traps 48-64 times per 10 s on an idle table.

---

## 3. Ball struct, 0x180 bytes

Offsets confirmed by diffing the struct while a ball is in flight -- exactly four doubles
change, plus the drag term:

```
+0x10  double  halfwidth = 136.0      validates a struct as a ball
+0x20  double  position x
+0x28  double  position y
+0x30  double  velocity x
+0x38  double  velocity y
+0x40  double  radius = 3.800
+0x48  double  spin / drag term
+0x70  double  accumulated path length
+0xA4  int32   state
+0xA8  int32   ball id
```

The ball array is **8 bytes per slot** (the fetch is `ldr x26, [x8, x27, lsl #3]`), not
`BALL_SIZE`. The original `snapshot()` walked 48 slots to find 16 balls and discarded the
extras only because they failed the validator, so the count was a side effect of the
filter. Fixed to step slot by slot, stop at the first pointer outside the heap, cap at 16.

`read_mem` returns `None` on a short read rather than raising -- a short read means the
address is unmapped, and a caller walking pointers needs that as a value. One dead slot
used to throw away an entire capture.

---

## 4. The physics chain

| function | file offset | role |
|---|---|---|
| `physics_step` | `0x3A94DD4` | entry gate on `x22+0` |
| ball fetch | `0x3A94F50` | `ldr x26, [x8, x27, lsl #3]` |
| `IntegrateBall` | `0x3A90FD8` | **SUPERSEDED — not the integrator on this build.** Real one: `engine+0x2C4856C`. See [`SIM-FUNCTION.md`](../SIM-FUNCTION.md) |
| `RunShotSingleStep` | `0x3A9583C` | one step, `w2 = 1` |
| `RunShotSingleStepZero` | `0x3A9579C` | one step, `w2 = 0` |

`w2` is **not** a mode bit. It becomes `w3` one instruction after the fetch
(`and w3, w21, #1`) and is passed to `IntegrateBall`, which keeps it in `w28`. It is a
per-ball flag.

Both wrappers do: resolve the shot object, check `+0x18`, **add a double at `+0x20`**, call
`step`, return. `+0x20` is a running double accumulator, not an angle.

**There is no driver loop.** An earlier claim that the physics is
`while (shot->active) { alpha += 1.0; step(); }` was a misreading: the address quoted was
an `fadd` inside a wrapper, in a gap Ghidra had not claimed.

Call tree (static, self-verified by `scan_live_chain.py`):

```
RunShotSingleStepZero  0x3A9579C
  └─ 0x3076504  ->  FUN_78883307F8
RunShotSingleStep     0x3A9583C
  └─ RunShotSingleStepCaller  0x39587F4    (no caller within the engine)
```

Zero absolute pointers to any of the four functions exist in the file, so these are
direct-branch-only targets -- no vtable or relocation indirection.

---

## 5. Prediction works end to end, with no gesture

`predict_open.py` holds the gate, captures the array, injects an impulse, reports the
outcome and restores every ball byte. Three consecutive runs, all 16 balls, restored
cleanly.

The velocity **is** a real input at `+0x30`. A snapshot of a moving ball shows it decaying
`320.15 -> 315.37 -> 314.42` while position grows -- a velocity under drag. Writing to a
genuinely resting ball does **not** land immediately, and six balls sit at an identical
`(0, -35.000)`, which is a sentinel rather than physics. That contradiction is unresolved;
see Retractions.

The reach relation is radial and monotonic below ~40 units: distance depends on |v|, not
direction (`vy=+-30` at `vx=0` both give 22.3). Past ~40 the cue reaches the rack and
collisions take over.

---

## 6. Writing: what persists and what does not

| field | writable? | evidence |
|---|---|---|
| `BALL_POS` | **yes** | held exactly 10 s at three interior points |
| `BALL_STATE` | **yes**, on object balls | held 30 s gate-up and 20 s after release |
| gate byte at `x22+0` | **yes** | held 6/6 samples at 460k writes/s |

The engine reasserts `BALL_STATE` on the **cue** -- not on every ball. That earlier
"the engine owns BALL_STATE" claim came from a selector that picked the cue by mistake,
using `b["id"] == slot` after slot-order-equals-id had already been disproven.

---

## 7. Tooling that works

| tool | why |
|---|---|
| `rdwatch` | hardware-breakpoint probe, prints registers per trap |
| `holdbyte.c` | in-process byte writer at 460k/s, SIGALRM-bounded |
| `shotwatch.c` | **device-side** watcher: 1.6M passes, catches a shot whole |
| `probesites.sh` | batches probe addresses in one device-side pass |
| `Gate` (in `predict_shot.py`) | context manager: holds the gate, restores on any failure |
| `scan_live_chain.py` | re-derives the call-tree claims from raw bytes, self-testing |

**Two costs that dominated the session, both fixed:**

- **adb polling cannot catch a shot.** 16 balls is 16 round trips per pass and a shot
  resolves in ~2 s, so the sampler is slower than the event. Two attempts failed this way
  and both read as "the shot never happened". `shotwatch.c` runs the loop on the device.
- **`pick_physics_tid` costs ~2 minutes** (probing ~280 threads). That delay twice let a
  real shot land before the watcher armed. `Gate` now accepts an explicit tid: startup
  dropped from 2 minutes to 3 seconds.

The `Gate` harness restores on any failure. Verified against three cases: an exception
mid-block, a wrong type passed to `write_mem`, and a holder killed mid-test.

---

## 8. Ghidra

Imported, rebased, cross-verified against host capstone byte-for-byte. The engine is four
mappings:

```
0x788deca000 .. 0x78921bc000   70,197,248 bytes
0x78921bc000 .. 0x78921bd000        4,096 bytes
0x78921bd000 .. 0x78921c6000       36,864 bytes
0x78d1803000 .. 0x78d1813000       65,536 bytes
```

**Auto-analysis wedges on the 70 MB blob.** It sat at exactly 19,801 functions all
session. Disable `Create Address Tables`, `Embedded Media` and
`Basic Constant Reference Analyzer`, seed known functions, then `reanalyze` -- completes
in milliseconds. The small mappings analyse in 0.3-5.3 s. Consequence: **every "0
callers" from a wedged database is a lower bound, not absence.**

---

## 9. Where the aim is NOT

> **Partly retracted.** The measurements below stand; the conclusion does not.
> [`AIM-RESEARCH.md`](../AIM-RESEARCH.md) §3: the cheats reach the aim by nudging a float32 in memory with
> `pwrite`, touching no engine code — which is compatible with the computation being
> *inside* the engine and merely not called on the paths these probes covered.

The gate byte `+0x18` has **171 readers** and exactly **one writer** in the entire
engine: `strb w8, [x0, #0x18]` at `0x3A93A40`, inside `FUN_7888D06720` -- which computes
exactly the aim formula we wanted (`velocity = power*(cos,sin)`, spin
`(dirX*P/R, -dirY*P/R)`) and gets **0 traps with a real shot fired and a control at 32**.

Three lines agree:

1. the only in-engine writer of the gate byte is dead code
2. neither `physics_step` nor `IntegrateBall` contains any trig or libm call, so the live
   chain consumes a pre-set velocity and never computes one
3. the three newly-analysed mappings contain two more `strb` at `+0x18`, and **both fire
   zero times** against a control at 48

**The aim computation is outside this engine image** -- most likely the Java/Kotlin layer
calling in through JNI. Not a slice we failed to dump.

---

## Retractions

Four conclusions were committed and then overturned by measurement. Recorded so they are
not repeated:

1. **"the gate cannot be written open."** Every attempt wrote `x22+8`, the timestep. The
   gate is `x22+0`, one byte.
2. **"the physics is `while (shot->active) { alpha += 1.0; step(); }`."** The quoted
   address was an `fadd` inside a wrapper, not a loop.
3. **"the engine owns BALL_STATE."** The selector picked the cue by mistake. Object balls
   hold `BALL_STATE` indefinitely.
4. **"BALL_VEL is an output, not an input."** A readback taken 150 ms after the write
   cannot distinguish "rejected" from "integrated". A snapshot shows the same field
   decaying smoothly under drag. This one is still genuinely open, not settled.

The shared error: inferring a field's meaning from a value written by us, or from a
readback too late to distinguish rejection from integration. The gate byte is the
counter-example that proves the method -- it worked because its value was observed in two
states that came from the engine, never from us.
