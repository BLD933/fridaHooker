# Control of the simulate function — where it actually stands

Date: 2026-10-17. Engine base is per-launch (`Device.engine_base`); offsets are stable.

## The chain, all pinned and measured on live builds

| | offset | evidence |
|---|---|---|
| gate struct | `x22` (per launch, e.g. `0x7bea09a6c8`) | read at `physics_step+0x40`; `byte[+0]` is the gate, `f64[+8]` the timestep |
| the switch | `[x22+0]` | `0` → fetch **0 traps**; held to `1` → fetch **48** |
| ball array | `x8` at the fetch (per launch) | 16 pointers, **16 validate** `halfwidth == 136.0` |
| ball fetch | `engine+0x3A94F50` | `ldr x26, [x8, x27, lsl #3]` |
| **per-ball integrator** | **`engine+0x2C4856C`** | 144 traps, reproduced on 3 separate launches; `x0` at its entry is a validated ball |

The integrator's address is read from the engine's own dispatch — the fetch ends in
`mov x8, x0; mov x0, x26; mov x1, x24; blr x8`, so `x8` at the `blr` *is* the address.
`IntegrateBall(ball*, ctx*)`, arg 0 self-validating via `hooker.types.BALL`.

## What control requires, and why the memory route is closed

Writing velocity to a ball's `+0x30` from outside is **rejected**: wrote `(220,0)`, read
back `(0,0)`, reproduced across three launches. The engine reasserts the field before the
next integrate. `predict_open.py` works because `holdbyte` hammers the gate at 460k
writes/s and wins that race — not because the write survives.

So control means writing the **register**: `Kpm.write(addr, reg, val)` sets `x0` at the
integrator's entry, which is where the engine reads the ball and cannot overwrite it first.

## The KPM route works

```
kpm.status()    -> kFrida v2.8.6 (Online)
kpm.attach(pid) -> OK: attached to TGID 14157
kpm.arm(pid, hex(engine+0x2C4856C), 4) -> OK: armed hw breakpoint at 0x7be1ec656c
kpm.write(addr, 0, ball) -> OK: x0 = 0x7bec82e808
```

And the write is real, not decorative — the mask proves it:

```
before write:  HW 0: 0x7be1ec656c hits=336   wmask=0x0
after  write:  HW 0: 0x7be1ec656c hits=1008  wmask=0x1
```

Earlier, writing `x0 = 0` **killed the process**; writing a valid ball pointer did not. The
engine dereferences what we put there, so the register write reaches it.

## Two package bugs found and fixed while doing this

Both are the same failure: the API answers confidently about something it never reached.

1. **`is_tgid` called every thread of a multi-threaded process a tgid** — it counted
   `/proc/<tid>/task` entries, which lists the whole group. So it refused exactly the values
   that work, and every `Hook` call raised. Fixed against `Tgid:` in
   `/proc/<pid>/status`. Device-verified; 405 tests.

2. **`Kpm` never delivered the superkey** — it was passed as a `VAR=value` command prefix,
   which does not reach the child on this shell:
   `KFRIDA_SUPERKEY=X sh -c 'echo [$KFRIDA_SUPERKEY]'` → `[]`. So the CLI ran keyless and
   every supercall returned errno=2, which the device annotates *"Ensure KernelPatch is
   active with superkey"* — sending you at the key and the module, both of which were fine.
   Fixed with `export`. Reverting it fails 3 tests; 408 pass.

## Not yet demonstrated: an integrate that runs on OUR ball

With the gate held, the hook armed, `x0` written to a clone carrying `vel=(220,0)`, and
the game alive throughout (`pid: 14157`), the clone's position did not change:
`(-63.500, 0.000) → (-63.500, 0.000)`, velocity still `(220, 0)`.

Two things mean that run does not yet establish anything, and both must be fixed before the
next one:

* **The control did not move either.** The real cue also read 0.0000 with `x0` set to
  itself. If the integrate advances nothing, a clone that stays put says nothing about `x0`.
* **The process then died**, so the reported `16 differ` restore is an artefact: the writes
  went to a dead pid and the readback of a dead process reads zeros. It is not evidence
  that a restore is broken, and it must not be reported as one.

## A measurement that was wrong, and why

The run that reported `restore: 0/16 clean, 16 differ` was reporting an artefact. The process
had already died, the writes went to a dead pid, and reading back a dead process reads
zeros. The restore logic was correct; the *reporting* of it was not, because it compared
against a process that no longer existed. A restore check now asserts liveness first.

## The arm is NOT what kills it -- the probe is

A later run concluded "the arm alone kills the process". **That conclusion was wrong**, and
the harness is why. Every sample called `Device.probe()` on the analytics control, which
arms a *software* perf breakpoint on the same thread that already had the KPM's *hardware*
breakpoint armed at the integrator. `Device.probe`'s own docstring records exactly this:

> Two perf events on one thread contend for the arm64 debug registers and both report
> nonsense. That has produced two confidently wrong answers, so there is no concurrent path
> here.

`docs/CONSOLIDATED.md` lists the same thing as one of its two rules that matter. The run
died at t+15s -- after the third probe, not before it. It measured its own interference,
and the arm was fine for the first two samples (11,280 then 26,160 hits, game alive).

So: **a KPM hardware breakpoint at the integrator is survivable and can be observed, but
only while nothing else is armed on that thread.** Hit counts and liveness come from the
KPM's own `list_hw`, which costs nothing on the target. Probing it at the same time is what
breaks it.

## The rule, restated for the trap-write route

`hook_func <pid> <addr> 4` arms with `nargs=4`, so the module applies the `x0` write to
**every** call. The engine calls the integrator once per ball in array order, so every one
of those 16 calls receives the same pointer, and the game iterates one object 16 times.
That is a plausible route to the crash, and it is testable: arm with the write **off**, set
`x0` only around a single call, or arm `nargs=1` and confirm the game survives a full
session of hits before writing anything.

The next run should establish, in order:
1. gate held, hook armed, **no** register write — the cue must still behave, proving the arm
   alone is survivable
2. only then, one `write_reg`, with the control run beside it
3. restore with the arm disarmed and verified, asserting the process is alive first