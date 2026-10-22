# Tracing this game: the main thread is watched, the physics thread is not

Date: 2026-10-18. Device SM-A037G. `com.miniclip.eightballpool`, Appdome-protected,
`libloader.so` (analyzed independently — see "Prior art" below).

## The result

**A ptrace attach to the physics thread (`MCRenderer`) survives. A ptrace attach to the
main thread kills the process.**

Measured, same binary, same parameters, minutes apart:

```
MCRenderer (tid 30781)   attach ok, ran 8s, held stopped 4s, detach ok
                         RESULT: SURVIVED
                         pid 30517 still alive 10s later, same pid, no crash, no restart

main thread (pid 30517)  attach ok, ran 8s, held stopped 4s
                         t+1s..8s  stop sig=11 forwarded (see below)
                         t+1s (phase B)  PTRACE_EVENT_EXIT -> exited normally rc=0
                         RESULT: DIED
                         pid gone
```

That is the A/B that matters, and it is the whole finding: **the route is not closed, it
is thread-scoped.** `WHY-RESTORE-CRASHES.md` concluded code execution "requires writing
`.text`, which AppDome kills". That conclusion is wrong twice over — no `.text` write is
needed, and the tracer is tolerated on the thread the physics actually runs on.

## What the death actually is: a main-thread watchdog, not a tracer check

Established before any ptrace was involved, using `SIGSTOP`/`SIGCONT` and nothing else:

| what was frozen | duration | outcome |
|---|---|---|
| entire process (`SIGSTOP` to pid) | 3s | survived |
| entire process (`SIGSTOP` to pid) | 4s | **died** |
| main thread only, 152 others running | 8s | **died** |
| one non-main thread, everything else running | 8s | survived |
| nothing (control) | 18s | survived |

So the trigger is **the main/UI thread being frozen past ~3.5s**, with the rest of the
process still running. No ptrace, no signal to the process as a whole, no `.text` write.

This is the signature of an in-process liveness check — an Android `Handler`/watchdog that
asserts the main looper keeps turning, or a Java-side `Debug.threadCpuTimeNanos`-style
timer (OWASP MASTG-KNOW-0028 documents both). It is *not* an anti-tamper looking for a
tracer: a full-process stop freezes the watchdog too, which is why a 3s whole-process stop
survives and an 8s main-thread-only stop does not.

Consequence: **any instrumentation that parks or starves the main thread for more than
~3.5s will kill this game, and will look exactly like an anti-tamper hit.** That is a trap
waiting for the next person, so it is recorded here.

## The probe bug that hid this for a round

The first run against the main thread showed a `sig=11` stop **every second** and then a
clean exit rc=0. That is not what a watchdog kill looks like, so it was investigated as a
probe artifact — correctly. `watch()` was resuming signal-stops with
`PTRACE_CONT(pid, NULL, NULL)`, which passes **signal 0 and discards the pending signal**:
the tracee never saw its own SIGSEGV, so its handler never ran, and an ordinary fault
became a once-per-second storm.

Fixed to re-deliver, except for group-stops (`SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU`),
which must not be re-delivered or the tracee wedges. A tracer that eats signals is not a
neutral observer — it is exactly what anti-debug code looks for.

**But the SIGSEGVs persisted after the fix**, and only on the main thread. So they are the
game's own faults, not the probe's — plausibly the main thread's normal signal traffic
during a loaded frame, or Appdome's own self-integrity checks running on the main thread.
Either way they are forwarded now, and the game still dies on hold.

## What this opens

`NativeFunction`-shaped calls on the physics thread are viable. The primitive is the one
`PtraceLeave` already proves, aimed at `MCRenderer` instead of a single-threaded test
target:

```
SETREGSET(NT_PRSTATUS)   x0..x7 = args, x30 = park gadget, PC = the function
CONT                     the real function runs, in-process, real context
INTERRUPT + GETREGSET    x0 is the return value
restore, CONT
```

No allocation, no `mprotect`, no `.text` write.

The park gadget (the branch-to-self that x30 points at, so the thread spins somewhere known
instead of returning into the caller) must exist in the **target's** address space. Four
genuine, 4-byte-aligned `b .` gadgets exist in the engine's own executable segment, verified
by disassembly of `/home/bld/engproj/eng_live.bin`:

```
engine+0x31374     engine+0x2560E48     engine+0x26A9954     engine+0x26AA2A4
```

An earlier version of this document named `engine+0x2d1`. That is **wrong** — `0x2d1 % 4 ==
1`, so it is a byte-pattern coincidence in the dump, not an instruction, and jumping there
would fault. The scan that found it searched for the `b .` word without checking alignment;
the four above were re-derived with alignment and a disassembly check.

Using the tracer's own `trampoline()` instead — which is what `onleave2.c` does — presumes
the tracer and the tracee share a load address. Both are PIE and this is **not yet
established** for a tracer attaching to the game rather than to `pt_spin`. Prefer one of the
four in-target gadgets; they need no such presumption.

Candidates worth calling, all read out of the verified live dump:
`FUN_03b941d0` (per-ball integrator, `engine+0x3A941D0`), `FUN_03b93d98` (swept-AABB
"does this path reach this box" — the pocket question as a callable), `FUN_03b9583c`
(the shot step).

## Prior art (external, and it agrees)

- **NgIokWeng, "Appdome 分析"** (2026-04-17) — reverse-engineers **this exact app**
  (56.19.0, `com.miniclip.eightballpool`) and this exact protector. Confirms: detection
  lives in `libloader.so`; detection runs in `pthread_func` worker threads selected by
  `mb_get_target_func()`; the injection check reads `/proc/<pid>/maps`, keeps **executable
  mappings that have a pathname**, mmaps the on-disk file and **byte-compares** — i.e. code
  integrity, which a pure `/proc/pid/mem` data write does not violate. That is consistent
  with this project's finding that `holdbyte`-style writes have never triggered it.
- **AWAKE wiki, "Appdome"** — "Anti-Debugging: Monitors for debugger attachment via
  **TracerPid** checks, ptrace status, JDWP connection detection, and native debugger
  signatures."

A TracerPid check would fire on the physics-thread attach too — `TracerPid` is per-process
in `/proc/<pid>/status`, not per-thread. **It did not fire.** So on this build either that
protection is not enabled, or it is checked on a path the physics-thread attach does not
disturb. Both are worth knowing; neither is yet distinguished.

## Not yet established

- Whether a **write** (not just a read) through `SETREGSET` is tolerated long-term. This
  probe never modified a register, never armed a breakpoint, and never called anything.
  The next step does all three.
- Whether the main-thread watchdog also catches a *long* hold on the physics thread. 4s was
  tolerated; the physics thread is not the watched one, so it should scale, but it is
  unmeasured.
- Whether Appdome's `.text` integrity check (the maps + byte-compare chain above) fires on
  an mmap'd scratch page written through `/proc/pid/mem`. It should not — that mapping has
  no pathname, so it is filtered out by the check's own filter — but that is an argument,
  not a measurement.

## Files

| file | what it is |
|---|---|
| `pt_tolerate.c` | the probe: seize, read registers, run, hold, detach. Reports the stage that failed |
| `tolerance_check.sh` | host harness; pushes and runs both control cases in one device shell |
| `tolerance_device.sh` | the on-device half — one shell, because a target started over adb is reaped when the session ends |
