# 8 Ball Pool — offline physics hook

Hooks the game's own physics via hardware breakpoints and predicts where the rack ends
up, with no gesture required.

## Run it

```sh
python3 predict_open.py 250 0      # vx vy: inject an impulse and report the outcome
python3 aim2d.py                   # sweep velocity -> distance, 2D map
```

`ADB_DEV` pins the device serial if more than one is attached.

## Read this first

**[`docs/CONSOLIDATED.md`](docs/CONSOLIDATED.md)** — everything measured and confirmed,
plus the four claims that were retracted and why. Start here; it supersedes the other
docs.

`docs/CALLING-GAME-PHYSICS.md` — full disassembly and the long measurement history.
`docs/GHIDRA-SETUP.md` — why Ghidra's analysis wedged, and the fix.

## How it works

`perf_event_open` with a hardware breakpoint programs the arm64 debug registers: nothing
is written to the game's `.text` and no signal reaches its userspace. A BRK in code gets
the process SIGKILLed by AppDome, so that route is closed.

The physics body is skipped by one byte — `ldrb w8, [x22]; cbz w8` — so holding that byte
high makes the game simulate an idle table. `holdbyte` rewrites it at ~460k writes/s from
the device, which outruns the engine's ~700 Hz.

With the gate open, the ball array is read out of `/proc/<pid>/mem`, an impulse is written,
and the engine integrates it. Every ball byte is restored afterwards.

## Tooling

| tool | what it is |
|---|---|
| `predict_open.py` | the main event: hold gate, capture, inject, report, restore |
| `aim2d.py` | velocity → distance map |
| `predict_shot.py` | library + the `Gate` context manager |
| `holdbyte.c` | device-side byte writer, SIGALRM-bounded |
| `shotwatch.c` | device-side watcher — catches a shot in ~2 s |
| `probesites.sh` | batch probe addresses in one device pass |
| `rdwatch.c` | the hardware-breakpoint probe |

## Two rules that matter

**Never run two probes on one tid.** They contend for the debug registers and both report
nonsense. This produced two confidently wrong answers.

**A silent control invalidates a run.** If the control does not fire, the result is not
evidence of absence.

## If a probe reports zero hits

`data_head` staying at 0 is a property of the **mmap ring**, not of breakpoints — the
breakpoint fires, the kernel just has nowhere to put the record. Five causes, all of which
present as the same silent zero:

1. **`sample_period = 0`.** Counting-only; no record is ever written. Must be ≥ 1.
2. **`sample_type` with no `PERF_SAMPLE_IP`.** Nothing to record, so nothing is written.
3. **A pid that is really a tgid.** The `pid` field wants a **tid**. A tgid is accepted
   and records nothing, silently.
4. **An mmap too small to hold the ring.** `data_offset` is an offset *into* the mapping,
   so mapping only the metadata page leaves the ring outside it and `data_head` reads 0
   forever. Needs metadata + data pages in one mapping.
5. **A uid-0 target.** The kernel declines to schedule it. Test harnesses must run as an
   ordinary user.

`rdwatch.c` / `rdsample.c` / `rdbt.c` all set `sample_period = 1`, `PERF_SAMPLE_IP`, and
a 9-page mapping, so they do not hit 1, 2 or 4. `kh/` resolves the tid itself.

The full list, with the `perf_event_mmap_page` field offsets, is in
[`README-kh.md`](README-kh.md) under "Gotchas". **Read it before concluding that
breakpoints do not work on this device** — that conclusion was reached once, from a
control that never executed, and the document asserting it has been replaced by
[`docs/HW-BREAKPOINTS-RETRACTED.md`](docs/HW-BREAKPOINTS-RETRACTED.md).

## Not working

We cannot aim a shot. The angle and power are computed in code that is not part of this
engine image — the only in-engine writer of the physics gate byte is provably dead code,
and neither `physics_step` nor `IntegrateBall` contains any trig. Details and the remaining
lead are in `docs/CONSOLIDATED.md` §9.
