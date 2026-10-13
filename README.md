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

## Not working

We cannot aim a shot. The angle and power are computed in code that is not part of this
engine image — the only in-engine writer of the physics gate byte is provably dead code,
and neither `physics_step` nor `IntegrateBall` contains any trig. Details and the remaining
lead are in `docs/CONSOLIDATED.md` §9.
