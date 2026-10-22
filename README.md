# 8 Ball Pool — offline physics hook

Hooks the game's own physics via hardware breakpoints and predicts where the rack ends
up, with no gesture required.

## Run it

```sh
python3 predict_open.py 250 0      # vx vy: inject an impulse and report the outcome
python3 capture_shots.py            # sweep velocity, record the 16-ball outcome
```

`ADB_DEV` pins the device serial if more than one is attached.

`aim2d.py`, the velocity → distance map, is in [`archive/`](archive/) — the reach curve it
plotted is recorded in `docs/CONSOLIDATED.md` §5.

## Read this first

Start with **[`ASKING-WORKS.md`](docs/ASKING-WORKS.md)** — a chosen ball, at a chosen position,
was pocketed on demand by writing velocity and state through the gate. That is where the
project currently stands.

**`WHY-RESTORE-CRASHES.md`** explains why restoring the real balls is not a safe operation,
and why cloning is mandatory rather than optional.

**`CONTROL-STATE.md`** has the pinned chain — the gate, the ball array, the per-ball
integrator — with the trap route's closure by AppDome recorded honestly.

`docs/CONSOLIDATED.md` is the 2026-10-13 baseline: still accurate on the mechanism, the
struct and the chain, but **wrong on two points the newer docs correct** — it predates the
restore crash, and `AIM-RESEARCH.md` §3 refutes its §9 conclusion that the aim is
necessarily out-of-process.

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
and the engine integrates it.

**Restoring over a real ball is not safe, and this is measured, not feared.** Pocketing a
ball changes the engine's container: the struct at that address is no longer the ball it
was, the freed block is reused, and writing the previous occupant's 384 bytes over it
corrupts whatever now lives there. The engine then dereferences a heap string as a pointer
and the process dies on the physics thread. `predict_open.py` still restores and still works
on an intact rack — but any route that pockets a ball and then restores is unsound. See
[`WHY-RESTORE-CRASHES.md`](docs/WHY-RESTORE-CRASHES.md). The safe form is to run the shot on
copies, which is why cloning is mandatory rather than optional.

## Tooling

| tool | what it is |
|---|---|
| `predict_open.py` | the main event: hold gate, capture, inject, report, restore |
| `capture_shots.py` | capture real shot outcomes into `captures/`, as a fitted dataset |
| `predict_shot.py` | library + the `Gate` context manager |
| `src/holdbyte.c` | device-side byte writer, SIGALRM-bounded |
| `src/shotwatch.c` | device-side watcher — catches a shot in ~2 s |
| `scripts/probesites.sh` | batch probe addresses in one device pass |
| `src/rdwatch.c` | the hardware-breakpoint probe |
| `src/hookerd.c` | root daemon on `@hooker_sock`; `hooker/transport.py` speaks to it over `adb forward` |

## Two transports

`Device(transport_mode=...)` picks one, and `"auto"` (the default) tries the socket first.

| mode | how | measured on this phone |
|---|---|---|
| `"socket"` | persistent stream to `hookerd`, `pread64` in C on the device | **1.5 ms** per 64-byte read |
| `"adb"` | one `adb shell su -c 'sh -s'` per call | **192 ms** per read |

The daemon caches `/proc/<pid>/mem` descriptors and merges stderr into every `sh`
reply, because a command that failed used to return an empty string — indistinguishable
from one that ran and printed nothing. `"socket"` raises if the daemon cannot be
reached; `"auto"` falls back to adb, which is why a script still works without it.


## Layout

| dir | what is in it |
|---|---|
| *(repo root)* | the seven libraries and the four documented entry points |
| `bin/` | every built probe, `make`'s output; `deploy("rdwatch")` prefers `rdwatch_arm64` |
| `game/` | `clear_table`, `safety`, `play_game`, `fire_real` — the scripts that play the table |
| `ask/` | `ask_class`, `ask_context`, `ask_probe`, `ask_traj`, `ask_unknowns` — one-shot questions to the engine |
| `checks/` | `*_check.py`, `tool_check[1-4]`, `verify_*`, `test_*`, `symbols_diff` — controls that can fail |
| `probes/` | the remaining investigation scripts, one experiment each |
| `src/` | every C source, including the KPMs |
| `scripts/` | the shell drivers; `devenv.sh` is sourced by 19 of them |
| `docs/` | the finding documents, `README-hooker.md` first |
| `hooker/` | the Python device library imported by the drivers |
| `archive/` | disproved one-off experiments, kept because the reasoning was wrong |
| `tests/` | pytest |

**The root holds what is imported or documented; everything else moved.** Only 7 of the 127
root modules were ever imported by another one — `predict_shot` (by 62), `sample_traj`,
`sel_resolve`, `aim_predict`, `turn`, `fit_screen`, `capture_real` — so those stay where
the import finds them. `predict_open.py`, `capture_shots.py`, `wait_and_predict.py` and
`reregister.py` stay because the docs and the commands above name them by bare filename.

Every moved script carries the same two lines:

```python
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root
SELF = os.path.dirname(os.path.abspath(__file__))                    # this script's own dir
sys.path.insert(0, HERE)
```

`HERE` is the repo root rather than the script's own directory on purpose: it is what
`sys.path` needs *and* what locating the built probes needs (`os.path.join(HERE, "bin", "pt_spin")`).
`SELF` exists for the few scripts that run a sibling by path, such as `game/play_game.py`
calling `game/fire_real.py`.

Every built probe lives in `bin/`, from `make` (which compiles `src/*.c` via `VPATH`).
`deploy("rdwatch")` resolves to `bin/rdwatch_arm64` when that exists, because a bare
`bin/rdwatch` may be an older hand-copy — seven were when this was written.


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

`src/rdwatch.c` / `src/rdsample.c` / `src/rdbt.c` all set `sample_period = 1`, `PERF_SAMPLE_IP`, and
a 9-page mapping, so they do not hit 1, 2 or 4. `kh/` resolves the tid itself.

The full list, with the `perf_event_mmap_page` field offsets, is in
[`README-kh.md`](README-kh.md) under "Gotchas". **Read it before concluding that
breakpoints do not work on this device** — that conclusion was reached once, from a
control that never executed, and the document asserting it has been replaced by
[`docs/HW-BREAKPOINTS-RETRACTED.md`](docs/HW-BREAKPOINTS-RETRACTED.md).

## Not working

**We can ask the engine a question, but we cannot search.** A chosen ball, at a chosen
position, pockets on demand — write velocity at `+0x30` plus `state=2` at `+0xA4`, hold the
gate, read `state=4`. See [`ASKING-WORKS.md`](docs/ASKING-WORKS.md).

What is closed is *repeating* it cheaply. Every route that writes the real ball structs and
restores them is unsound (above), so a search has to run on **copies** — and the two
placements tried both died, because the copies sat in memory the game's allocator
reclaimed. The safe placement is memory the game itself allocates, and reaching it needs
code execution in the process.

**That is no longer believed to be blocked.** `SURVIVES-TRACING.md` measures a ptrace
attach to the physics thread (`MCRenderer`) surviving — attach, run, hold stopped, detach,
game alive afterwards — with no `.text` write anywhere in it. The earlier claim that this
"requires writing `.text`" was wrong and is retracted there and in
[`WHY-RESTORE-CRASHES.md`](docs/WHY-RESTORE-CRASHES.md). What the next step needs is a
`NativeFunction`-shaped register call, not a VM.

Two things to know before trying it. The **main thread is watched**: freezing it alone for
~3.5s kills the game, no ptrace involved — so instrument the physics thread, never the UI
thread. And the attach is still visible as `TracerPid`, which this build did not act on but
which AWAKE records as one of Appdome's anti-debug signals.

One lead is still open. [`AIM-RESEARCH.md`](docs/AIM-RESEARCH.md) finds the existing cheats nudge
a plain float32 (`2.475`, the aim line length) via `pwrite` — the same `/proc/pid/mem` route
the gate uses, which survives. That suggests the aim is reachable without any trap, and
refutes `docs/CONSOLIDATED.md` §9's conclusion that the computation must be out-of-process.
The proposed first step is a read-only scan for that float, which either lands or refutes
the approach.
