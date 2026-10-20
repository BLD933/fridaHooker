# Audit of the hooker toolkit — index

Date: 2026-10-20. Scope: the `hooker/` package (~9,000 lines) and the shot pipeline
(`predict_shot.py`, `sample_traj.py`, `aim_predict.py`, `fire_real.py`, `clear_table.py`,
`draw_paths.py`).

**This directory holds reports only.** A finding is marked FIXED in a report when a commit
fixed it, and the commit is named. Everything else is a defect that is still there.

## The reports

| file | slice | lines |
|---|---|---|
| `harness.md` | the shot pipeline and the transport layer | 12 findings |
| `gate.md` | `hooker/` — the gate, the API, the memory layer, the resolution layer | 15 findings |

Seven slice auditors were launched in parallel (transport, memory, watch, resolve, api,
pipeline, misc) and had not produced their reports at the time of writing; the two files
above are the manual pass. When the slice reports arrive they go here alongside these.

## The count

| | count |
|---|---|
| fixed | 10 |
| open | 15 |
| wrong-answer bugs found and fixed | 4 |
| of which produced a wrong answer on a live table | 3 (the ghost-ball rejection, the cue not blocking, the stale read) |

## What the auditors were told to hunt for

These are the failure modes this project has actually shipped, not a generic checklist:

1. **An empty result treated as a fact.** The device transport drops the `su` shell
   intermittently and returns empty stdout; a probe killed by `timeout` loses a
   block-buffered stdout buffer. Both look like a negative answer.
2. **Zero traps read as "the code never runs."** The most expensive bug in the project's
   history: a leaked probe drained the breakpoint pool, the arming failed, and `traps=0`
   was parsed as a fact about the code.
3. **The base-address trap.** A stored symbol attached to the wrong base produced a
   plausible-looking but wrong function.
4. **Stale cached state** across a relaunch.
5. **A restore that leaves the device mutated** on an exception or signal path.
6. **A verify that verifies nothing.**
7. **Silent truncation** — a fixed buffer on the device, a chunked write that drops the tail.
8. **Keyed by the wrong thing** — a rack keyed by a ball id that repeats.

## The two findings that matter most

Both are in `gate.md`, and both are still open:

* **`Gate.__enter__` raises without releasing the gate.** Python does not call `__exit__`
  when `__enter__` raises, so the holder keeps rewriting the game's memory for the rest of
  its 600-second alarm and the original byte is never restored. The raise fires exactly
  when the gate failed to stick — which is when the cleanup matters most.

* **A failed whole-rack restore is invisible.** `Memory.restore()` swallows every write
  exception and returns a count that `eightballpool.__exit__` throws away, inside another
  `except Exception: pass`. A ball left holding the experiment's values is unreported —
  and a *failed* restore is what left a stale ball struct in place when the game crashed
  on 2026-10-18. `verify_restored()` already exists and is not called.

## Suite state at the time of the audit

```
python3 -m pytest tests/ -q      ->  418 passed
python3 test_aim_geometry.py      ->  aim geometry: ok
python3 test_kh.py                ->  Ran 15 tests ... OK
```

All three are device-free. Note the project's standing warning: a green signal from the
wrong suite has fooled this project three times, and `tests/` does **not** cover the shot
pipeline at all — `test_aim_geometry.py` is a separate script, so `pytest tests/` does not
run it.

