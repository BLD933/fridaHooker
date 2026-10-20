# Audit of the hooker toolkit — index

Date: 2026-10-20. Scope: the `hooker/` package (~9,000 lines) and the shot pipeline
(`predict_shot.py`, `sample_traj.py`, `aim_predict.py`, `fire_real.py`, `clear_table.py`,
`draw_paths.py`).

**This directory holds reports only. Nothing here has been fixed unless the commit log
says so.** The reports are split by slice; each slice was audited independently against the
bug classes this project has actually produced.

## The slices

| file | slice | lines |
|---|---|---|
| `transport.md` | `device.py`, `devexec.py`, `parse.py` | 1,034 |
| `memory.md` | `memory.py`, `types.py`, `capture.py`, `recorder.py` | 925 |
| `watch.md` | `watch.py`, `ptraceleave.py` | 1,690 |
| `resolve.md` | `resolver.py`, `symbol_resolve.py`, `symbols.py`, `modules.py`, `findpack.py` | 1,366 |
| `api.md` | `hook.py`, `call.py`, `method.py`, `gate.py`, `exit.py` | 1,469 |
| `pipeline.md` | the shot pipeline | ~2,900 |
| `misc.md` | `hunter.py`, `intercept.py`, `profile.py`, `regions.py`, `targets/eightballpool.py`, `devcheck.py`, `kpm.py` | 2,400 |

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

## Suite state at the time of the audit

```
python3 -m pytest tests/ -q      ->  418 passed in 7.93s
python3 test_aim_geometry.py      ->  aim geometry: ok
python3 test_kh.py                ->  Ran 15 tests ... OK
```

All three are device-free. Note the project's standing warning: a green signal from the
wrong suite has fooled this project three times, and `tests/` does **not** cover the shot
pipeline at all.
