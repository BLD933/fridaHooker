# Audit of the hooker toolkit — index

Date: 2026-10-20. Scope: the `hooker/` package (~9,000 lines) and the shot pipeline
(`predict_shot.py`, `sample_traj.py`, `aim_predict.py`, `fire_real.py`, `clear_table.py`,
`draw_paths.py`).

**This directory holds reports only.** A finding is marked FIXED in a report when a commit
fixed it, and the commit is named. Everything else is a defect that is still there.

## The reports

| file | slice | findings |
|---|---|---|
| `harness.md` | the shot pipeline and the transport layer | 14 |
| `gate.md` | `hooker/` — the gate, the API, the memory layer, the resolution layer | 15 |
| `layers.md` | the trap layer, the call layer, the profiler, the kernel module | 9 |
| `chase.md` | `hooker/watch.py` — the chase and exit parsers | 6 |
| `memory.md` | `memory.py`, `types.py`, `capture.py`, `recorder.py` | 6 |
| `misc.md` | `hunter.py`, `kpm.py`, `devcheck.py`, `regions.py`, `profile.py` | 6 |
| `resolve.md` | the resolution layer and the public API | 6 |

**62 findings.** Ten were fixed in this session (each with the commit named in the
report). The rest are open.

Seven slice auditors were launched in parallel to cover these slices and ran for over an
hour without writing a file — their reasoning was recovered from their transcripts and
folded into the reports above, and the audits that had not started were done by hand.
`undef_globals.py` is a scope-aware undefined-name checker written for this audit; it
found **one** true positive in the whole tree (`predict_shot.PHYS_TID`).

## The count

| | count |
|---|---|
| findings | 62 |
| fixed | 10 |
| open | 52 |
| confirmed wrong answers | 13 |
| hard breaks (a public entry point that cannot work) | 3 |
| findings that produced a wrong answer on a live table | 3 |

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

## The findings that matter most

**Three hard breaks** — a public entry point that cannot work at all:

* `hunter.py:208` calls `self._cluster(...)`, but `_cluster` is a **module-level
  function**. `hunt()` raises `AttributeError` after burning the full profiling window.
  It is reached from `eightballpool.hunt_engine()`. The test suite tests `_cluster`
  directly, so the function is covered and the call is not.
* `exit.py:213` calls `regions.is_mapped(ret)`, and `RegionMap` has no `is_mapped`.
* `SymbolTable.load` reads `doc.get("sites")`; `symbols.json` writes `"_sites"`. The one
  site the file carries is silently dropped, and a frame landing there resolves to the
  enclosing function instead — the exact wrong-function-name failure the site existed to
  prevent.

**Confirmed wrong answers**, each reproduced offline in its report:

* `_parse_chase` parses a **decimal** value as hex, because it tests the *offset's* `0x`
  prefix — and the offset is printed with `%#llx`, so the prefix is always there.
  `ball_index` at `+0xA8` reads 0..15, so indexes 10..15 come back as 16..21: **six of
  sixteen balls report the wrong index.**
* `_parse_chase` raises `TypeError` on any `via` line (`cur` is a tuple, `cur[1] = ...`).
* `_parse_exit` cannot see a return value of **zero** — `%#lx` prints `"0"`, not `"0x0"`
  — so a function returning 0 is reported as "the device reported no exit sample".
* `_ball_validator` accepts a **NaN** halfwidth (`abs(nan - 136.0) > 0.05` is False) and
  **rejects state 2**, which is what a ball *in flight* reads.
* `kpm._val` formats a negative int as `'-0x1'`, and the module's parser breaks on the
  `'-'` and returns **0** — so `write_ret(addr, -1)` silently writes 0 and answers OK.

**The one that would have panicked the phone** (`layers.md`, finding 0): the forbidden
`MDSCR_EL1` / `DBGBCR<n>_EL1` / `DBGBVR<n>_EL1` writes are still in `kfrida.c`, and
`kf_mdscr_enable_all()` is still on the arming path. The shot pipeline does not use the
KPM, and the prohibition is recorded in four sibling files — but **not in the file that
contains the code**, and the memory file pins it to line numbers that have moved.

## Suite state at the time of the audit

```
python3 -m pytest tests/ -q      ->  418 passed
python3 test_aim_geometry.py      ->  aim geometry: ok
python3 test_kh.py                ->  Ran 15 tests ... OK
python3 test_sh_retry.py          ->  sh() retry semantics: ok
python3 audit/undef_globals.py    ->  1 undefined global
```

All device-free. Note the project's standing warning: a green signal from the wrong suite
has fooled this project three times, and `tests/` does **not** cover the shot pipeline at
all — `test_aim_geometry.py` is a separate script, so `pytest tests/` does not run it.

