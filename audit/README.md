# Audit of the hooker toolkit — index

Date: 2026-10-20. Scope: the `hooker/` package (~9,000 lines) and the shot pipeline
(`predict_shot.py`, `sample_traj.py`, `aim_predict.py`, `game/fire_real.py`, `game/clear_table.py`,
`probes/draw_paths.py`).

**This directory holds reports only.** A finding is marked FIXED in a report when a commit
fixed it, and the commit is named. Everything else is a defect that is still there.

## The reports

| file | slice | findings |
|---|---|---|
| `harness.md` | the shot pipeline and the transport layer | 14 |
| `gate.md` | `hooker/` — the gate, the API, the memory layer, the resolution layer | 15 |
| `layers.md` | the trap layer, the call layer, the profiler, the kernel module | 9 |
| `chase.md` | `hooker/watch.py` — the chase and exit parsers | 9 |
| `memory.md` | `memory.py`, `types.py`, `capture.py`, `recorder.py` | 6 |
| `misc.md` | `hunter.py`, `kpm.py`, `devcheck.py`, `regions.py`, `profile.py` | 6 |
| `resolve.md` | the resolution layer and the public API | 6 |

**65 findings.** Thirty-eight were fixed (each with the commit named in the report). The
rest are open.

The fixes are **verified, not asserted**:

| what | how | script |
|---|---|---|
| the forbidden MSR reads and writes | the COMPILED MODULE is disassembled, and the check matches the instruction **encoding** rather than capstone's spelling -- a text match once passed on a build holding fourteen forbidden instructions | `audit/verify_msr.py` |
| the chase and exit parsers | the device's own printf formats are lifted out of `rdbt.c` and `rdmulti.c`, COMPILED and RUN, and the resulting bytes are parsed -- and then each of the EIGHT original bugs is put back into a copy of the real source and the same check is required to FAIL on it | `audit/verify_parsers.py` |
| the shot pipeline's device resolution | the serial is resolved the way `hooker.Device` resolves it, and the dead TCP serial is gone | `tests/` |

The parser verifier exists because the four original parser bugs were each found by a
test that fed the parser a **hand-written string** -- a guess about what the device
prints, written by the same mind from the same source, which can encode the very bug it
is meant to catch. The verifier takes nothing on trust: the format strings come from the
device's source, the C compiler enforces the varargs types (`-Werror=format`, so a wrong
literal type is a build failure), and the negative controls prove the check still bites.

Seven slice auditors were launched in parallel to cover these slices and ran for over an
hour without writing a file — their reasoning was recovered from their transcripts and
folded into the reports above, and the audits that had not started were done by hand.
`undef_globals.py` is a scope-aware undefined-name checker written for this audit; it
found **one** true positive in the whole tree (`predict_shot.PHYS_TID`).

## The count

| | count |
|---|---|
| findings | 65 |
| fixed | 38 |
| open | 27 |
| confirmed wrong answers | 15 |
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

**Three hard breaks** — a public entry point that cannot work at all. **All three are
fixed in `4ca7254`:**

* `hunter.py:208` calls `self._cluster(...)`, but `_cluster` is a **module-level
  function**. `hunt()` raises `AttributeError` after burning the full profiling window.
  It is reached from `eightballpool.hunt_engine()`. The test suite tests `_cluster`
  directly, so the function is covered and the call is not. → **FIXED**: `hunt()` calls
  the module-level `_cluster(...)`.
* `exit.py:213` calls `regions.is_mapped(ret)`, and `RegionMap` has no `is_mapped`. →
  **FIXED**: `regions.region(ret) is None`.
* `SymbolTable.load` reads `doc.get("sites")`; `symbols.json` writes `"_sites"`. The one
  site the file carries is silently dropped, and a frame landing there resolves to the
  enclosing function instead — the exact wrong-function-name failure the site existed to
  prevent. → **FIXED**: `load` reads `_sites` and skips the `_comment` key.

**Confirmed wrong answers**, each reproduced offline in its report:

* `_parse_chase` parses a **decimal** value as hex, because it tests the *offset's* `0x`
  prefix — and the offset is printed with `%#llx`, so the prefix is always there.
  `ball_index` at `+0xA8` reads 0..15, so indexes 10..15 come back as 16..21: **six of
  sixteen balls report the wrong index.**
* `_parse_chase` raises `TypeError` on any `via` line (`cur` is a tuple, `cur[1] = ...`).
* `_parse_chase` **drops every field of a via chain**: the device prints that level with
  **no type token** (`"      +0x0 0x1234"` — offset and the raw bytes), and the one
  pattern required one. The whole `@via=` machinery produced nothing, and looked like it
  had worked. **Confirmed on the device.**
* `rdbt.c` read a chased field at **different widths at the two levels** of a chase, so
  a `u8` followed through a pointer came back as four bytes: `0xc8` read as
  `0xccbbaac8`. **Measured on the device, old binary against new.**
* `_parse_exit` cannot see a return value of **zero** — `%#lx` prints `"0"`, not `"0x0"`
  — so a function returning 0 is reported as "the device reported no exit sample".
* `_ball_validator` accepts a **NaN** halfwidth (`abs(nan - 136.0) > 0.05` is False) and
  **rejects state 2**, which is what a ball *in flight* reads.
* `kpm._val` formats a negative int as `'-0x1'`, and the module's parser breaks on the
  `'-'` and returns **0** — so `write_ret(addr, -1)` silently writes 0 and answers OK.

**The one that would have panicked the phone** (`layers.md`, finding 0): the forbidden
`MDSCR_EL1` / `DBGBCR<n>_EL1` / `DBGBVR<n>_EL1` writes were still in `kfrida.c`, and
`kf_mdscr_enable_all()` was still on the arming path. The shot pipeline does not use the
KPM, and the prohibition is recorded in four sibling files — but **not in the file that
contains the code**, and the memory file pins it to line numbers that have moved.
→ **FIXED in `16ed604`**: all four readers are behind `KF_ALLOW_MDSCR_PROGRAMMING`,
which defaults to **0**, and `audit/verify_msr.py` proves the prohibition holds in the
**machine code** of the linked module — by the instruction encoding, because the first
version of that check used capstone's spelling and passed on a build holding fourteen
forbidden instructions.

## Suite state at the time of the audit

```
python3 -m pytest tests/ -q      ->  421 passed
python3 checks/test_aim_geometry.py      ->  aim geometry: ok
python3 checks/test_kh.py                ->  Ran 15 tests ... OK
python3 checks/test_sh_retry.py          ->  sh() retry semantics: ok
python3 audit/undef_globals.py    ->  1 undefined global
python3 audit/verify_msr.py       ->  OK: no MRS/MSR to MDSCR_EL1, DBGBCR*_EL1, DBGBVR*_EL1
python3 audit/verify_parsers.py   ->  62 passed, 0 failed (54 checks + 8 negative controls)
```

`verify_msr.py` was run against BOTH builds: the default one (0 forbidden instructions
in the linked module) and the opt-in one built with
`-DKF_ALLOW_MDSCR_PROGRAMMING=1` (38 forbidden instructions, caught). A check that
passes on the safe build and fails on the unsafe one is a check that works.

**The last two findings were verified ON THE DEVICE**, because no offline check could
reach them: the second level of a chase was unreachable from every fixture that existed.
`checks/via_check.py` runs the live probe against `btvia` — a fixture built for it — and the
same script FAILS against the old device binary and passes against the new one. That is
the same discipline the offline verifier uses, applied to the device.

Note the project's standing warning: a green signal from the wrong suite has fooled this
project three times, and `tests/` does **not** cover the shot pipeline at all —
`checks/test_aim_geometry.py` is a separate script, so `pytest tests/` does not run it.

## What is still open, and why

The 27 open findings are open **by design**: the request was to fix the hard breaks and
the defects in the `hooker/` package, and the rest are either in the shot pipeline
(`predict_shot.py`, `sample_traj.py`, `game/clear_table.py`, `aim_predict.py`), or are the
"the world is a worse place than the code assumes" kind of finding that needs a device to
settle.

The pipeline-side ones worth naming, because they are the ones that will bite next:

* `predict_shot.PHYS_TID` is not a module global — a latent `NameError` in the pipeline.
  `audit/undef_globals.py` finds it; it was not fixed because it is not in `hooker/`.
* `predict_shot.snapshot()` uses the **unchecked** array walk, so a pointer the engine has
  freed is read as a ball.
* `sample_traj.restore()` reports "array restored" without restoring anything.
* `game/clear_table.py` reads the rack from a JSON file it may not have written, and
  regex-parses the answers.
* `predict_shot.engine_base` and `Device._pick_engine` are two implementations of the
  same question with different acceptance criteria.
* **The clone shares the real ball's engine instance**, and the engine `free()`s it. That
  is the crash root-caused in `CRASH-LOCATED.md`, and it needs a fresh instance per
  clone, created by the engine's own constructor — which `hooker/call.py`'s ptrace call
  can now do.

