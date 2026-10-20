# Findings in the `hooker` package — the gate, the API, and the resolution layer

These are the findings from a manual pass over the parts of `hooker/` that the shot
pipeline depends on. The slice auditors were launched in parallel and had not produced
their reports; this file records what was found by hand in the meantime.

**Six of the fifteen are fixed.** Each finding names the file and line, the defect, and the
failure it causes.

---

## 1. `Gate.__enter__` raises without releasing the gate — and without restoring the byte

**File:** `hooker/gate.py`, lines 43-56. **Severity: high. FIXED in `4ca7254`.**

```python
def __enter__(self):
    pid = self.hook.pid
    self._saved = self.hook.memory.read(self.addr, 1)
    if self._saved is None:
        raise RuntimeError(f"gate byte at {self.addr:#x} is unmapped")
    self.hook.device.hold_byte(pid, self.addr, self.value, self.secs)
    time.sleep(self.settle)
    now = self.hook.memory.read_byte(self.addr)
    if now != self.value:
        raise RuntimeError(
            f"the gate byte at {self.addr:#x} did not stick: ...")
```

Python's context-manager protocol calls `__exit__` only if `__enter__` **returned
successfully**. When `__enter__` raises, `__exit__` is not called. So when the gate
fails to stick — the exact case the raise exists to catch — the two things `__exit__`
would have done never happen:

* `stop_holdbyte()` is not called, so the device-side `holdbyte` keeps rewriting that byte
  at ~460k writes/s until its own `SIGALRM` fires. The default `secs` is **600**, so the
  holder lives for ten minutes after the raise.
* the original byte is not written back, so the target is left with whatever value the
  holder was forcing, for the same ten minutes.

**Failure scenario:** the engine resets the gate byte faster than `holdbyte` can win, or
the address is wrong, or the game is at a screen where the byte is not the gate. `__enter__`
raises with a clear message. The caller sees the message, believes the experiment was
abandoned cleanly, and moves on — while a background process is still rewriting the
game's memory ten minutes later. If the byte was the physics gate, the game is frozen for
that whole window, and the UI-thread watchdog kills it (`main-thread watchdog kills the
game`: freeze the UI thread > 3.5 s and it dies).

This is the shape the project has already paid for: a cleanup that exists but is not on
the path that fails.

**The fix:** wrap the body of `__enter__` in `try/except` and call the same cleanup
`__exit__` does before re-raising. The `Gate` class already has the pieces —
`stop_holdbyte()` and `self._saved`.

---

## 2. `holdbyte` is launched outside `Device.hold_byte`, so no cleanup is armed

**Files:** `sample_traj.py` lines 397, 412, 512; `fire_real.py` lines 69, 77. **Severity: medium.**

`Device.hold_byte()` calls `_arm_cleanup()`, which registers an `atexit` hook and a
SIGINT/SIGTERM handler so that a holder left behind by a crashed script is killed. The
shot pipeline does not use it — it launches the holder directly:

```python
P.root("nohup /data/local/tmp/holdbyte %s %X 01 900 >/dev/null 2>&1 &" % (pid, x22))
```

so **no cleanup is armed at all**. A `sample_traj.py` run that is SIGKILLed, or that dies
with an uncaught exception before its own `restore()`, leaves a holder rewriting the
game's memory for **900 seconds** — fifteen minutes — with no host-side process left to
stop it.

`sample_traj.py` does install its own SIGTERM/SIGINT handler that calls `restore()`, and
`restore()` calls `release()`. So the common case is covered. The uncovered cases are
SIGKILL, a `MemoryError`, and any exception raised *inside* `__enter__`-equivalent code
before the handler is installed.

**Why it matters here:** the device-side alarm is the backstop, and the backstop is 900 s
— during which the game is frozen and the UI-thread watchdog is counting down.

---

## 3. `predict_shot.PHYS_TID` is not a module global

**File:** `predict_shot.py`, lines 449, 590, 592. **Severity: low (latent).**

`capture_array()` and `wait_for_break()` read a module-level `PHYS_TID` that is only ever
assigned inside `main()` (`global PHYS_TID`) or on the `Gate` class (`self.PHYS_TID`).
Importing the module and calling either function raises `NameError`.

Not live today — no script outside `predict_shot.py` calls either, and `main()` sets the
global before calling `capture_array`. The fix is to pass the tid in, the way
`sample_traj.py` already does.

---

## 4. `predict_shot.read_mem` returned the previous read's bytes

**Files:** `predict_shot.py` (`read_mem`), `hooker/device.py` (`Device.read_mem`).
**Severity: high. FIXED in `c3f7223`, `7666a64`, `6253d82`.**

Recorded here for completeness because the shape is worth remembering: a fixed remote path
plus a fixed local path plus a silently-failing `adb pull` equals a well-formed block of
bytes belonging to a **different address**.

---

## 5. `hooker.Device` and `predict_shot` disagreed about which device to talk to

**Files:** `hooker/device.py`, `predict_shot.py`. **Severity: high. FIXED in `e532553`,
`d4d86c4`.**

`Device` falls back to whichever device is attached; `predict_shot._adb()` did not. The
two talked to different devices, and every `predict_shot` device call returned empty with
"device not found" on stderr.

---

## 6. `hooker.Device.sh` did not retry an empty result

**File:** `hooker/device.py`, line 99. **Severity: high. FIXED in `d4d86c4`.**

An empty result from this device's `su` shell is a dropped connection, not an answer. It
now retries.

`stderr` is deliberately **not** inspected: `su -c 'sh -s'` executes the password line as
a command, so it always fails with
`sh: <stdin>[1]: <key>: inaccessible or not found`. Treating that as a failure makes
every call raise.

---

## 7. `predict_shot.write_mem` did not chunk, so a long write was silently truncated

**File:** `predict_shot.py`, `write_mem`. **Severity: medium. FIXED in `1ce306e`.**

`procwrite` parses into a fixed buffer and the parse loop stops at the end of it. A
longer payload is truncated, the process exits 0, and the caller sees success.

---

## 8. `hooker.Device.read_mem` removed the remote file but not the local one

**File:** `hooker/device.py`, `read_mem`. **Severity: high. FIXED in `6253d82`.**

Same shape as finding 4: the previous pull's bytes survived a failed pull, and the length
check could not tell.

---

## 9. `hooker/parse.py` is the model the rest of the package should follow

**File:** `hooker/parse.py`. **Severity: none — this is the good news.**

`parse.py` exists precisely to enforce the rule the rest of the audit keeps finding
violated: *a run that reports zero hits and a run whose output could not be parsed are
different findings, and they must never be reported the same way.* It raises, and it
raises carrying the raw text.

That discipline is applied in `hooker/watch.py` (`armed` / `mapped` / `lost` / `lapped`
are all separate fields, and `traps == -1` means "never appeared in the output", not
"zero"). It is **not** applied in `predict_shot.parse_probe`, which returns `traps = 0`
for a run whose output contains no `traps=` line at all — the same collapse the module
was written to prevent.

---

## 10. `predict_shot.parse_probe` reports `traps = 0` for a probe that never ran

**File:** `predict_shot.py`, `parse_probe`, lines 455-484. **Severity: medium.**

```python
traps = 0
for line in out.splitlines():
    if line.startswith("traps="):
        traps = int(...)
```

If `out` has no `traps=` line — because the probe was killed, or never armed, or its
output was lost — `traps` stays **0**. And 0 is also what a probe that armed and saw
nothing reports. The two are indistinguishable.

This is the exact collapse `hooker/parse.py` was written to prevent, in a different
module. `hooker/watch.py` gets it right (`res.traps = -1` when the terminal summary line
is absent); `predict_shot.parse_probe` does not.

**Consequence today:** `capture_array()` returns `(array, dt, traps)` and the `traps`
value is discarded at every call site (`sample_traj.py` line 559 assigns it to `_traps`
and never looks at it). So the bug is **latent** — but it is the exact trap this project
has fallen into four times, and `capture_array`'s docstring says the opposite:

> "`traps` is rdwatch's summary count, which is the honest signal that the loop ran: a
> run with zero traps means the gesture never fired, and must not be mistaken for a bad
> address."

The docstring promises the distinction the code does not make.

**The fix:** `traps = None` unless a `traps=` line was actually seen, and have the caller
treat `None` as "the probe did not report" rather than "the loop did not run".

---

## 11. `hooker/targets/eightballpool.py` does not define the ball offsets

**File:** `hooker/targets/eightballpool.py`. **Severity: low.**

The game-specific module is where a reader would look for the ball struct's layout, and
the offsets live in `hooker/types.py` instead. `hooker/types.py`'s `BALL` now names
`+0x18` (the engine instance) as of commit `c9db736`, so the information is present — it
is only in an unexpected place.

---

## 12. A failed whole-rack restore is invisible

**Files:** `hooker/memory.py` (`restore`, line 401), `hooker/targets/eightballpool.py`
(`__exit__`, line 147). **Severity: high.**

`Memory.restore()` is documented as "Never raises -- cleanup that can fail is cleanup that
will", and it swallows every write exception:

```python
def restore(self, gold: dict, pid=None) -> int:
    n = 0
    for a, blob in gold.items():
        try:
            self.device.write_mem(self._pid(pid), a, blob)
            n += 1
        except Exception:
            pass
    return n
```

It returns **how many** were restored. The caller in `eightballpool.__exit__` throws that
number away, and wraps the whole thing in another `except Exception: pass`:

```python
try:
    if self._gold:
        self.hook.memory.restore(self._gold)
    ...
except Exception:
    pass
```

So if the write of one ball's 0x180 bytes fails — the transport drops, the device is busy,
the address has been reused — **nothing is reported**. The gate is released, the game
resumes, and one ball is left holding the values the experiment gave it.

**And this is the exact failure that killed the game before.** `WHY-RESTORE-CRASHES.md`
documents a crash where the restore wrote over memory the engine had already reused. The
mechanism is now understood better — a *failed* restore leaves a stale ball struct, and
the engine's next read of it is the crash — but the observability is unchanged: the
restore cannot report its own failure.

**`verify_restored()` already exists** on the same class:

```python
def verify_restored(self) -> tuple:
    """(ok, addresses still differing). Cheap enough to call after the block."""
    bad = self.hook.memory.verify(self._gold)
    return not bad, bad
```

and `predict_shot.py` calls it, and three example scripts call it — but **`__exit__` does
not**, and nothing in the `hooker` package calls it automatically.

**The fix:** `__exit__` should call `verify_restored()` and raise (or at least print) when
it reports differences. A restore that cannot report its own failure is a restore that
will eventually fail silently.

---

## 13. `Memory.bind()` swallows a failure to read the process's memory range

**File:** `hooker/memory.py`, line 89. **Severity: medium.**

```python
try:
    for line in self.device.sh(f"cat /proc/{self.pid}/maps 2>/dev/null").splitlines():
        ...
except Exception:
    lo = hi = None
```

If the maps read fails, `self.min_pos` / `self.max_pos` keep whatever they had — or
stay at the hardcoded default. The point of `bind()` is to set the pointer range from
`/proc/<pid>/maps` because the game's heap does not always sit inside the default range
(that is stated in `predict_shot.snapshot()`'s docstring, and the default range is why
`read_pointer_array` once returned **zero** elements from a sixteen-ball rack).

So a failed maps read leaves the module in the state that produced that bug, and the
caller cannot tell: `bind()` returns normally, and the range is wrong.

**The fix:** raise, or record that the range is the default rather than the measured one —
the distinction is exactly what `WatchResult.mapped` exists to make elsewhere in this
package.

---

## 14. `predict_shot.snapshot()` uses the UNCHECKED array walk

**File:** `predict_shot.py`, line 548. **Severity: high.**

```python
for p in mem.read_pointer_array(array, limit=16, pid=pid):
```

`read_pointer_array` stops at the first slot that cannot be read and returns a shorter
list. `read_pointer_array_checked()` exists for exactly this and its docstring names this
bug:

> "The distinction that matters: the game fetches balls through `ldr x26, [x8, x27,
> lsl #3]`, and a caller asking 'how many balls are in this array' gets a DIFFERENT
> answer depending on whether the walk stopped at a real end or at a read that did not
> happen. The first is a fact about the game; the second is a fact about the access, and
> reporting it as the first is how sixteen became fourteen."

**`snapshot()` uses the unchecked one, and no caller checks the count.** `snapshot()`
returns a list of `(addr, blob, parsed)` triples, and the callers that matter are:

* `capture_shots.py` lines 55, 71, 147 — `before = P.snapshot(pid, arr)`,
  `after = P.snapshot(pid, arr)`, `balls = P.snapshot(pid, arr)`
* `predict_open.py` lines 68, 86
* `archive/commit_balls.py` line 55 — `gold = {p: blob for p, blob, _ in P.snapshot(pid, arr)}`,
  which is **the whole-rack gold snapshot** whose restore is what killed the game on
  2026-10-18.

**Failure scenario:** the transport drops one read while the walk is in progress. The walk
stops at slot 11 instead of 16. `snapshot()` returns eleven balls, the caller treats the
table as an eleven-ball table, and the comparison "before" vs "after" is between two
different tables. A ball that did not move looks like it disappeared.

**Not live in the shot pipeline** — `sample_traj.py` reads the array with
`fresh_read_many`, which returns `None` per address and is checked per slot, and
`aim_predict.py` asserts the ids are exactly `0..15`. But `capture_shots.py` and
`archive/commit_balls.py` are on the path that produced the 2026-10-18 crash.

**The fix:** `snapshot()` should use `read_pointer_array_checked()`, or assert that it
read 16 slots.

---

## 15. TWO implementations of "the engine base", with different acceptance criteria

**Files:** `hooker/device.py` (`_pick_engine`, line 392), `predict_shot.py`
(`engine_base`, line 250). **Severity: medium.**

The careful one, in `Device`:

```python
exact = [c for c in cands if c[3] == "r-xp" and "deleted" in c[2]]
if exact:
    pool = exact
else:
    raise RuntimeError("no r-xp (deleted) mapping over ... MB in pid ...")
```

The one the shot pipeline uses, in `predict_shot`:

```python
def engine_base(pid):
    maps = sh(f"cat /proc/{pid}/maps | grep -i VHx1KJM | head -1")
    return int(maps.split("-")[0], 16)
```

They differ in what they accept:

| | `Device._pick_engine` | `predict_shot.engine_base` |
|---|---|---|
| selection | by **shape**: `r-xp` AND `(deleted)`, largest, name only as a tiebreaker | by **name**: `grep -i VHx1KJM`, first line |
| if not found | raises, listing what WAS there | `ValueError: invalid literal for int() with base 16: ''` |
| wrong-base defence | refuses to guess | takes whatever the first line says |

**Both are correct on this build today**, for reasons neither states:

* `predict_shot.engine_base` is safe against the decoys because they have a different
  **name**, and because `/proc/<pid>/maps` is sorted by address and the engine's `r-xp`
  mapping is the **lowest** of the file's five. `head -1` therefore gets the right one —
  but by two properties of this build and this kernel, neither of which is written down.
* `Device._pick_engine` requires `(deleted)`, so on a build where the engine is NOT
  deleted it raises while `predict_shot.engine_base` succeeds.

**The risk:** the live pipeline mixes them.

* `sample_traj.py` line 400: `base = hook.base` → `Device._pick_engine` (strict)
* `aim_predict.py` line 128: `base = P.engine_base(pid)` → the grep (permissive)
* `fire_real.py` line 46: `base = P.engine_base(pid)` → the grep (permissive)

`aim_predict` computes the ghost point and the direction, and `sample_traj` finds the
step and the ball array — **from two different bases.** They agree today because both
find the same mapping. On a build where they disagree, `aim_predict` aims at a ghost
computed from one base and `sample_traj` probes addresses derived from another, and the
clone ask answers about a table that is not the one being aimed at.

**The fix:** one implementation, called by both. `predict_shot.engine_base` should
delegate to `Device._pick_engine`, and `sample_traj` should use the same one. A wrong
base here makes *every* address in the project wrong — which is the single most
expensive error class in its history, and the reason `STATIC-CROSSCHECK.md` exists.

---

## What was NOT found

* `hooker/parse.py`, `hooker/watch.py`'s result model, `hooker/gate.py`'s `is_held()` and
  `__exit__()` asymmetry, and `hooker/hook.py`'s `refresh()` all read as careful and
  correct. The `is_held()` / `__exit__()` asymmetry in particular is deliberate and
  documented: a wrong answer from `is_held()` misleads, while a raising `__exit__` would
  prevent the restore — the opposite requirement.
* `hooker/device.py`'s `pid_of()` distinguishes "not running" from "restarted under a new
  pid" by returning a different string, which is the right shape for the mistake the
  project actually made.
* The `hooker` package's own test suite (`tests/test_hooker.py`, 418 tests) covers
  `parse.py`'s distinctions and `watch.py`'s result model. The shot pipeline is what is
  uncovered.
