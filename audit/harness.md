# Findings from the session that ran alongside the auditors

These were found by hand, in the shot pipeline and the transport layer, while the seven
slice auditors were running. Each one is either **fixed** (with the commit named) or
**open**. Every fixed one has a commit; every open one is stated as a defect with the
failure it causes.

Ordered by how much damage it could do.

---

## 1. FIXED — the device serial was hard-coded to an address that no longer existed

**Files:** `capture_real.py`, `clear_table.py`, `fire_real.py`, `sample_traj.py`,
`verify_predict.py`. **Commit:** `6c0c9ba`.

Five scripts did `os.environ.setdefault("ADB_DEV", "172.32.1.94:5555")` — a TCP address
that went away in a reboot of the phone. Every device call through them returned empty
stdout with `device '172.32.1.94:5555' not found` on stderr, which is
indistinguishable from "the command printed nothing" and therefore reads as *the probe
found nothing*.

`clear_table.py` is the worst of them: it sets the variable in the environment it spawns
`aim_predict.py` and `fire_real.py` in, so the stale value propagated to every child.

The serial is now resolved by `predict_shot._adb()`, which does what `hooker.Device` does —
the configured serial if it is attached, otherwise the one device that is. Three scripts
that pulled files by hand use that argv directly, because `os.environ["ADB_DEV"]` would
`KeyError` once the default was removed.

---

## 2. FIXED — `predict_shot` and `hooker.Device` disagreed about which device to use

**Files:** `predict_shot.py`, `hooker/device.py`. **Commits:** `e532553`, `d4d86c4`.

`Device` falls back to whichever device is attached when the configured serial is not
reachable. `predict_shot._adb()` kept the configured serial. The two therefore talked to
*different* devices: `Device` to the phone, `predict_shot` to a serial adb no longer knew.

This is the root cause of the whole "the probe found nothing" class. It presented as:

* the x22 gate-byte probe returning nothing, five attempts in a row, on a probe that works
  when run by hand;
* `cannot read .text at 0x77ccb02dd4` on a mapping that was there;
* an empty `pidof` result.

`_adb()` now resolves the device the same way `Device` does, and caches the answer.

`Device.sh` also now **retries an empty result**, because this device intermittently drops
the `su` shell and returns nothing.

`stderr` is still not inspected, and that is deliberate: `su -c 'sh -s'` executes the
password line as a *command*, so it always fails with
`sh: <stdin>[1]: <key>: inaccessible or not found`. Treating that as a failure made every
`root()` call raise.

---

## 3. FIXED — a failed `adb pull` returned the PREVIOUS read's bytes

**Files:** `predict_shot.py`, `hooker/device.py`. **Commits:** `c3f7223`, `7666a64`,
`6253d82`.

Both read paths used a fixed remote path and a fixed local path:

```
remote: /data/local/tmp/ps.bin          (predict_shot)
remote: /data/local/tmp/hooker_read.bin  (Device)
local:  /tmp/ps.bin, /tmp/hooker_read.bin
```

A pull that fails leaves the *previous* pull's bytes in the local file. Every read here is
the same size, so the length check passes and the caller is handed **a previous address's
data as if it were this one**. Nothing downstream can tell the difference. This is a wrong
answer about a live object, delivered as bytes.

Fixed by removing the local file as well as the remote one. `Device.read_mem` had already
removed the remote file — the local one was the half that was missing.

---

## 4. FIXED — a device-side probe's output was lost to buffering, and read as "no hit"

**Files:** `sample_traj.py`, `predict_shot.py`. **Commits:** `e532553`, `c1b8285`.

`rdwatch` writes its stdout with `printf` and **block-buffers it when stdout is not a
tty**. `timeout` killing the probe discards the whole buffer, so the caller reads an
*empty* result — which reads exactly like "the probe found nothing".

Three sites were affected. The array probe retried 12 × 25 s and then died with
"could not read the ball-pointer array": a five-minute hang on a working probe.

All three now write to a **file** on the device and `cat` it back.

The same pattern still exists in about twenty one-off analysis scripts
(`predict_open.py`, `cost_run.py`, `step1_sweep.py`, `wtest*_run.py`, `dump_rack.py`,
`verify_predict.py`, `memcheck.py`, `watch_vel.py`, `step1_poscontrol.py`). Those are not
on the live shot path, so they were recorded rather than changed. **OPEN.**

---

## 5. FIXED — 17% of valid ghost-ball shots were silently dropped

**Files:** `aim_predict.py`, `test_aim_geometry.py`. **Commit:** `bbe252d`.

The ghost point is exactly `2R` from the target *by construction*, so the closest approach
of the target to the cue's line is `2R` to within floating point — and the computed value
lands one ULP **below** `2R` often enough to matter. The clearance test was a strict
`< R2`, so the target was reported as blocking **its own ghost line**, and the scan
silently dropped the shot.

Measured over 40,000 physically valid ghost shots (the cue on the tangent line through the
ghost point): **6,892 — 17% — were dropped.**

The consequence was not a crash but a lie: `clear_table.py` printed "no clear shot -- the
table needs a positional shot, stopping", and the harness gave up on a table that had
shots in it.

Fixed with an epsilon far below any real separation. The test now asserts **both**
directions: a cue on the tangent line is not blocked by the target, and a cue behind the
target still is. The test was proven to fail without the fix (it reports the 6,892).

### The structural cause, also fixed

`clear()` was a closure inside `main()`, and `test_aim_geometry.py` carried a **copy of its
body**. A defect therefore lived in the code and the test simultaneously, and the test
passed. `clear()` is now module level (`aim_predict.line_clear`) and the test calls it.

---

## 6. FIXED — a write longer than the device buffer was silently truncated

**File:** `predict_shot.py`. **Commit:** `1ce306e`.

`procwrite` parses its hex payload into a fixed buffer and the parse loop **stops at the
end of the buffer**. A longer payload is truncated, the process exits 0, and the caller
sees success on a half-written write.

`predict_shot.write_mem` did not chunk; `Device.write_mem` did (at 4096, because
`procwrite`'s buffer used to be 4096 and is 8192 now). `predict_shot.write_mem` now chunks
at 4096, which is safe for either binary.

---

## 7. FIXED — the clone was built from a rack whose engine instances had been freed

**Files:** `sample_traj.py`, `predict_shot.py`, `hooker/types.py`. **Commits:** `7d45a99`,
`c9db736`.

This is the crash of 2026-10-20, in full: `CRASH-LOCATED.md`. The clone copies the
**instance pointer** at `ball+0x18`, so the clone and the real ball share one engine
object. When the engine `free()`s that object, the clone points at a recycled glibc chunk
and the physics step on it dereferences a NULL class pointer.

`sample_traj` now refuses to build a clone from a rack with a dead instance, and
`ball+0x18` is named in the struct spec so the check is possible.

---

## 8. OPEN — `predict_shot.PHYS_TID` does not exist as a module global

**File:** `predict_shot.py`, lines 449, 590, 592.

`capture_array()` and `wait_for_break()` reference a module-level `PHYS_TID` that is
assigned only inside `main()` (`global PHYS_TID`) and on the `Gate` class
(`self.PHYS_TID`). Importing the module and calling either function raises `NameError`.

**Not live** — no script outside `predict_shot.py` calls either function, and `main()`
sets the global before calling `capture_array`. So this is a latent defect in two public
functions, not a wrong answer today. It is listed because the fix is one line: pass the
tid in, the way `sample_traj.py` already does.

---

## 9. FIXED — the cue was skipped on the OBJECT leg too, so cut shots reported clear

**File:** `aim_predict.py`. **Commit:** `b4eb7ea`.

`line_clear` skipped the cue ball unconditionally, so the cue never blocked the object
ball's line to the pocket. With the cue placed on that line, the shot came out **CLEAR in
199,017 of 199,017 cases** — every one.

The clone ask caught it (the shot did not pot), so **no wrong shot was fired**. The cost was
an ask burned per false candidate and a table that looked blocked when it was not.

### A note on how this was fixed, because the first fix was wrong

The first attempt added a `skip_cue` parameter and passed `skip_cue=False` at the object
leg's call site. The test called `line_clear` directly, so it could not see the call site
at all — **and the test passed while the bug was still there.**

The fix now decides from the geometry inside `line_clear`: the cue is the segment's own
start point, and only then is it skipped. One function, one behaviour, and the test calls
the same function the scan calls. The test was proven to fail when the unconditional skip
is put back.

**The general lesson, which this project has now paid for three times: a test that does
not exercise the same code path as the production caller cannot see a call-site defect.**

---

## 10. OPEN — `clear_table.py` reads the rack from a JSON file it may not have written

**File:** `clear_table.py`, `scan()`.

`scan()` runs `aim_predict.py --scan --rack-out /tmp/clear_rack.json` and then reads that
file back. If the subprocess failed, or was killed, the file is **left over from the
previous round** — and the rack it returns is the previous table's rack.

The consequence is bounded: the rack is only used for `on_table()` (which balls are
still up) and the candidate list is computed by the same subprocess, so a stale rack
would report the wrong count of balls on the table while the shots themselves came from
the fresh scan. Still a wrong answer, and the fix is to delete the file before the call.

---

## 10b. OPEN — `sample_traj.restore()` reports "array restored" without restoring anything

**File:** `sample_traj.py`, line 458. **Severity: high.**

```python
def restore():
    if restored["done"]:
        return
    try:
        freeze()
        if array and real_ptrs and alive():
            put_many([(array + i * 8, "<Q", p) for a, p in enumerate(real_ptrs)])
        log("  array restored to the real balls")
        restored["done"] = True      # only now is a retry pointless
```

**Two things are wrong, and they compound.**

* The log line is outside the `if`, so it prints "array restored to the real balls" even
  when `array` is `None` — that is, when there was nothing to restore because the array
  was never redirected. Harmless on its own, but it makes the log a lie about what
  happened.
* `put_many` **cannot report a failed write.** It shells out to `procwrite`, which
  reports failure on stderr and exits non-zero, and `P.root()` returns stdout with the
  exit status discarded. So a `procwrite` that wrote nothing raises nothing, the log
  says "array restored", and `restored["done"] = True` makes a retry pointless.

**The consequence is the one this project has already lived through:** the array is left
pointing at the clone block, the game goes on rendering copies of balls in a `malloc`'d
region while the real rack falls off the table, and the run reports a clean restore. The
project's own note on this exact symptom:

> "Kill left the array pointing at the clone block (game rendered clones, real rack fell
> off) — `atexit` does not run on SIGTERM."

The signal handler was added for that. **This is the other half of it**: the handler runs,
the restore runs, and the restore reports success while the array is still redirected.

**The fix:** `put_many` must check the command's exit status, and `restore()` must verify
by reading the array back — the same read the "real balls moved?" check does at the end of
a run, applied to the pointers.

---

## 10c. OPEN — the clone block is never freed

**File:** `sample_traj.py`. **Severity: low.**

`blk = c.call(malloc_addr, [BLOCK])` allocates 0x1800 bytes per ask and nothing ever
frees it. A run of twenty asks leaks 96 KB — trivial on a phone. But the leak is the
*symptom* of the real defect: the clone block cannot be freed while the engine holds a
pointer into it, and the engine holds one for as long as the array points at the clones.

Recorded because it is the shape of the fix: once the clone has its **own** engine
instance, the block becomes freeable, and the leak goes with it.

---

## 11. OPEN — the answer is carried in free text, not in a structured file

**File:** `clear_table.py`, `predict()`.

```python
potted = "target potted: yes" in txt
m = re.search(r"velocity \((-?\d+\.\d+), (-?\d+\.\d+)\)", txt)
```

**Measured, and it is NOT currently wrong.** Two things were checked:

* The regex picks the right line. `aim_predict.py` prints `velocity (%.2f, %.2f)` itself,
  *before* it runs `sample_traj.py` (which prints its own `velocity (%.3f, %.3f)`), and
  `re.search` takes the first match — so `aim_predict`'s line wins.
* The 2-decimal rounding costs nothing. Worst case over 200,000 random shots: 0.0071
  units/s of velocity error, which at 600 units/s is **0.00009 units** at the ball, against
  a ghost-ball tolerance of 2R = 7.601 units.

So this is a **robustness** finding, not a wrong-answer finding: the answer is a
substring match over a subprocess's combined stdout+stderr, so a reworded log line, or a
diagnostic that prints something matching, silently changes the answer — and the answer it
changes is the velocity that gets **fired at the real table**.

A second, sharper edge in the same function: `predict()` does not check
`subprocess.run(..., timeout=400)`'s exit status, and a `TimeoutExpired` is not caught. A
clone ask that hangs takes the whole run down instead of being treated as "no shot".

The fix is to have `aim_predict.py` write its answer as JSON — the way `--rack-out`
already does — and to catch the timeout.

---

## 12. OPEN — the audit suite does not cover the shot pipeline

**File:** `tests/`.

`tests/test_hooker.py` covers the `hooker` package. Nothing covers `aim_predict.py`,
`sample_traj.py`, `fire_real.py` or `clear_table.py` — the four files that decide what the
engine is asked and what is fired at the real table.

`test_aim_geometry.py` covers the aim arithmetic and it is a separate script, not part of
`tests/`, so `pytest tests/` does not run it. **A green `pytest tests/` says nothing about
the aim geometry**, and this project has been fooled by a green signal from the wrong suite
three times.

The suite state at the time of the audit:

```
python3 -m pytest tests/ -q      ->  418 passed
python3 test_aim_geometry.py      ->  aim geometry: ok
python3 test_kh.py                ->  15 tests, OK
```
