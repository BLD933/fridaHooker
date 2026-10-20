# Findings in the trap layer, the call layer, and the profiler

The second manual pass, over the modules the first two reports did not cover:
`watch.py`, `ptraceleave.py`, `call.py`, `method.py`, `profile.py`, `intercept.py`,
`resolver.py`, `modules.py`, `hook.py`, `exit.py`.

**Nothing here has been fixed.** Each finding names the file and line, the defect, and the
failure it causes.

Ordered by severity.

---

## 1. `Hook.refresh()` clears 4 of the 7 things it caches

**File:** `hooker/hook.py`, line 86. **Severity: high.**

`refresh()` is documented as: "Forget the cached pid and base -- call after the target
restarts. Every address in this project is per-process, so a relaunch invalidates all of
them. A stale pid read as 'the code never runs' more than once."

It clears:

```python
self._pid = None
self._base = None
self._modules = None
self._regions = None
self.memory.pid = None
```

`Hook` has seven cached attributes. The two it does **not** clear are:

| attribute | what it holds | why it matters after a relaunch |
|---|---|---|
| `_interceptor` | an `Interceptor`, whose `_attached` dict maps **addresses** to live `Invocation`s | every address in it belongs to the previous process |
| `_kpm` | a `Kpm` object | holds the module's own state |

`Interceptor._attached` is the load-bearing one. `attach(addr)` records `self._attached[addr]
= inv`, and `detach_all()` iterates `self.attached()` to release them. After a relaunch:

* `attached()` returns the **previous launch's** addresses;
* `detach_all()` calls `hook.kpm().detach()` once per stale address — and `detach()` is
  already documented as the only way to release the return rule, so each stale address
  costs a **pool slot** (the pool is 8);
* the stale `Invocation`s still point at the old `Hook` and the old `Kpm`.

**Failure scenario:** the game relaunches, `hook.refresh()` is called, the caller attaches
to the new process, and later calls `detach_all()` — which first detaches eight stale
addresses from the previous launch and only then the live one. With the pool at 8, the
stale detaches can exhaust it, and the module reports "remote patch failed", which names
neither the pool nor the leak.

**The fix:** `refresh()` must clear `_interceptor` and `_kpm` too — or, better, detach
everything before dropping them, so the rules are released rather than abandoned.

---

## 2. `devexec._kill_group()` does not kill the two probes the live path launches

**File:** `hooker/devexec.py`, line 62. **Severity: medium.**

`_kill_group()` exists because of the most expensive bug in the project's history: a
probe orphaned by `timeout` + `su` keeps its perf fds, holds a thread's six
execute-breakpoint slots, and every later probe comes back `NOT ARMED`, which a script
parsing only `traps=` reads as a cold address.

The kill list is:

```python
for name in ("rdmulti", "rdwatch", "tidscan", "rdbt",
             "ptrace_onleave", "onleave2", "pt_spin", "pt_target", "pt_fpsimd"):
```

**`readsnap` is not on it**, and `readsnap` is launched in the background by
`sample_traj.py` (line 294):

```python
P.root("pkill -9 -f readsnap; %s %d %x %x %s %.3f %d >/dev/null 2>%s & " ...)
```

`sample_traj` does `pkill -9 -f readsnap` itself, so the common path is covered. But
`devexec.run()` — the function whose entire purpose is "leave NOTHING running" — does
not know about it, and `readsnap` is a **long-lived background process** that holds an
open `/proc/<pid>/mem` fd for the whole sampling window.

`holdbyte` is also not on the list, but it is deliberately not a perf probe and its own
alarm bounds it; `readsnap` has no such bound beyond the `secs` it was given.

**The fix:** add `readsnap` (and `shotwatch`, `btshape`, `rdsample` if they are still
used) to `_kill_group()`'s list. The list's own docstring records the lesson: "the first
version of this function listed `hooks_rdmulti`, which appears nowhere on the device, so
it killed nothing" — a name in the list must be a name that exists on the device.

---

## 3. `profile.record()` lowers `perf_event_paranoid` and never restores it

**File:** `hooker/profile.py`, lines 133-135. **Severity: medium.**

```python
par = device.sh("cat /proc/sys/kernel/perf_event_paranoid", timeout=30).strip()
if par not in ("-1", "0"):
    device.sh("echo 0 > /proc/sys/kernel/perf_event_paranoid", timeout=30)
```

The original value is read into `par` — and used, at the end, only to put in an **error
message**:

```python
raise ProfileError(
    f"simpleperf recorded nothing for pid {pid}:\n{r.strip()[:600]}\n"
    f"command was: {cmd}\n"
    f"perf_event_paranoid={par}")
```

It is never written back. On this device the value is already `-1`, so the branch does not
fire — but on a device where it is `2` or `3`, the profiler silently leaves it at `0`
for the rest of the session.

**Why it matters:** `perf_event_paranoid = 0` permits **kernel-space** sampling, which is
a materially different capability from what the caller asked for, and it weakens the
device's own instrumentation policy. The project has already been bitten by the
neighbouring mistake — `kregs.c`'s `perf_event_create_kernel_counter()` **panicked the
device** (`ipanic_die+0x3c` in pstore). That is a kernel-side counter, not this, but it
is the same family: the project's own kernel-side instrumentation path is closed for
good reason, and a profiler that quietly widens the sysctl is adjacent to it.

**The fix:** restore `par` in a `finally`, and refuse to record at all if it cannot be
restored.

---

## 4. `Call.gadget_in()` cannot find a gadget that straddles a chunk boundary

**File:** `hooker/call.py`, line 196. **Severity: low (quantified).**

The scan reads 1 MB chunks and searches each one with `chunk.find(pat, start)`. A
`b .` instruction whose four bytes straddle a chunk boundary is **invisible**: the tail
chunk holds the first two bytes and the head chunk holds the last two, and neither
matches the four-byte pattern.

**Quantified:** three of every 1,048,576 positions are affected — **0.0003%** per chunk.
The scan covers up to 96 MB, so the chance a given scan misses the *only* gadget purely
because of this is negligible, and the engine's text contains thousands of `b .`
instructions, so the scan will find one.

**Recorded, not worth changing on its own.** The one thing worth doing is the note: a
future change that *narrows* the scan (a smaller `max_scan_mb`, or a chunk size change)
makes this matter more, and the chunk size should not be assumed to be a divisor of the
gadget's alignment.

---

## 5. `predict_shot` and `hooker.Device` disagree on the engine base (repeated here)

**Files:** `predict_shot.py` line 250, `hooker/device.py` line 392. **Severity: medium.**
Recorded in `gate.md` finding 15, and repeated because it is the same defect class as
finding 1 above: **two implementations of one fact, with different acceptance criteria,
and the live pipeline uses both.**

---

## 6. `Watch.count()` still returns a bare `0` when no control is supplied

**File:** `hooker/watch.py`, line 1355. **Severity: medium.**

The docstring is emphatic:

> "THE AMBIGUITY IS NOW UNREPRESENTABLE rather than documented. ... A zero now REQUIRES
> a control, because a zero without one cannot be acted on."

And then:

```python
if control is None:
    return self.trap(tid, addr, ["x0"], secs, n_want=1).traps
```

`WatchResult.traps` is **0** for "armed, and the code did not run" and **-1** for "the
probe never reported". So the bare `count()` path returns the ambiguous value the
docstring says it refuses to return — it just does so through the `traps` field rather
than by raising.

The distinction between `0` and `-1` does survive into the return value (a caller can
check `== -1`), so this is **weaker than the docstring claims but not a wrong answer**:
a caller that compares `count() == 0` gets "armed and did not run", and a caller that
gets `-1` knows the probe failed.

**The fix:** make the no-control path raise, or return `None` rather than `0`, so the
ambiguity is unrepresentable as the docstring claims. Note `count_unchecked()` exists
precisely for the caller that wants the bare number.

---

## 7. `Watch._parse_multi()` keys results by the requested address, not the echoed one

**File:** `hooker/watch.py`, line 958. **Severity: none — this is a good decision.**

Recorded because it is the pattern the rest of the project should copy. The docstring says:

> "Key by the address that was REQUESTED, not by whatever the device echoed. Echoing is
> normally identical, but a caller that asked about 0x4001 should not silently get a dict
> keyed 0x4000 because that is how the banner rounded it."

And the refused-site case sets `traps = -1` rather than leaving it at `0`, with the
reasoning spelled out: *"0 means 'armed, and the code did not run', which is the opposite
finding."*

This is the discipline `predict_shot.parse_probe` lacks (see `gate.md` finding 10).

---

## 8. `hooker/parse.py` and `hooker/watch.py` are the model for the rest of the package

**Severity: none — this is the good news, and it is worth stating.**

`hooker/parse.py` exists to enforce one rule:

> "A run that reports zero hits and a run whose output could not be parsed are different
> findings, and they must never be reported the same way. The first is a fact about the
> target's code; the second is a fact about the harness."

It raises, and it carries the raw text, because the raw text is the only thing that can
say **which** of the several possible failures happened.

`hooker/watch.py`'s `WatchResult` implements the same idea in fields rather than
exceptions: `armed`, `mapped`, `mapped_why`, `lost`, `lapped`, `reports_losses`,
`complete`, `replay`. Each answers one question that `traps` cannot.

**The gap is that the shot pipeline does not use them.** `predict_shot.parse_probe`
collapses the distinction into `traps = 0`; `predict_shot.read_mem` collapsed "the pull
failed" into "the previous read"; `predict_shot.engine_base` and `Device._pick_engine`
are two implementations of one fact.

The package knows the right shape. The pipeline does not use it.
