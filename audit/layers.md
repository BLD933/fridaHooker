# Findings in the trap layer, the call layer, and the profiler

The second manual pass, over the modules the first two reports did not cover:
`watch.py`, `ptraceleave.py`, `call.py`, `method.py`, `profile.py`, `intercept.py`,
`resolver.py`, `modules.py`, `hook.py`, `exit.py`.

**Three of the nine are fixed.** Each finding names the file and line, the defect, and the
failure it causes.

Ordered by severity.

---

## 0. THE FORBIDDEN REGISTER WRITES ARE STILL IN THE KERNEL MODULE

**File:** `kfrida.c`, lines 2389, 2403, 2700, 2886, 4587. **Severity: highest. FIXED in `16ed604`, verified by DISASSEMBLY in `16ed604`.**

The project has a standing prohibition, recorded in the memory file *"`kf_mdscr_enable_all()`
(line 2653) and `kf_dump_debug_regs()` (line 2348) are both forbidden"* and in
`hooker/ptraceleave.py`'s module docstring:

> "NOT USED, on purpose. Nothing here touches MDSCR_EL1, DBGBCR<n>_EL1 or DBGBVR<n>_EL1:
> `msr mdscr_el1, 1` panicked the phone on 2026-10-03 and kfrida.c's
> `kf_mdscr_enable_all()` is forbidden."

**Both functions are still in `kfrida.c`, and one of them is on the live path.**

```c
/* line 2700, inside the perf arm path */
kf_mdscr_enable_all();
```

which reaches:

```c
static void kf_mdscr_ipi_set(void *info)      /* line 2848 */
{
    ...
    __asm__ volatile("mrs %0, MDSCR_EL1" : "=r"(cur));
    want = cur | KF_MDSCR_WANT;                 /* MDE (bit15) | KDE (bit13) */
    if (want != cur) {
        __asm__ volatile("msr MDSCR_EL1, %0" :: "r"(want));
        __asm__ volatile("isb" ::: "memory");
    }
}
```

So **every `perf_arm` through the KPM writes `MDSCR_EL1` on every online CPU**, via an
IPI. The comment at line 2698 says why it was added:

> "v2.8.0: without MDE+KDE the CPU never raises the exception and registration stays
> silent (bpinfo mdscr=0x1000). Enable first."

And `kf_dump_debug_regs()` (line 2403) reads `MDSCR_EL1`, `DBGBCR<n>_EL1` and
`DBGBVR<n>_EL1` — the second half of the prohibition — and is reachable from the CLI:

```c
} else if (!k_strncmp(args, "bp_regs", 7)) {
    kf_dump_debug_regs();
```

**Why this matters more than any other finding in this audit:**

1. The prohibition exists because `msr mdscr_el1, 1` **panicked the phone** on 2026-10-03.
   The write here is `mdscr | (MDE|KDE)`, not `mdscr = 1` — a *different* value, on *every*
   CPU, at *every* arm. Whether that specific value panics on this Samsung 4.19 is
   **unknown and untestable without risking the device**; the user has said the phone is
   not to be rebooted or risked.
2. The prohibition was recorded against a *specific line number* (2653) that no longer
   matches (the function is at 2886 and the call at 2700). A prohibition pinned to a line
   number silently stops applying when the file changes — and this file has changed.
3. `ptraceleave.py`'s docstring says "NOT USED, on purpose" about the register accesses,
   and that is true **of `ptraceleave.py`**. It is not true of the KPM that lives in the
   same repository, and the two are loaded by different scripts
   (`write_reg_verify.py`, `tool_check2.py`).

**What is NOT claimed:** that this has ever panicked the device. The panic was
`msr mdscr_el1, 1`; this is `msr mdscr_el1, (cur | 0x6000)`. They are different writes.
The finding is that **the code the prohibition names is still there, still reachable, and
still on the arming path** — so the protection is a convention in a memory file, not a
property of the code.

**Two mitigating facts, stated so the finding is not overstated:**

* **The shot pipeline does not use the KPM.** `predict_shot.py`, `sample_traj.py`,
  `aim_predict.py`, `fire_real.py` and `clear_table.py` contain no reference to `kpm`,
  `Kpm` or `kfrida` at all. The whole-shot path is `/proc/<pid>/mem` plus ptrace, so the
  forbidden writes are **not** on the path the game is played through.
* **The prohibition is recorded in four of the five places that matter.** `onleave2.c`,
  `pt_hwbreak.c`, `ptrace_onleave.c` and `hooker/ptraceleave.py` each carry the note that
  `kf_mdscr_enable_all()` is forbidden and why. The one place it is missing is
  **`kfrida.c` itself** — the file that contains the function. `grep -in "forbidden" kfrida.c`
  returns nothing.

**So the concrete defect is narrower than "the project is about to panic a phone":** the
prohibition is enforced by four *other* files' comments and by the convention that the
KPM is not loaded for a shot, and it is **not enforced where the code is**. A future edit
to `kfrida.c` that touches the MDSCR path gets no warning, because the file does not say
it is forbidden.

**The fix (a decision, not a patch):** either
(a) delete `kf_mdscr_enable_all()`, `kf_mdscr_restore_all()`, `kf_mdscr_ipi_set()`,
`kf_mdscr_ipi_restore()`, `kf_dump_debug_regs()` and the `bp_regs` CLI branch, and let the
BRK path fail silently rather than touch an MSR that panicked the device once; or
(b) keep them behind a compile-time flag that is **off by default**, and put the
prohibition **in `kfrida.c`** — at the function, and at the call site — so it travels with
the code.

Either way the prohibition belongs **in the file that contains the code**, not in four
sibling files' comments and a memory file with a stale line number.

**A second observation, in the same family:** the prohibition was recorded against a
*line number* ("line 2653", "line 2348"). The functions are now at 2886 and 2403, and the
call site is at 2700. A prohibition pinned to a line number silently stops applying when
the file changes — and this file has changed many times since.

---

## 1. `Hook.refresh()` clears 4 of the 7 things it caches

**File:** `hooker/hook.py`, line 86. **Severity: high. FIXED in `4ca7254` (the tid).**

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

**File:** `hooker/devexec.py`, line 62. **Severity: medium. FIXED in `4ca7254`.**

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

**File:** `hooker/watch.py`, line 1355. **Severity: medium. FIXED in `4ca7254`.**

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
