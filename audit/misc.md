# Findings in `hunter.py`, `kpm.py`, `devcheck.py`, `regions.py`, `profile.py`

**Four of the six are fixed.** Each finding names the file and line, the defect, and the
failure it causes.

Two of these are **hard breaks** — a public entry point that cannot work at all.

---

## 1. `HotRegionHunter.hunt()` calls a method that does not exist

**File:** `hooker/hunter.py`, line 208. **Severity: high. CONFIRMED. FIXED in `4ca7254`.**

```python
clusters = self._cluster([(a, sum(d.values())) for a, d in per_addr.items()])
```

`_cluster` is a **module-level function** (line 100), not a method of `HotRegionHunter`.
The class defines `__init__`, `_engine_mapping`, `hunt`, `verify`, `engine_offsets`,
`_last_profile`, `busy_thread` and `sweep_verify` — and no `_cluster`. The class has no
base, so there is nothing to inherit it from.

**Reproduced:**

```
>>> h = HotRegionHunter(None, 1)
>>> hasattr(h, "_cluster")
False
>>> h._cluster([(1, 2)])
AttributeError: 'HotRegionHunter' object has no attribute '_cluster'
```

**The consequence:** `hunt()` raises `AttributeError` at line 208 — **after** it has
already done the profiling work (lines 183-190), so it burns the full profiling window and
then throws the result away.

`hunt()` is the module's main entry point, and it is reached from
`hooker/targets/eightballpool.py`:

```python
hunter = HotRegionHunter(dev, pid)
return hunter.hunt(events=events, secs=secs, tid=tid, minimum=minimum,
                   top=top, control=control)
```

**The fix:** `self._cluster(...)` → `_cluster(...)`.

**Why it survived:** the test suite tests the module-level `_cluster` **directly** — so the
function is covered and the *call* is not. `grep -n "hunt\|_cluster" tests/test_hooker.py`
returns nothing at all: **`hunt()` has no test.**

---

## 2. `ExitHook._decode` calls `regions.is_mapped()`, which `RegionMap` does not have

**File:** `hooker/exit.py`, line 213; `hooker/regions.py`. **Severity: high. CONFIRMED. FIXED in `4ca7254`.**

```python
# exit.py:213
if regions is not None and not regions.is_mapped(ret):
```

`RegionMap` defines `region()`, `classify()`, `is_code()`, `annotate()`, `__len__`,
`__iter__` — and **no `is_mapped`**. The `regions` argument is a `RegionMap`
(`ExitHook(self._watcher, regions or self.regions)`, and `Hook.regions` is a `RegionMap`).

**So `_decode` raises `AttributeError` for every exit sample where a `struct` was
requested** — and `_decode` is only called when `struct` is given, so the path is narrow
but real.

**The fix:** `regions.is_mapped(ret)` → `regions.region(ret) is not None`, or add an
`is_mapped` to `RegionMap` that says so.

---

## 3. `kpm._val()` sends a NEGATIVE value in a form the module's parser reads as zero

**File:** `hooker/kpm.py`, line 309. **Severity: high. CONFIRMED. FIXED in `4ca7254`.**

```python
def _val(value: int) -> str:
    return f"{value:#x}" if isinstance(value, int) else str(value)
```

`f"{-1:#x}"` is **`'-0x1'`** — with the sign in front of the `0x`. The module's parser is
`k_strtoull_hex`:

```c
static uint64_t k_strtoull_hex(const char *s)
{
    uint64_t val = 0;
    while (*s == ' ') s++;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;   /* '-' is not '0' */
    while (1) {
        char c = *s++;
        if (c >= '0' && c <= '9') val = (val << 4) | (c - '0');
        ...
        else break;                                              /* '-' breaks here */
    }
    return val;                                                  /* 0 */
}
```

The `'-'` is neither a space nor a hex digit, so the loop breaks **immediately** and the
value is **0**.

**The consequence:** `write_ret(addr, -1)` — "make the caller receive -1" — silently
writes **0**, and the module answers `OK`. A write that returns "OK" and puts the wrong
number in the register is exactly what `_val`'s own docstring says is worse than one that
fails:

> "A write that returns 'OK' and puts the wrong number in the register is worse than one
> that fails, so the wire format is hex everywhere, always."

**Which commands are affected:** `write_ret` (value parsed by `k_strtoull_hex`, line 4325)
and `write_reg` (value parsed by `k_strtoull_hex`, line 4282) — both take the value
through `_val`. `skip` and `spoof` use `k_parse_num`, which **does** handle a leading
`'-'`, so those two are fine.

**The fix:** format the value as an unsigned 64-bit two's-complement number:

```python
return f"{value & 0xFFFFFFFFFFFFFFFF:#x}" if isinstance(value, int) else str(value)
```

**The same bug in `Hook.write_ret`** (`hooker/hook.py`) if it formats the value itself —
worth checking against `kpm._val`.

---

## 4. `HotRegionHunter._last_profile()` picks the lexicographically largest path, not the newest

**File:** `hooker/hunter.py`, line 290. **Severity: medium. FIXED in `4ca7254`.**

```python
return self._profiles[max(self._profiles)]
```

The profile paths are `{REMOTE_OUT}/p{tid}{event}_{int(time.time())}.data`. The **event
name** sits between the tid and the timestamp, so the string comparison is dominated by
the event name, not the timestamp.

With the default events `("cpu-cycles", "instructions")` the paths are

```
.../p19316cpu-cycles_1792506443.data
.../p19316instructions_1792506444.data
```

`"instructions" > "cpu-cycles"` lexicographically, so `max` picks the `instructions` one —
which happens to also be the newer one, because it was recorded second. **The docstring's
claim ("the most recent profile this hunter took") is satisfied by luck.**

**The failure:** with the events in the other order — `("instructions", "cpu-cycles")` —
the last one recorded is `cpu-cycles`, and `max` still returns `instructions`. The caller
then gets the addresses from the **wrong profile**: "the newer one is the one whose
addresses the caller is holding" is precisely the invariant the docstring states.

**The fix:** compare the timestamps, not the whole path — parse the trailing
`_{int(time.time())}.data` and take the max by that.

---

## 5. `devcheck.diagnose()` reports "not rooted" when the transport dropped

**File:** `hooker/devcheck.py`, line 68. **Severity: medium. FIXED in `4ca7254`.**

```python
uid = sh("id -u")
if uid != "0":
    return (f"the attached device is not rooted: `id -u` returned {uid!r}, not '0'.\n" ...)
```

`sh` is `Device.sh`, whose output is empty both when `id -u` legitimately prints nothing
(never) **and** when the `su` shell was dropped. The empty string is read as a fact about
the device.

The message it produces is worse than a wrong value, because it is **confidently wrong
about the hardware**:

> "the attached device is not rooted: `id -u` returned '', not '0'. ... Every shell command
> returns empty for this reason, which looks like 'the target is not running' and is not.
> Reconnecting the old phone would not help; this one needs root."

On a rooted phone whose transport dropped, this says the phone needs root — and tells the
user not to reconnect a different one.

**The fix:** distinguish "the shell did not run" from "the shell ran and printed nothing",
which is exactly what `Device.sh` now does (it raises when the shell never started). With
that in place, `uid == ""` can only mean the command genuinely printed nothing, which is
still a fact about the device — but an **empty** result after a `raise` means the shell
never ran.

---

## 6. `kpm._run()`'s docstring describes quoting that the code does not do

**File:** `hooker/kpm.py`. **Severity: low.**

The docstring says "The device shell mangles quoting, so the command string is
single-quoted as one argument", and the implementation passes the command line raw:

```python
out = self.device.sh(
    f"export KFRIDA_SUPERKEY={self.device.sukey}; {cmdline}",
    timeout=self.timeout)
```

Nothing is quoted. It works today because every value the CLI sends is a bare hex number
with no spaces — but a value with a space would split into two arguments, and the docstring
says that cannot happen. Recorded because the docstring is a **false guarantee**, and the
project's style is to put the guarantee in the comment.

---

## What was NOT found

* `hooker/hunter.py`'s **control discipline** is the best in the package: `hunt()` refuses
  to `verify` without a control that must fire, and says why — "A breakpoint count of zero
  is ambiguous between 'this code is cold' and 'the probe is broken', and that ambiguity is
  how a whole 66MB engine was reported as never executing."
* `hooker/profile.py`'s `record()` raises when simpleperf reported no samples rather than
  returning an empty profile, and the `rm -rf` → `mkdir -p` change is explained: the
  earlier `rm -rf` deleted every earlier profile, so a baseline was destroyed by its own
  variant and "produced no rows" was the same answer as "no rows".
* `hooker/regions.py`'s `classify_perms` and `RegionMap.parse` are careful about the
  `r--`/`r-x`/`rw` ordering, and `ModuleMap.parse`'s docstring explains the exact
  mistake it avoids (taking the minimum over only the executable and writable mappings
  yields the text segment, not the module).
* `hooker/kpm.py`'s `write_reg` range-checks the register index **before** narrowing, and
  the comment records the bug that motivated it: `write_reg <addr> 4294967296 <val>`
  became reg 0 and wrote x0, "which is the register a caller was trying NOT to touch".
* `hooker/ptraceleave.py`'s `landed()` matches `ONLEAVE_LANDED` and nothing else, and
  records the run that printed "ok the CALLER received the written return value
  ONLEAVE_MISSED at call 65535" and reported `all pass`.
