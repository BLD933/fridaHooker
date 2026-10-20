# Findings in `hooker/watch.py` — the chase and exit parsers

**Six of the seven are fixed.** Each finding names the file and line, the defect, and the
failure it causes.

Three of these are **confirmed wrong answers**, each reproduced offline in this report.

**Every fix here is verified against the device's own output, not against a hand-written
string.** `audit/verify_parsers.py` takes the printf formats out of `rdbt.c` and
`rdmulti.c`, compiles them, RUNS them, and feeds the resulting bytes to the parser -- and
then re-introduces each of the six original bugs into a copy of the real source and
requires the same check to FAIL on it. A check that has never failed proves nothing, and
a mutant that is a hand-written stand-in would prove nothing either, so the mutants are
the real file with one line changed.

---

## 1. `_parse_chase` parses a DECIMAL value as HEX, because it tests the OFFSET's prefix

**File:** `hooker/watch.py`, line 1298. **Severity: high. CONFIRMED. FIXED in `4ca7254`, verified in `667d421`.**

```python
m = re.match(r"\+?(0[xX])?([0-9a-f]+)\s+(u8|u32|u64|f32|f64)\s+"
             r"(0x[0-9a-f]+|-?[\d.]+)", s)
if m:
    prefix, digits, typ, raw = m.groups()
    ...
    elif prefix:
        val = int(raw, 16)                  # u64 prints as 0x...
    else:
        val = int(raw, 10)                  # u8/u32 print in decimal
```

`prefix` is **group 1 — the OFFSET's** `0x` prefix. It is used to decide how to parse
**group 4 — the VALUE**.

And the offset's prefix is **always present**: `rdbt.c` prints the offset with
`printf("\n    +%#llx %s ...", off, typ)`, and `%#llx` always emits `0x` for a non-zero
offset. So `prefix` is `0x` for every field except one at offset 0 — which means **every
u8 and u32 value is parsed as hex**, although the device prints them in decimal.

The device-side formats, from `rdbt.c`:

| type | printf | example |
|---|---|---|
| u64 | `" %#llx"` | `0x1234` |
| u8 / u32 | `" %lu"` | `15` |
| offset | `" +%#llx"` | `0xa8` |

**Measured, reproduced in this report:**

```
+0xa8 u32 15   -> 21     (should be 15)
+0xa8 u32 10   -> 16     (should be 10)
+0x48 u8 200   -> 512    (should be 200)
+0x0  u64 0x1234 -> 4660 (correct by luck -- it IS hex)
```

**The concrete failure on this project's own struct.** `ball_index` is at `+0xA8` and
reads 0..15. It is decoded correctly for 0..9 and **wrong for 10..15**:

```
index  9 ->  9
index 10 -> 16     WRONG
index 11 -> 17     WRONG
index 12 -> 18     WRONG
index 13 -> 19     WRONG
index 14 -> 20     WRONG
index 15 -> 21     WRONG
```

So **six of the sixteen balls** report the wrong ball index when they are chased.
`hooker/types.py`'s `_ball_validator` checks `halfwidth` and `state`, and `state` (1 or 4)
happens to be single-digit and identical in both bases — which is exactly why this has
never been caught. The one field the validator checks that survives is the one that cannot
distinguish the two.

**The fix:** decide from the **value**, not the offset:

```python
if "." in raw:
    val = float(raw)
elif raw.startswith("0x") or raw.startswith("0X"):
    val = int(raw, 16)
else:
    val = int(raw, 10)
```

**The second half of the same bug.** The `+0` case: `%#llx` prints offset 0 as `"0"`, not
`"0x0"`, so `prefix` is `None` there — and the value `0x1234` is then parsed with
`int("0x1234", 10)`, which raises `ValueError`, so the field is recorded as `None`. The
existing comment in the code says this was fixed for the *offset*; the *value* half was
missed.

---

## 2. `_parse_chase` raises `TypeError` on any `via` line

**File:** `hooker/watch.py`, line 1300. **Severity: high. CONFIRMED. FIXED in `4ca7254`, verified in `667d421`.**

```python
cur = (m.group(1), int(m.group(2), 16), [])     # a TUPLE
...
if s.startswith("via "):
    ...
    cur[1] = int(m.group(1), 16)                # item assignment on a tuple
```

`cur` is a tuple, and `cur[1] = ...` is an item assignment. **Reproduced:**

```
>>> Watch._parse_chase("""
  chase x1 = 0x7f1a2b3c40
    +0x10 f64 136.000000
    via +0x8 -> 0x7f1a2b4d80
      +0x0 u64 0x1234
""")
TypeError: 'tuple' object does not support item assignment
```

A chase that follows a pointer through a `via` chain — which is the whole point of the
`via` machinery, and the thing `chase_spec` and `typed_bt.py` exist to exercise — **crashes
the parser** rather than returning a result.

The fix is a list instead of a tuple: `cur = [m.group(1), int(m.group(2), 16), []]`.

---

## 3. A chase of an UNMAPPED pointer parses as a chase that found nothing

**File:** `hooker/watch.py`, line 1290. **Severity: medium. CONFIRMED. FIXED in `4ca7254`, verified in `667d421`.**

`rdbt.c` prints two different refusal shapes:

```
printf("\n  chase x%d -- register is zero, nothing to follow", c->reg);
printf("\n  chase x%d = %#lx -- not mapped, not followed", c->reg, base);
```

The parser handles the first:

```python
m = re.match(r"chase (x\d+) -- (.+)$", s)
```

The **second** one starts with `chase x1 = 0x...`, so `re.match` — which anchors at the
start — matches the **first** pattern, `chase (x\d+) = (0x[0-9a-f]+)`. The `-- not mapped,
not followed` tail is simply not matched by anything, and the entry ends up as a chase with
an **empty field list**.

**Reproduced:**

```
>>> Watch._parse_chase("  chase x1 = 0x7f1a2b3c40 -- not mapped, not followed")
[('x1', 545899887680, [])]
```

The code's own comment says the point of the refusal handling is that "the register was
zero" and "the chase never ran" must not be the same empty list — and the unmapped case
produces **exactly** that empty list. A caller cannot tell "the pointer was not mapped" from
"the chase ran and every field failed to read".

**The fix:** match the refusal tails explicitly before the value pattern, e.g.

```python
m = re.match(r"chase (x\d+) = (0x[0-9a-f]+) -- (.+)$", s)
if m:
    cur = [m.group(1), int(m.group(2), 16), []]
    entries.append(cur)
    cur[2].append((None, "refused", m.group(3), False))
    cur = None
    continue
```

---

## 4. `_parse_exit` cannot see a return value of ZERO

**File:** `hooker/watch.py`, line 1246. **Severity: high. CONFIRMED. FIXED in `4ca7254`, verified in `667d421`.**

```python
m = re.search(r"x0=(0x[0-9a-fA-F]+)", line)
if m:
    r["ret"] = int(m.group(1), 16)
```

`rdbt.c` prints the return value with:

```c
printf("\n  exit: x0=%#lx (from frame %d at %#lx)", ...)
```

and **`%#lx` of zero prints `"0"`, not `"0x0"`** — the `#` only adds the prefix when the
value is non-zero. So the pattern `x0=(0x[0-9a-fA-F]+)` never matches a zero return, and
`ret` stays `None`.

The function's own docstring states the invariant it breaks:

> "MISSED IS DISTINCT FROM ZERO. ... reporting it as ret=0 would read as 'this function
> returns zero' -- the exact failure this project keeps paying for. So a miss leaves `ret`
> None and fills `why`, and a caller cannot mistake it for a reading."

A **genuine** zero return is precisely what gets confused with a miss — the opposite
direction from the one the docstring worries about, and the same confusion.

**The consequence, in `hooker/exit.py`:**

```python
out["ret"] = ex.get("ret")              # None
out["missed"] = bool(ex.get("missed"))  # False
if not res.fired:
    ...
elif out["ret"] is None and not out["missed"]:
    out["why"] = ("the entry fired but the device reported no exit sample. "
                  "See res.raw for what rdbt printed.")
```

So a function that **returns 0** is reported as **"the device reported no exit sample"** —
a harness failure, when the function returned a perfectly good zero. The value the caller
actually wanted is lost and replaced with a false accusation about the device.

**The fix:** match the zero too, and treat the presence of the `exit: x0=` line itself as
the evidence that a value was captured:

```python
m = re.search(r"x0=(0x[0-9a-fA-F]+|\d+)", line)
if m:
    r["ret"] = int(m.group(1), 0)
```

---

## 5. `_parse_multi` reports a TRUNCATED site as "armed, and the code did not run"

**File:** `hooker/watch.py`, line 958. **Severity: high. FIXED in `4ca7254`, verified in `667d421`.**

`_parse_multi` calls `self._parse(..., require_summary=False)` per site. With that flag,
the terminal `traps=<n> shown=<n>` line is **not required**, and when it is absent
`res.traps` keeps its default of **0** — with `res.armed` left **True**.

**That is the exact shape the project has been bitten by four times:** "armed, and the code
did not run". `_check_mapped` then runs on the site, finds the address in an executable
mapping, and reports `mapped=True` — "the code is there and did not run". A finding about
the code, manufactured from a truncated probe.

The whole-run gate in `trap_multi` only requires that **at least one** site produced a
summary:

```python
if not re.search(r"\btraps=(\d+)\s+shown=", out) and not every_site_refused:
    raise ParseError(...)
```

so a run where site 0 has a summary and site 1's block was cut off passes the gate and
reports site 1 as a cold address.

**The fix:** a per-site block with no summary should be `traps = -1, armed = False` —
the same treatment the no-block and refused cases already get, and the same treatment
`_parse` gives a single site when `require_summary=True`.

---

## 6. `Watch.count()` still returns the ambiguous bare 0 its docstring refuses

**File:** `hooker/watch.py`, line 1355. **Severity: medium. FIXED in `4ca7254`.**

Already recorded in `layers.md` finding 6. Repeated here because it is the same shape as
finding 5 above, one level up.

---

## What was NOT found

`hooker/watch.py` is the **best-written module in the package**, and the findings above
are the exceptions rather than the rule. Specifically:

* `WatchResult` models "armed", "mapped", "lost", "lapped", "complete" and "replay" as
  **separate fields**, each answering one question `traps` cannot. That is the discipline
  `hooker/parse.py` was written to enforce, implemented in the result type.
* `_parse_multi` keys results by the **requested** address rather than the echoed one, and
  says why: "a caller that asked about 0x4001 should not silently get a dict keyed 0x4000".
* `trap_multi` **raises** when asked for more sites than the device's pool, instead of
  letting the device refuse politely and hand back a partial answer.
* `check_watchpoint` explains that a misaligned data watchpoint does not fail — it "perf
  accepts it, allocates a ring, prints a banner, and then simply never fires" — and
  refuses it before the round trip.
* `count()`, `liveness()` and `hunter.hunt()` all refuse to proceed without a **control**
  that must fire, and say exactly why: "a zero from a broken probe is the failure this
  whole module is about."

The defects above are all in the **parsers**, not in the model's discipline. The model is
right; the parsers that feed it are not.
