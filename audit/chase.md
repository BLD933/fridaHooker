# Findings in `hooker/watch.py` — the chase and exit parsers

**Eight of the nine are fixed.** Each finding names the file and line, the defect, and the
failure it causes.

Five of these are **confirmed wrong answers**, each reproduced offline in this report.

**Every fix here is verified against the device's own output, not against a hand-written
string.** `audit/verify_parsers.py` takes the printf formats out of `rdbt.c` and
`rdmulti.c`, compiles them, RUNS them, and feeds the resulting bytes to the parser -- and
then re-introduces each of the eight original bugs into a copy of the real source and
requires the same check to FAIL on it. A check that has never failed proves nothing, and
a mutant that is a hand-written stand-in would prove nothing either, so the mutants are
the real file with one line changed.

**Findings 7 and 8 were found by reading `rdbt.c` against the device's own output, and
both are verified ON THE DEVICE** -- `via_check.py` runs the live probe against `btvia`,
a fixture built for them because no existing fixture could reach the code in question.

---

## 7. `_parse_chase` DROPS every field of a via chain -- the device prints that level with NO type

**File:** `hooker/watch.py`, line 1370. **Severity: high. CONFIRMED ON THE DEVICE. FIXED in `6a1f5c2`.**

The device prints a chase's FIRST level as:

```c
printf("\n    +%#llx u64 %#lx", ...);      /* rdbt.c:562 -- offset, TYPE, value */
```

and its SECOND level -- the one reached by following a pointer out of the struct -- as:

```c
printf("\n      +%#llx %#lx", ...);         /* rdbt.c:584 -- offset and the RAW BYTES */
```

**There is no type token on the second level.** It prints the bytes it read, not a
decoded number, so it has nothing to name them with. The two levels are DIFFERENT
SHAPES, and the difference is invisible in the output: the second level's line is
indented further, and that is all.

The parser had ONE pattern for both:

```python
m = re.match(r"\+?(0[xX])?([0-9a-f]+)\s+(u8|u32|u64|f32|f64)\s+"
             r"(0x[0-9a-f]+|-?[\d.]+)", s)
```

which requires a type. It matched the first level and **silently dropped every field of
the second**.

**The consequence was not a crash.** The chase entry was present, the base was
retargeted to the pointer's target, the `via` line was there -- and the field list was
simply EMPTY. So `@via=`, the entire point of the pointer-following, produced no usable
field, and the result looked like a chase that read nothing.

**Measured on the device, 2026-10-20**, against `btvia` (see the fixture note below).
The device's own output:

```
  chase x8 = 0x5729406190
    +0 u32 1447119170
    +0x8 u64 0x57294061b8
    +0x10 u32 8
    +0x14 u32 200
    +0x18 u8  200
    +0x20 f64 0.500000
    via +0x8 -> 0x57294061b8
      +0 0x4e4e4552
      +0x8 0x1234
      +0x10 0xc8
      +0x14 0xccbbaac8
      +0x18 0
```

and with the OLD parser, run live:

```
  ok   the via-level fields SURVIVED the parse (0 of them)      <-- FAIL
```

The fix gives the via level its own pattern, and records the value with the type `"raw"`
-- because the type is **not on the wire**, and inventing one would be a claim the
device never made. A u64 and an f64 have the same eight bytes; only the caller knows
which it meant.

**And the value is always hex on that level**, whatever the declared type was, because
it is the raw bytes printed with `"%#lx"`. A zero prints as `"0"`, so the pattern takes
that form too.

### Why no existing fixture could catch this

`btshape`'s struct has **no pointer field at all**, and `btgated`'s `sink` is a plain
`unsigned long` with nothing to point at. The second level of a chase is therefore
**unreachable** from every fixture that existed -- so the bug sat in the code that
nothing tested.

`btvia.c` is the fixture that closes it: an outer struct holding a pointer to an inner
struct, with the inner struct's magic at offset +0 (a value that cannot be satisfied by
accident) and a `u8` of 200 at +0x14 (a value that distinguishes decimal from hex).

**And the verifier had the same blind spot.** `assert_via()` built the via level out of
the FIRST level's format -- `fmts["U64"]`, the typed one -- so the check that was
supposed to prove the via chain worked never exercised the shape the device actually
prints. It now lifts the real format (`"\n      +%#llx %#lx"`) and uses it, and there
is a seventh negative control that puts the drop back.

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

## 8. The device reads a chased field at DIFFERENT WIDTHS at the two levels of a chase

**File:** `rdbt.c`, lines 528 and 578. **Severity: high. CONFIRMED ON THE DEVICE. FIXED in `6a1f5c2`.**

This one is on the DEVICE side, and it was found by reading `rdbt.c` against the
device's own output while fixing finding 7 above.

The two levels of a chase each computed the width of a field, and they **disagreed**:

```c
/* the first level */
int width = (c->f[i].type == T_F64 || c->f[i].type == T_U64) ? 8 :
            (c->f[i].type == T_F32 || c->f[i].type == T_U32) ? 4 : 1;

/* the second level */
int width = (c->f[i].type == T_F64 || c->f[i].type == T_U64) ? 8 : 4;
```

The first level knows a `u8` is **one** byte. The second level thought everything that
is not a double or a `u64` is **four** bytes wide. So a `u8` chased through a pointer
came back with three bytes of whatever followed it in the struct:

```
  the field is the single byte 0xc8, and the three bytes after it are 0xaa 0xbb 0xcc

  OLD rdbt:   +0x14 0xccbbaac8      <-- 3434851016
  NEW rdbt:   +0x14 0xc8            <-- 200
```

**Measured on the device, old binary against new, on the same run of the same
fixture.** The old `rdbt` is `f985b4e5bc03a45ac8a01dd1192044b0` and the new one is
`1142a92a352c86e4cf5621fce0952480`; `via_check.py` checks the md5 of the binary it is
about to use, because a `cp` of a host path inside a device shell copies nothing and the
"old" run then silently used the new binary. That happened once while writing this
report, and it read as a measurement.

**And the output could not show you the widths differed**, because the two levels print
different shapes -- the first a decoded number with its type, the second the raw bytes.
A disagreement between them produced a value that was not wrong-looking; it was a value
from somewhere else entirely.

**The fix is one function**, `chase_width()`, used by both levels, so they cannot drift
apart again. `audit/verify_parsers.py` checks the source for that: every `int width =`
must be a call to `chase_width`, and there is an eighth negative control that puts the
two-level disagreement back into the real `rdbt.c` and requires the check to fail.

**Why this matters more than it looks.** The via level is exactly where a struct is
followed into memory the caller did not describe, and a wrong width there does not read
as a wrong width -- it reads as a plausible number. `0xccbbaac8` is a perfectly ordinary
u64.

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

---

## 9. Three live checks were running against a STALE fixture and reported the wrong thing

**Severity: medium. FIXED in `6a1f5c2`.**

Not a parser defect, but it is here because it is the same failure twice over, and it
is the one this project has paid for most often.

`exit_check.py`, `typed_bt.py` and `chase_bt.py` each ran against a `btshape` or
`btgated` **binary on the device that was older than the source**. The Makefile says
why that matters, in the rule it was written to enforce:

> "a probe that is not built by `make` is one whose binary can be older than its source,
> and an older binary that still works is indistinguishable from a correct one."

And it was not enforced, because **the fixtures had no `make` target at all** — the same
omission that `build_verify.sh` was written to catch for `rdwatch` and the four probes
beside it.

What it produced:

| check | what it reported | what was true |
|---|---|---|
| `exit_check.py` | "the exit was missed" | it armed at `spin()`, which is an **infinite loop** and never returns. The fixture grew `oneshot()` -- a function that *does* return -- and this script was never updated. |
| `exit_check.py` | "the entry never fired" | it read `nm` from the **bare** `btshape` in the tree, a stale leftover from an older layout, so the addresses were wrong by a constant. |
| `typed_bt.py` | "btshape did not start" | it never created the FIFO `btshape` gates on, and never released the gate -- so it waited forever for a line that `spin()` prints from inside a loop it never reached. |

Each of these reads as a **finding about the mechanism**, and none of them was one.

**The fixes:**

* `make fixtures` builds `btvia`, `btshape` and `btgated`, and `arm64_bins` includes
  them, so they cannot go stale again. `build_verify.sh` checks all three.
* `exit_check.py` arms at `oneshot()` -- the function that returns -- reads `nm` from
  `btshape_arm64`, and starts the fixture in its `exit` mode so `oneshot()` is actually
  called.
* `typed_bt.py` creates the FIFO and releases the gate.

**And the device's stale binary was replaced**: `btshape` on the device was
`18b4dcdedb37e3bb5a8ed0df7adfa1fd` and the one built from this tree is
`db82ff3eb4a45fad6dd818458590e3f2`.

This one is worth stating as a rule, because it is the cheapest of the failures and
the most expensive to read: **a check that reports a failure is not necessarily
reporting a defect.** Three of them were reporting that the check itself was out of
date.

---

## What was verified ON THE DEVICE, and how

Three live checks, all against the real phone, all with the same discipline the
offline verifier uses: **the check must fail against the old code.**

| check | what it proves | old code |
|---|---|---|
| `via_check.py` | the second level of a via chain is read; a `u8` through a pointer is ONE byte; a decimal value is decimal; a function that returns ZERO reads as zero | **FAILS** — "the via-level fields SURVIVED the parse (0 of them)", and the `u8` reads `0xccbbaac8` against the old device binary |
| `ball_chase.py` | the game's own ball struct, chased on a live table, including a via chain through the ball-pointer array | **FAILS** — "the via level produced fields (0 of them)" |
| `exit_check.py` | a function that returns a known address has that address in `x0` at the caller's resume address | — (it was failing for a different reason; see finding 9) |

`ball_chase.py` is the one worth the most, because it runs on the game's own data:

```
  x26 = 0x783323e708
        +0x0010 f64  136.0          <- the halfwidth: the validator
        +0x0020 f64  -63.5          <- the cue ball's position
        +0x0040 f64  3.800475       <- the radius
        +0x00a4 u32  1              <- state
        +0x00a8 u32  0              <- ball index
    via +0x0010 raw  4638989091168321536    <- 136.0's IEEE-754 bits
    via +0x00a4 raw  1
    via +0x00a8 raw  0
```

and, through the array's element 10:

```
  ok   the via chase at +0x50 reached the ball with index 10 (0x75659bab88 vs 0x75659bab88)
  ok   the ball with index 10 reads 10, not 16 (got 10)
```

**That last line is finding 1, closed on the game's own data.** `ball_index` lives at
`+0xA8` and reads 0..15; read in the wrong base, indexes 10..15 come back as 16..21.
Index 10 is the first one where the two bases differ, and it now reads **10** — through
a via chain, on a live table, with the pointer matching the game's own snapshot.

Two things had to be right for that, and both were wrong at first:

* **the via level had to be parsed at all** (finding 7), and
* **the arming had to be one instruction past the load.** The fetch is
  `ldr x26, [x8, x27, lsl #3]` — the load IS the ball pointer — so a trap *at* that
  instruction reads the PREVIOUS iteration's `x26`. It came back as a halfwidth of
  `-0.0` and a state of `120`: a stale pointer, read as a wrong struct.
