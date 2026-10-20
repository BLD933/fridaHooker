# Findings in `memory.py`, `types.py`, `capture.py`, `recorder.py`

**Three of the six are fixed.** Each finding names the file and line, the defect, and the
failure it causes.

Two of these are **confirmed wrong answers**, reproduced offline in this report.

---

## 1. `_ball_validator` accepts a NaN halfwidth

**File:** `hooker/types.py`, line 176. **Severity: high. CONFIRMED. FIXED in `4ca7254`.**

```python
if abs(hw - 136.0) > 0.05:
    return (f"halfwidth reads {hw!r}, not ~136.0 -- this is not a ball struct. ...")
```

`abs(nan - 136.0)` is `nan`, and **`nan > 0.05` is False**, so the guard does not fire and
the struct is **accepted**.

**Reproduced:**

```
>>> _ball_validator({'halfwidth': float('nan'), 'state': 1})
None          # None means ACCEPTED as a valid ball
>>> _ball_validator({'halfwidth': float('inf'), 'state': 1})
"halfwidth reads inf, not ~136.0 -- this is not a ball struct."
```

`inf` is caught; `nan` is not. And the validator's own docstring says why this field is
the whole gate:

> "The halfwidth is the discriminator: 136.0 on this table, for every ball. Everything
> else in the struct is a plausible float whether or not the pointer is right, which is
> precisely why one field has to be the test."

A NaN halfwidth is exactly the case where the pointer is wrong, and it is the case the
test lets through. The device's chase prints floats with `%.6f`, and `-nan`/`nan` do not
match the parser's `-?[\d.]+` — so a NaN currently produces a **missing field** rather
than a NaN value, and the validator's `hw is None` branch catches that. **The hole is
reachable from any other source of a decoded float**, which is what `Struct.decode` is.

**The fix:** compare for equality with a tolerance instead of by `>`:

```python
if not (abs(hw - 136.0) <= 0.05):      # False for NaN
```

`not (nan <= 0.05)` is True, so a NaN is rejected.

---

## 2. `_ball_validator` rejects a ball that is IN FLIGHT

**File:** `hooker/types.py`, line 181. **Severity: high. CONFIRMED. FIXED in `4ca7254`.**

```python
st = got.get("state")
if st is not None and st not in (1, 4):
    return f"state reads {st}, not 1 (on table) or 4 (parked) -- wrong struct or build"
```

**`state == 2` means moving.** The project's own documentation says so, twice:

* `LIVE-PHYSICS.md`: "`state == 2` means moving, `state == 1` resting — the integrator
  branches on both, and the `+0xA0 == 9` test sits under the `state==1` arm."
* `STATIC-CROSSCHECK.md`: "`state 2 = moving, state 1 = resting` — `0x3b94644 cmp w19,#0x2`
  branches one way, `0x3b94644 cmp w19,#0x1` the other — **exact**."

**Reproduced:**

```
>>> _ball_validator({'halfwidth': 136.0, 'state': 2})
"state reads 2, not 1 (on table) or 4 (parked) -- wrong struct or build"
```

**The consequence:** a ball caught **mid-flight** — the most interesting ball to catch,
and the one every trajectory sampler wants — is rejected as "wrong struct or build". The
error message names the layout as the problem, which sends the reader looking for an
offset mismatch rather than at the state value they were about to read.

The validator is right to be strict about the halfwidth. It is wrong to be strict about
the state: `1` and `4` are the two states that mean "this ball is at rest on the table"
and "this ball is parked", but `2` is a **legitimate state of a real ball**.

**The fix:** accept `1`, `2` and `4`, and phrase the message about the states that are
actually impossible.

---

## 3. `ArgSpec.chase()` emits `i32`/`i64`, which the DEVICE rejects — and rejects the WHOLE spec

**File:** `hooker/types.py`, line 258 (and `Struct.spec()`, line 125). **Severity: medium
(latent). FIXED in `4ca7254`.**

```python
def chase(self) -> str:
    """The device-side spec: chase `arg_reg` for the struct's fields."""
    return f"{self.arg_reg}:{self.struct.spec()}"
```

`Struct.spec()` renders the **raw** field type:

```python
return ",".join(f"{f.off:#x}={f.type}" for f in sorted(self.fields, key=lambda x: x.off))
```

and the device's parser (`rdbt.c`, `type_of`) only knows five type names:

```c
if (!strcmp(s, "u8"))  return T_U8;
if (!strcmp(s, "u32")) return T_U32;
if (!strcmp(s, "u64")) return T_U64;
if (!strcmp(s, "f32")) return T_F32;
if (!strcmp(s, "f64")) return T_F64;
return -1;
```

and `parse_chase` **abandons the entire spec** on an unknown type:

```c
t = type_of(eq + 1);
if (t < 0) return -1;
```

**Reproduced:**

```
>>> ArgSpec(BALL, 'x1', 'site').chase()
'x1:0x10=f64,0x18=u64,0x20=f64,0x28=f64,0x30=f64,0x38=f64,0x40=f64,0x48=f64,0x70=f64,0xa4=i32,0xa8=i32'
```

The `i32` at `0xa4` and `0xa8` is not understood by the device, so **the whole chase is
dropped** — not just those two fields.

The correct renderer exists and is used: `ArgSpec.to_chase()` maps through `_device_type`,
which turns `i32` into `u32` and `i64` into `u64`. `watch.bt_trap()` calls `to_chase()`.

**So `chase()` is a broken public method that nothing calls** — `grep` finds no caller
outside `types.py` itself. It is latent, not live. Recorded because a public method that
silently produces a spec the device will reject is a trap for the next person who uses it,
and because `Struct.spec()`'s docstring ("Render for the device chase command") claims
exactly the thing it gets wrong.

**The fix:** `Struct.spec()` should render `_device_type(f.type)`, and `ArgSpec.chase()`
should be `to_chase()`'s string form.

---

## 4. `Memory.restore()` counts a write that never happened as restored

**File:** `hooker/memory.py`, line 401. **Severity: high. FIXED in `4ca7254`.**

```python
def restore(self, gold: dict, pid=None) -> int:
    """Write saved bytes back. Never raises -- cleanup that can fail is cleanup that
    will. Returns how many were restored."""
    n = 0
    for a, blob in gold.items():
        try:
            self.device.write_mem(self._pid(pid), a, blob)
            n += 1
        except Exception:
            pass
    return n
```

`n += 1` happens after `write_mem` **returns**, and `Device.write_mem` does not raise
when the device-side write fails — `procwrite` reports its failure on **stderr** and exits
non-zero, and `Device.sh` returns stdout with the exit status discarded. So a write that
did nothing is counted as restored.

The `try/except` is therefore **dead code** for the failure that matters, and the count
is a lie: `restore()` can return 16 for a table where 0 bytes went back.

**This is the same defect as finding 12 in `gate.md`** — a failed whole-rack restore is
invisible — seen from the other side.

**The fix:** `Device.write_mem` must check the command's exit status (and `Device.sh`
must surface it), or `restore()` must verify by reading back.

---

## 5. `Memory.read_struct` / `read_int32` trust `if b` where `b` is bytes

**File:** `hooker/memory.py`, lines 139-199. **Severity: low — verified correct.**

`read_byte` is `b[0] if b else None`, and `b'\x00'` is a **non-empty** bytes object, so it
is truthy. A zero byte reads as `0`, not `None`. This is the shape that *looks* like a
bug — `if b` on a bytes object tests length, not value — and it happens to be right
because `Device.read_mem` returns `None` or exactly `n` bytes.

**Recorded so nobody "fixes" it** into `if b != b"\x00"`.

---

## 6. `Memory.bind()` keeps the previous range when the maps read fails

**File:** `hooker/memory.py`, line 89. **Severity: medium. FIXED in `4ca7254`.**

Already recorded as finding 13 in `gate.md`. Repeated only because it is the same defect
as `devcheck.diagnose()`'s (finding 5 in `misc.md`): **an empty device read is read as a
fact.** `bind()` leaves `min_pos`/`max_pos` at the hardcoded default, and the caller
cannot tell that the range was never measured.

---

## What was NOT found

* `hooker/memory.py`'s `read_pointer_array` **and** `read_pointer_array_checked` are a
  deliberate pair, and the docstring of the lossy one says exactly where the loss is: "The
  stop is reported, not just performed. This returns a bare list, so a caller that only
  checks `len(out)` cannot tell 'the array had four entries' from 'the fifth slot could
  not be read'." The **caller** (`predict_shot.snapshot()`) is the one that gets it wrong —
  recorded in `gate.md` finding 14.
* `Memory.read_region` returns `None` for the whole region on a short read rather than a
  zero-padded buffer, and says why: "a padded buffer scans as real data and produces
  confident nonsense."
* `hooker/types.py`'s `_device_type` documents the signed→unsigned mapping and justifies
  it: "state is 1 or 4 and ball_id is 0..15, so neither is ever large enough for the sign
  bit to matter." (The claim about `state` is the one finding 2 above contradicts.)
* `hooker/capture.py` stores the **validity verdict** with the capture — "so a later reader
  sees what the tool thought of it AT THE TIME rather than re-deriving it from a parser
  that may since have changed" — which is the right instinct, even though it calls
  `result.valid()` without `regions`, so the stored verdict is the structural half only.
