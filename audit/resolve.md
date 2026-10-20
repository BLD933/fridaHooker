# Findings in the resolution layer and the public API

**Three of the six are fixed.** Each finding names the file and line, the defect, and the
failure it causes.

Two of these are **confirmed wrong answers**, reproduced offline in this report.

---

## 1. `SymbolTable.load` reads `"sites"`; the file writes `"_sites"` — so one site is silently dropped

**File:** `hooker/symbols.py`, line 98. **Severity: high. CONFIRMED. FIXED in `4ca7254`.**

```python
merged = dict(doc.get("symbols") or {})
merged.update(doc.get("sites") or {})     # <-- "sites"
```

and `symbols.json` has:

```
keys: ['_comment', 'build', 'symbols', '_sites']
_sites keys: ['_comment', '0x3A95224']
```

So `doc.get("sites")` is **`None`**, the merge is a no-op, and the one site the file
carries —

```
0x3A95224  ball_loop_caller
```

— is **silently dropped**. Measured:

```
>>> t = table()
>>> len(t._sites)
12                       # the 12 function entries, no site
```

The `sites` mechanism exists precisely for this: the file's own `_sites` comment says

> "Addresses that are a point INSIDE a function rather than its entry -- a specific
> instruction worth naming when a frame lands on it. The walker resolves these through
> the same table as entries; they are listed so a name can be given at the instruction
> rather than at whatever function happens to contain it."

**The failure:** a frame landing at `0x3A95224` resolves to the nearest entry **below**
it, which is `0x3A94F50 = ball_fetch`, reported as **`ball_fetch+0x2d4`** — the enclosing
function, not the named instruction. That is the exact failure the site was added to
prevent, and it is a wrong *function name* attached to an address, which is this project's
worst failure class.

**Two things make it survivable today, and neither is a defence:**

* `symbols_diff.py` reads `_sites` **correctly** — it has its own parser
  (`{k: v for k, v in (tab.get("_sites") or {}).items() if not k.startswith("_")}`). So the
  diff tool sees the site and the loader does not, and the diff reports agreement.
* The loader's `sites` argument is a **constructor parameter**, so a caller that passes
  `sites=` explicitly gets the right table. Only the **file** path loses it.

**The fix:** read `_sites`, and skip the `_comment` key (which is a list, and would make
`int("_comment", 16)` raise):

```python
merged.update({k: v for k, v in (doc.get("_sites") or {}).items()
               if not str(k).startswith("_")})
```

---

## 2. `Hook.refresh()` does not clear `self.tid`

**File:** `hooker/hook.py`, line 86. **Severity: high. CONFIRMED. FIXED in `4ca7254`.**

`refresh()`'s docstring says: "Forget the cached pid and base -- call after the target
restarts. **Every address in this project is per-process, so a relaunch invalidates all
of them.**"

It clears `_pid`, `_base`, `_modules`, `_regions` and `memory.pid`. It does **not** clear
`self.tid`, which is set in `__init__` (line 58) and is a per-process identifier.

`self.tid` is used by `watch_here` (line 348, 355), `capture_at` (line 372-375),
`exit_at`, and `capture_multi`. All of them call `self.device.require_tid(self.tid)`
first — and `require_tid` checks that the tid **exists**, not that it is the right thread.

**The failure scenario:** the game relaunches. The new process allocates thread ids from
the same counter, so the **old tid number is often reused by a different thread** in the
new process. `require_tid` passes — the tid exists — and the probe arms on a thread that
is not the physics thread. Every measurement is then about the wrong thread, with no
error anywhere.

The project's own memory note says it outright: *"Engine thread is MCRenderer, not the
pid — tid changes per launch."*

**The fix:** `self.tid = None` in `refresh()`. It costs nothing: the tid is rediscovered
by `thread_reaching()` on the next use.

---

## 3. `Gate.__enter__` raises without releasing the gate

**File:** `hooker/gate.py`, line 43. **Severity: high. FIXED in `4ca7254`.**

Already recorded in `gate.md` finding 1. Repeated here because it is the highest-severity
item in the API slice, and because the reasoning is worth stating once, plainly:

```python
self.hook.device.hold_byte(pid, self.addr, self.value, self.secs)
time.sleep(self.settle)
now = self.hook.memory.read_byte(self.addr)
if now != self.value:
    raise RuntimeError("the gate byte at ... did not stick: ...")
```

Python calls `__exit__` only if `__enter__` **returned successfully**. When `__enter__`
raises, `__exit__` is not called — so neither `stop_holdbyte()` nor the restore of the
original byte happens. The holder keeps rewriting the game's memory at ~460k writes/s
until its own `SIGALRM` fires (`secs`, default **600**).

The raise fires exactly when the gate failed to stick, which is when the cleanup matters
most. And the UI-thread watchdog kills the game if it is frozen for more than ~3.5 s.

---

## 4. `Resolver.resolve()` returns an `offset` computed against a different base than the name it returns

**File:** `hooker/resolver.py`, line 341. **Severity: medium.**

```python
if self.curated is not None and engine_base is not None:
    name, delta = self.curated.lookup(addr, engine_base)      # engine_base
    if name:
        return Resolved(name=name, module=m,
                        offset=addr - mod.base if mod else addr - engine_base,
                        source="curated", delta=delta)
```

The **name** is resolved against `engine_base` (the start of the `r-xp (deleted)`
mapping). The **`offset`** field is computed against `mod.base` — the module's **lowest**
mapping, which for a normal ELF is the `r--p` header segment, not the text segment.

`hooker/modules.py`'s `ModuleMap.parse` docstring says why that distinction matters:

> "The base of a module is recorded from EVERY mapping, including the r--p ones that are
> then dropped. That ordering matters and getting it wrong is invisible in the output
> while making every offset wrong: a library maps r-- (headers) then r-x (text) then rw
> (data), so keeping only r-x/rw and taking the minimum afterwards yields the TEXT
> segment, not the module. Every offset printed would then be short by the header size."

So for the engine — one big `r-xp (deleted)` mapping — `mod.base` and `engine_base`
coincide, and the two are the same number today. **But they are different concepts, and
the coincidence is not written down.** On a build where the engine gains a header
mapping, every `offset` in a curated `Resolved` silently shifts by the header size while
the `delta` stays correct — so `offset` and `delta` would disagree, and only one of them
would be right.

**The fix:** compute the offset from the same base the name was resolved against, or
state in the docstring that the two coincide only for the engine's mapping layout.

---

## 5. `devexec.run()` writes a FIXED device-side script path

**File:** `hooker/devexec.py`, line 40. **Severity: medium. FIXED in `4ca7254`.**

`_push(cmd)` writes the command to a fixed path (`/data/local/tmp/hooks_run.sh`) and
pushes it to a fixed device path. Two overlapping `run()` calls race: the second push
overwrites the script the first is about to execute.

**The failure scenario:** `run("A")` pushes A; before its `adb shell` starts, `run("B")`
pushes B; then `run("A")`'s shell executes **B**. The caller gets B's output labelled as
A's.

This is the same class as the shared `/data/local/tmp/ps.bin` path in `predict_shot` — a
fixed path where a per-call unique name is what makes the operation safe.

**Not live today** in the shot pipeline, which does not use `devexec.run()` for its
device calls. Recorded because `devexec` is the module the project's own notes point at
for exactly this class of problem, and it has the bug.

---

## 6. `Resolver` is not wired into `Hook`

**File:** `hooker/resolver.py`, `hooker/hook.py`. **Severity: none — an observation.**

`Resolver` is used by `resolver_check.py` and the tests. `Hook` does not hold one, so the
symbol resolution a frame walk does is `hooker/watch.py`'s own `named_frames()`, with its
own symbol source.

Two symbol paths in one project is one more than there should be. Not a bug; a note for
whoever changes either.

---

## What was NOT found

* `hooker/resolver.py` **refuses to guess**: `Resolver._pick_engine`'s sibling
  `Device._pick_engine` raises with a list of what WAS there rather than returning 0, and
  the docstring says why: "returning 0 or a best guess is what makes every derived address
  silently wrong."
* The **curated** lookup is guarded correctly: it is skipped rather than silently
  mis-applied when the build's base is absent, with the reason spelled out — "an offset
  measured against the wrong base lands somewhere plausible in a different function,
  which is the failure this project has retracted four times."
* `hooker/symbols.py`'s `lookup` returns `None` for a delta past `max_delta` rather than
  the previous name: "Returning the previous name here would be a guess wearing a name
  tag."
* `hooker/modules.py` gets the module base right, and the docstring explains the exact
  mistake it avoids and how it is invisible in the output.
* `hooker/call.py`'s `gadget_in` re-checks the executable permission rather than trusting
  the grep, and says why: "relying on it means a maps string from any other source has its
  permissions silently ignored. A gadget in a readable-but-not-executable mapping is a
  jump into memory the kernel will refuse to run."
* `hooker/ptraceleave.py`'s `landed()` matches `ONLEAVE_LANDED` and nothing else, and
  records the exact line where the looser match printed "ok the CALLER received the
  written return value ONLEAVE_MISSED at call 65535" and the run reported `all pass`.
