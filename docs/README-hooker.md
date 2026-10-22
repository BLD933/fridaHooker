# hooker

Hardware-breakpoint hooking, profiling and function-calling for Android arm64
processes.

**40 exports.** General — nothing here knows what any particular game is; target
specifics live in `hooker/targets/` and are imported explicitly.

```python
from hooker import Hook

hook = Hook("com.example.game")
hook.tid = hook.thread_reaching(addr)        # a tid, never the pid
with hook.gate(byte_addr, 1) as g:            # hold a byte; verified before entry
    g.require()                              # cheap re-check; the gate can drop
```

---

## Contents

- [What it does, and what it refuses to do](#what-it-does-and-what-it-refuses-to-do)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [The five rules](#the-five-rules)
- [Examples](#examples) — one runnable file per feature
- [API by layer](#api-by-layer)
  - [`Device`](#device--adb-and-su)
  - [`Hook`](#hook--the-target)
  - [`Watch`](#watch--breakpoints)
  - [`Method`](#method--observation-with-a-control)
  - [`Memory`](#memory--typed-reads-and-writes)
  - [`Gate`](#gate--hold-a-byte)
  - [`Call`](#call--invoke-a-function-in-the-target)
  - [`SoFile`](#sofile--the-so-loader)
  - [`profile`](#profile--simpleperf)
  - [`HotRegionHunter`](#hotregionhunter--find-hot-code)
  - [`SymbolResolver`](#symbolresolver--read-a-packed-image)
  - [`Resolver`](#resolver--names-for-addresses)
  - [`Interceptor`](#interceptor--frida-shaped-hooks)
  - [`PtraceLeave`](#ptraceleave--text-free-writes)
  - [`Kpm`](#kpm--kernel-patch-bridge)
  - [Capture and replay](#capture-and-replay)
- [Device binaries](#device-binaries)
- [Errors](#errors)
- [Verification tiers](#verification-tiers)
- [What this cannot do](#what-this-cannot-do)
- [Testing](#testing)
- [The eight-ball-pool target](#the-eight-ball-pool-target)

---

## What it does, and what it refuses to do

Three mechanisms, and the difference between them is not a preference — it decides what
each one can be used for.

| | writes `.text` | latency | scope | when it applies |
|---|---|---|---|---|
| **perf** (`Watch`) | no | ~0.12 µs/trap, invisible to the target | every hit from arming on | reading |
| **KPM** (`Kpm`, `Interceptor`) | **yes** — plants a 4-byte `BRK` | ~µs, in-kernel | standing: every call | the only write that keeps up with a 700 Hz thread |
| **ptrace** (`PtraceLeave`, `Call`) | no | ~50 µs per stop, thread frozen | **one call** | a `.text`-free write, on a target you can slow down |

`perf_event_open` with `PERF_TYPE_BREAKPOINT` programs the arm64 debug registers. Nothing
is written to code and no signal reaches the target's userspace, which is why every *read*
here goes through it.

A hardware breakpoint **does not stop the thread** — the kernel consumes the exception and
execution continues. That single fact drives three things in this package: a write
through perf cannot be applied per-call, the KPM's write is standing rather than
per-call, and `PtraceLeave` and `Call` are the only routes to a per-call write without
touching code.

`perf_reg_value()` caps at `PERF_REG_ARM64_MAX` (33 = x0..x30, sp, pc). Float and SIMD
registers are not readable or writable through it — but they are through ptrace, which
serves `NT_PRFPREG` as a separate regset (528 bytes, measured).

---

## Requirements

- **Device**: rooted, `su` available. Developed and verified on a Samsung SM-A037G,
  kernel 4.19.191 (arm64).
- **Host**: Python 3.10+, `adb` on PATH, the Android NDK for the device binaries.
  `capstone` for disassembly, `aarch64-linux-gnu-{objdump,nm}` for packed images.
  `pyelftools` and `unicorn` for the `.so` loader's host-side tests.
- **Set the serial** if more than one device is attached — `Device` refuses to guess:

  ```sh
  export ADB_DEV=R9YRB07CKZH
  ```

- **Build the device binaries** before anything that probes:

  ```sh
  make arm64_bins
  sh scripts/build_verify.sh          # every binary at least as new as its source
  ```

  That second command is not ceremony. A probe that is not rebuilt still runs and still
  reports numbers; they are just the numbers the old binary produces.

---

## Quick start

```python
import hooker
from hooker.targets.eightballpool import hunt_engine, resolve_engine

hook = hooker.Hook("com.miniclip.eightballpool", serial="R9YRB07CKZH")

# 1. Find code that actually executes, verified by hardware breakpoint.
for region in hunt_engine(hook, secs=6):
    print(f"{region.center:#x}  {region.total_samples} samples  "
          f"verified={region.verified}")

# 2. Read what is there.
res = resolve_engine(hook, addr=region.center)
print(res["disassembly"])

# 3. Observe it, with a control that must fire.
w = hooker.Watch(hook.device)
r = w.trap(hook.thread_reaching(region.center), region.center, ["x0", "x1"], secs=8)
print(r.traps, r.slot_order, r.first())
```

---

## The five rules

Everything in this package follows from these. They are not style; each one is a
correction to a specific way a probe has lied.

### 1. A control that cannot fail proves nothing

Any conclusion of the form *"this did not fire"* requires an address that **must** fire.
Without one, a zero is ambiguous between "this code is cold", "the probe is broken", "the
thread is wrong" and "the process is gone" — and those need four different responses.

```python
w.count(tid, addr, control=known_hot)     # refuses to return a number it cannot trust
w.count_unchecked(tid, addr)              # the bare number, under a name that says so
```

`HotRegionHunter.hunt()` **refuses** `verify=True` without a control rather than defaulting
to one.

### 2. A profiler sample is not a trap count

They agree — measured — but they are different claims. Every address this package hands
back for arming has been verified with a breakpoint first.

### 3. A failed read is not a measurement of zero

Every parser in this package raises rather than defaulting. `ParseError` carries the raw
text, because the raw text is the only thing that says *which* failure happened.

```python
res = w.trap(tid, addr)
if res.traps == 0:        # a real measurement: the probe ran and found nothing
    ...
# a probe that never finished raises ParseError instead of reporting 0
```

### 4. A tid is not a pid

`perf_event_open`'s `pid` field wants a **tid**. A tgid is accepted and records nothing —
zero traps, no error, indistinguishable from code that never ran. On a single-threaded
process the two are equal, so the mistake is invisible until it isn't.

```python
dev.require_tid(pid)      # raises, and says whether it is a group or a dead process
```

### 5. An unclassified claim is a claim you cannot check

Every export carries a [verification tier](#verification-tiers), and a test fails and
**names** any export that no tier covers.

---

## Examples

Every feature has a runnable file in [`examples/`](examples/). They are numbered in the
order the layers stack, and each one is a complete program rather than a fragment.

| file | covers |
|---|---|
| [`01_device_basics.py`](examples/01_device_basics.py) | `Device`: shell, pid/tid, threads, reads, mapping questions, the three refusals |
| [`02_memory_and_gate.py`](examples/02_memory_and_gate.py) | `Memory`: typed reads, `bind()`, `save`/`restore`/`verify`; `Gate`: holding a byte |
| [`03_watch_and_method.py`](examples/03_watch_and_method.py) | `Watch`: traps, registers, `valid()`; `Method`: observation with a control |
| [`04_call_a_function.py`](examples/04_call_a_function.py) | `Call`: a park gadget, calling with int and float args, `load_so()`, `free()` |
| [`05_profile_and_hunt.py`](examples/05_profile_and_hunt.py) | `profile`, `HotRegionHunter`, `SymbolResolver` |
| [`06_recording_and_symbols.py`](examples/06_recording_and_symbols.py) | capture/replay, `SymbolTable`, `ModuleMap`, `RegionMap`, `Resolver` |
| [`physics_gate.py`](examples/physics_gate.py) | the whole shot-predicting flow, end to end |
| [`probe_sites.py`](examples/probe_sites.py) | batch-probing several addresses in one device pass |
| [`find_and_watch.py`](examples/find_and_watch.py) | finding a function by byte pattern, then watching it |
| [`methodology.py`](examples/methodology.py) | the measurement discipline, as assertions |

---

## API by layer

### `Device` — adb and su

```python
dev = hooker.Device(serial="R9YRB07CKZH")

dev.sh("id -u")                    # runs as root; the key goes on stdin
dev.pid_of("com.example.game")
dev.require_tid(pid)               # a tid, or a named error
dev.is_mapped(pid, addr, need="x") # is it in an executable mapping?
dev.is_mapped_or_gone(pid, addr)   # ...or treat a dead process as unmapped
dev.nearest_mapping(pid, addr)     # (lo, hi, perms) — for "you are 4KB stale"
dev.engine_base(pid)               # the unpacked image, by shape
dev.text_range(pid)                # its extent
dev.tasks(pid)                     # every tid
dev.threads_reaching(pid, addr)    # which threads hit it, busiest first
dev.read_mem(pid, addr, n)         # bytes, or None if unmapped
dev.write_mem(pid, addr, data)     # refuses a dict at the call
```

`is_mapped` **raises** when it cannot read the map. A `False` from it is a claim about an
address space that was actually read; "the process is gone" is a different fact, and
`is_mapped_or_gone` exists for callers who genuinely want them merged.

### `Hook` — the target

```python
hook = hooker.Hook("com.example.game", serial="R9YRB07CKZH")

hook.pid, hook.base, hook.tid      # resolved lazily, each raising rather than None
hook.modules, hook.regions         # ModuleMap / RegionMap

hook.find_function(bytes_pattern, verify=True)   # byte-pattern search over .text
hook.find_by_probe([addr, ...], control=ctl)     # try candidates, keep what fires
hook.thread_reaching(addr)                       # the tid running this, by CPU delta

hook.capture_at(addr, ["x0", "x1"])              # register dict at one hit
hook.exit_at(addr, depth=8)                      # entry + return value + frame chain
hook.capture_multi([a, b])                       # several sites, one arming
hook.capture_backtrace_multi([a, b], depth=16)    # callers, same trap window

hook.gate(addr, 1)                               # context manager, see Gate
hook.kpm()                                       # the kernel-patch bridge
hook.interceptor()                               # Frida-shaped hooks
```

### `Watch` — breakpoints

```python
w = hooker.Watch(dev)

w.trap(tid, addr, ["x0", "x1"], secs=8, n_want=1)   # execute breakpoint
w.trap_multi(tid, [a, b, c], secs=8)                # up to POOL_SIZE sites at once
w.backtrace_multi(tid, [a, b], depth=16)           # callers, same trap window
w.watch_data(tid, addr, length=8, mode="w")         # data watchpoint
w.bt_trap(tid, addr, depth=16, chase=...)          # frame walk + struct decode
w.sample(tid, addr, secs=12)                       # distribution, not just a count
w.liveness(tid, [a, b], control=ctl)                # counts, control enforced
w.count(tid, addr, control=ctl)                    # a count you can trust
w.count_unchecked(tid, addr)                       # the bare number
```

`WatchResult` carries `traps`, `regs`, `slot_order`, `frames`, `lost`, `lapped`,
`armed`, `mapped`, and:

- `.fired` — `traps > 0`
- `.complete` — the sample set is known to be whole (`lost`/`lapped` reported and zero)
- `.valid()` — *why not to believe it*, as a list of strings
- `.first()` — the first hit's registers, or `None` (never a fabricated zero)
- `.writer()` — for a data watchpoint, the instruction that faulted
- `.chain(base)` / `.named_frames(base)` — the backtrace, symbolized

`POOL_SIZE` is 6, read from `ID_AA64DFR0_EL1.BRPs` on the device rather than assumed.
It is a ceiling, not a target: every armed site traps the thread.

**`w.count()` requires a control.** The bare number lives at `count_unchecked()`, so
choosing the unverified option is a decision rather than a default.

### `Method` — observation with a control

```python
with hooker.Method(hook) as m:
    obs = m.observe(tid, addr, regs=["x1"], control=ctl)
    # raises Violation if the control is silent; returns None rather than a misleading 0

    obs = m.observe_multi(tid, [a, b, c], control=ctl)
    m.validate_filter(hits, control_result=ctl_hits)   # rule 5
```

`Observation` carries `fired`, `traps`, `control_traps`, `first()`, `values(reg)` and
`writer()`.

The `control` is an **address** known to fire. `HotRegionHunter.hunt()` takes a
`(tid, addr)` **tuple** instead, because it has to find the thread first; `Method` accepts
either spelling, so passing the wrong one is not a `TypeError` in the middle of a run.

### `Memory` — typed reads and writes

```python
mem = hooker.Memory(dev).bind(pid)

mem.read_ptr(addr)                  # raises on a failed read; None for out-of-range
mem.read_ptr_or_none(addr)          # None for BOTH, for array walks
mem.read_float64_array(addr, 4)     # one read, four values, exactly four back
mem.read_pointer_array_checked(base, limit=64)

gold = mem.save([a, b, c], size=0x180)   # raises if ANY address is unreadable
mem.restore(gold)                        # returns how many were restored
mem.verify(gold)                          # addresses that still differ
```

`bind()` takes the pointer range from `/proc/<pid>/maps`. Without it the range is a
hardcoded default, and a pointer walk can return **zero elements with no error** — the
first pointer read as a null slot and the walk stopped.

`save()` exists so you can put things back. It therefore **refuses** to return a snapshot
missing an address: a partial snapshot would restore silently and report success.
`save_partial()` is there when a partial snapshot is what you actually want.

### `Gate` — hold a byte

```python
with hook.gate(addr, 1) as g:
    g.require()          # raises unless still held
    g.is_held()          # cheap
```

Holding one byte can make a target simulate on demand. The gate **verifies its own hold on
entry** — a holder that silently failed produces measurements of a closed gate, which is
exactly the confusion this package exists to prevent. `__exit__` cannot raise, so the
mutation is always undone.

### `Call` — invoke a function in the target

```python
with hooker.Call(dev, pid=pid, tid=mcrenderer) as c:
    c.gadget_in(region=(engine_base, engine_hi))   # a park gadget inside the target
    c.call(engine_base + 0x2C3D9C0)                # -> 26
    c.call(engine_base + 0x2BFF190, [8])           # -> 448, from `add x0,x0,#0x1b8`
    c.call(fmul, [2.5, 4.0], fp=True)              # -> 10.0, args in d0/d1
```

Frida's `NativeFunction`, and the only way to run a function in the target without writing
code. The function runs **for real** — real heap, TLS and globals; its side effects are
real. Only where it returns to is redirected: `x0..x7` = args, `x30` = a branch-to-self
gadget, `PC` = the function.

**The gadget has no default.** `x30` must point into the *target's* address space, so
`gadget_in()` scans for an aligned `b .` and **refuses** rather than guessing. Bound the
scan with `process_name=` or `region=` — for an unpacked image, which shows in maps as
`(deleted)`, `region=` is the only option that works. Alignment is not cosmetic: an
unaligned scan of one engine dump found 6982 hits for the `b .` word of which 4 were
instructions.

**Give it the working thread, not the UI thread.** This stops whatever thread it is handed.
A target with a main-thread liveness watchdog dies when its UI thread is frozen — measured
at ~3.5s on `com.miniclip.eightballpool`, with no ptrace involved.

`NT_PRFPREG` is saved and restored alongside `NT_PRSTATUS`. A float-heavy callee destroys
d0-d31 while returning the correct answer, so a tracer that restores only the GPRs corrupts
the target's arithmetic invisibly.

Costs thread-stop latency per call, bounded by the poll interval (2ms). Cheap for reading a
value; ruinous in a hot loop.

### `SoFile` — the `.so` loader

```python
so = hooker.SoFile("/tmp/payload.so")
so.symbols["add3"]        # the symbol's vaddr
so.span                   # how many bytes the loaded image needs
so.needs()                # the symbols it imports -- what a resolver must supply
so.relocate(base, resolve) # the 8-byte writes that fix it up
so.layout(base)           # {address: bytes} to write
```

A `.so` is not a flat blob. Its segments have distinct virtual addresses, its image must
be sized by `memsz` (the `.bss` tail is in the last segment), and its imports need their
addresses written into the GOT before they can be called.

**The load base is the mapping start MINUS the mapping's file offset** — not the mapping
start. On this device's libc the gap is `0x48000`, and using the mapping start put a live
call into the middle of unrelated code.

An unresolved import is **refused**, not skipped: a GOT slot left pointing at the dynamic
resolver jumps into a function that is not there. An unsupported relocation type is
**named**, not ignored.

`Call.load_so()` does the device half; `SoFile` is the arithmetic, and is proven on the
host by executing a relocated library in Unicorn (`tests/test_so.py`, including a mutation
test that shows the relocations are load-bearing).

### `profile` — simpleperf

```python
from hooker import profile as P

prof = P.profile(dev, pid, secs=8)                  # whole process
prof = P.profile_thread(dev, pid, tid, secs=8)      # one thread, via -t
prof = P.profile_variant(dev, pid, event="cache-misses", freq=4000)

prof["mappings"]    # [{lo, hi, perms, name, samples, mbytes}, ...]
prof["hot_pcs"]     # [(addr, samples), ...]
prof["per_tid"]     # [(tid, samples), ...]
prof["unattributed"]# samples whose DSO had no mapping -- reported, not dropped

P.report_vaddr(dev, prof["path"])            # hot OFFSETS per DSO, for a packed image
P.callers_of(dev, pid, addr, prof["path"])   # needs a callgraph recording
```

`record()` validates before any round trip: `freq` and `period` are mutually exclusive, and
an unknown event or callgraph method raises rather than reaching the device and returning
an error nobody can parse.

**Events** come from `simpleperf list` on the target: `cpu-cycles`, `instructions`,
`cache-misses`, `branch-misses`, the `L1-*` family, and others. `VALID_EVENTS` is the list
actually reported.

**Callgraphs**: `dwarf` is the default because `--call-graph fp` produced *zero* callchain
blocks on this device. `fp` is still selectable. `report-sample` emits no chains at all
unless `--show-callchain` is passed — measured, 0 blocks in 107,396 lines from a binary
that has frame pointers.

**Read-only.** simpleperf only reads counters; nothing is armed, nothing is written, and
`TracerPid` stays 0 throughout.

### `HotRegionHunter` — find hot code

```python
h = hooker.HotRegionHunter(dev, pid)

tid = h.busy_thread()                 # largest CPU-tick DELTA, not cumulative
regions = h.hunt(tid=tid, secs=8, top=3,
                 control=(tid, libc_free))
```

`hunt()` profiles several events (default `cpu-cycles` + `instructions`), keeps the
addresses they **agree** on, clusters them within 256 bytes, and verifies each region with
hardware breakpoints behind the control.

An address hot in one event is usually an artefact of that counter. One hot in several is
hot in a way that matters.

A region the profiler saw and the probe does not is returned with `verified=False` rather
than dropped — *"the profiler and the breakpoint disagree"* is a finding.

`HotRegion` carries `center`, `addresses`, `total_samples`, `per_event`, `traps`,
`verified`, `dso` and `mapping`.

### `SymbolResolver` — read a packed image

```python
r = hooker.SymbolResolver(dev, pid)
r.dump(mapping=r.find_mapping(over_mb=30, deleted=True))

r.facts()["sections_usable"]     # False for a packer image
r.can_resolve_symbols()          # False, and says so

r.disassemble(addr, size=0x100)  # runtime addresses, not file offsets
r.prologue_scan(addr)            # {"entry": ..., "confidence": ...}
r.find_preceding_branch(addr)    # a branch target IS an entry point, by construction
```

A loader maps `PT_LOAD` segments and never writes section headers, so a memory dump has
program headers and nothing else. On a packer-unpacked image: `objdump` and `nm` both
refuse it, and the dynamic symbol table is unreachable because its file offset lies past
the end.

Disassembly still works, via `-b binary -m aarch64` — the executable segment has
`vaddr == offset == 0`, so an address is a disassembly start. `prologue_scan` reports a
**confidence**, because a prologue is a resemblance and a branch target is a construction;
neither is a measurement until a breakpoint at the candidate agrees.

### `Resolver` — names for addresses

```python
res = hooker.resolver(device=dev)
res.set_device(dev)
r = res.resolve(addr, engine_base=base)
r.resolved()      # bool
r.label()         # a human name, or a stated reason there is none
res.notes()       # what the resolver knows and does not

res.pull_library(path)   # cache a .so for symbol lookups
res.load_ghidra(path)    # load a Ghidra export
res.chain(frames)       # symbolize a backtrace
res.format_chain(frames)
```

`LibSymbols` is one library's symbol table: `len()`, `lookup(offset, max_delta)`. It is
built from a file by pyelftools with an `nm` fallback, and an **empty table with a stated
reason** rather than an exception — "this library is stripped" and "my tool crashed" are
different and only one of them is useful.

### `Interceptor` — Frida-shaped hooks

```python
ic = hook.interceptor()                    # or hooker.Interceptor(hook)
ic.attach(func, on_enter=my_hook, on_leave=None)
```

`on_enter(args)` and `on_leave(retval)` — the shape a Frida script expects. Requires the
KPM module resident, and **writes `.text`**: the BRK+XOL engine plants a 4-byte `BRK` via
`access_remote_vm(FOLL_WRITE|FOLL_FORCE)`. Standing, not per-call.

`Invocation` carries `set_arg(index, value)` and `set_retval(value)`.

### `PtraceLeave` — `.text`-free writes

```python
with hooker.PtraceLeave(device=dev) as p:
    p.start_target(binary, remote)
    p.arm(return_value=0xfeed0000cafe, on_enter=0xfeed0000cafe)
    p.landed()          # the TARGET's own comparison
    p.text_unchanged()  # (before, after) hashes
```

The only route to a register write that does **not** touch code. The write lands on **one
call**, because the thread is stopped inside the trap with the live `struct pt_regs` — a
hardware breakpoint would have applied it to every subsequent call.

Costs one ptrace stop per instruction. That is for *control*, not observation.

**It is exposed.** An attach shows as `State: t (tracing stop)` and `TracerPid: <pid>` in
`/proc/<pid>/status`, as root and as an ordinary shell. On this build the game did not
act on it — but AWAKE records `TracerPid` as one of Appdome's anti-debug signals, so
treat that as unproven rather than as safe.

### `Kpm` — kernel-patch bridge

```python
kpm = hook.kpm()
kpm.status()
kpm.arm(pid, "symbol"); kpm.write_ret(addr, value); kpm.write(addr, 0, value)
kpm.detach()          # RELEASE YOUR RULES
```

**Writes `.text`.** Two rules per exit-capture, and the pool is small — a leaked rule
makes every later probe read `NOT ARMED`. `detach()` before re-attaching.

### Capture and replay

```python
rec = capture_live(dev, tool="rdwatch", raw=raw, addrs=[addr], tid=tid)
path = save_recording(rec, "/tmp/cap.json")   # a RECORDING (raw text)

result = replay(path)          # one site -- takes a path or a dict
results = replay_multi(path)   # several
```

`capture_live` returns a **recording** — a dict of raw text — and `save_recording` writes
one. `save_capture`/`load_capture` are the other pair: they write and read a **parsed**
`WatchResult`. Mixing the two is a `TypeError`.

A replay is **not a measurement** and must never be reported as one. It says only that
these bytes came out of a tool once; it cannot say the gate was held or the tid was right.
A replayed `WatchResult` carries `replay=True`, and there is deliberately no "replay this
and give me the answer" entry point.

The raw text is stored, not the parsed fields — so the thing under test is the *parse*,
and a fixture cannot drift from what the tool actually prints.

---

## Device binaries

Built by `make arm64_bins`. None is optional; a driver that pushes a binary which is not
in the build is running code that may no longer match its source.

| binary | what |
|---|---|
| `rdwatch` | one execute breakpoint, register capture |
| `rdwatchd` | data watchpoint |
| `rdbt` | x29 frame chain walked **inside** the trap window |
| `rdmulti` | up to 6 sites in one arming |
| `rdsample` | distribution over many samples |
| `tidscan` | one address across many threads |
| `procread` / `procwrite` | `/proc/<pid>/mem` access |
| `holdbyte` | byte-writer that outruns a 700 Hz target |
| `onleave2` | the `.text`-free hook itself (ptrace, single-steps `NT_PRSTATUS`) |
| `ptrace_onleave` | the older tracer behind `PtraceLeave`, kept as its reference |
| `pt_spin`, `pt_text` | its target, and the `.text` hasher that must be able to fail |
| `pt_call` | the `NativeFunction` primitive behind `Call` |
| `pt_target_call` | its control: four functions whose answers are known in advance |
| `pt_tolerate` | measures whether a target survives being traced |

`hooker/devexec.py` guarantees no probe outlives the script that started it. `timeout`'s
direct child is the shell `su` runs, so a probe is a **grandchild** it never signals — not
even with `-s KILL`. A leaked probe holds a thread's six execute-breakpoint slots for good.

---

## Errors

| exception | means |
|---|---|
| `ParseError` | device output did not match the grammar; carries the raw text |
| `MemoryReadError` | a read did not happen: unmapped, short, or the device said nothing |
| `ResolveError` | a dump or offset that cannot be resolved |
| `KpmError` | the module refused the command, or never answered |
| `PtraceLeaveError` | the ptrace hook could not arm or land |
| `CallError` | the call could not be made, or no gadget was found; never a default result |
| `SoError` | a `.so` could not be parsed or fixed up; carries its own reason |
| `StaleAddressError` | an address from a previous launch |
| `Violation` | a control was silent, so a measurement is void |
| `ValueError` / `RuntimeError` | argument validation, before any round trip |

All carry the raw failure. None of them defaults to a plausible value.

---

## Verification tiers

Stated per export in the package docstring, and **enforced**: a test fails and names any
export no tier covers.

- **Device-verified, multi-threaded target** — `Hook`, `Device`, `Memory`, `Watch`,
  `WatchResult`, `Gate`, `Method`, `Observation`, `Kpm`, `StaleAddressError`,
  `HotRegionHunter`, `HotRegion`, `SymbolResolver`
- **Device-verified, single-threaded loop** — `Interceptor`, `Invocation`, `PtraceLeave`,
  `PtraceLeaveError`
- **Device-verified, live game** — `Call`, `CallError` (arbitrary functions called on
  `com.miniclip.eightballpool`'s physics thread, arguments and return values exact, game
  alive and uncrashed afterwards)
- **Device-verified, and also host-verified by execution** — `SoFile`, `SoError` (the `.so`
  loader: parsed, relocated and *executed* in Unicorn on the host; loaded and called on
  the device)
- **Host-unit-tested only** — `SymbolTable`, `ModuleMap`, `RegionMap`, `mask_for`,
  `Violation`, `KpmError`, `capture_live`, `replay`, `replay_multi`, `save_capture`,
  `load_capture`, `save_recording`, `Resolver`, `LibSymbols`, `resolver`, `ParseError`,
  `MemoryReadError`, `ResolveError`

A green unit suite proves the logic is self-consistent. It does not prove the logic is
right about a phone.

---

## What this cannot do

Measured on this device, not inferred:

| | |
|---|---|
| `NT_ARM_HW_BREAK` | **ENOSPC** — a valid address gives ENOSPC, address 1 gives EINVAL, so the kernel validates before consulting slots. The execute pool for ptrace is empty. |
| Float/SIMD through perf or the KPM | `perf_reg_value()` caps at x30; `struct pt_regs` has no `d0`. **ptrace's `NT_PRFPREG` can** (528 bytes) — and this package does expose that read. |
| Per-call KPM writes | impossible: a hardware breakpoint does not stop the thread, so a write through it is standing. |
| Undetectable ptrace | not possible. `TracerPid` is visible to root and to an ordinary shell. |
| Symbols in a packed image | unreachable on this build — section headers past EOF, dynamic table past EOF. Use disassembly. |
| More than 8 KPM rules | the pool is small and leaks are silent. `detach()`. |
| Freezing a main thread | kills this game in ~3.5s, with no message. Use the physics thread. |

---

## Testing

```sh
python3 -m pytest tests/ -q          # host suite
sh scripts/build_verify.sh                    # binaries current
python3 checks/parser_device_check.py        # the parser contract, on hardware
python3 checks/tool_check.py                 # Device, Hook
python3 checks/tool_check2.py                # Watch, KPM writes, Memory
python3 checks/tool_check3.py                # PtraceLeave
python3 checks/tool_check4.py                # the remaining exports
sh scripts/call_check.sh                      # the .so loader, against a known-answer target
sh scripts/tolerance_check.sh                 # whether a target survives being traced
```

Every driver **proves its probe before believing a result**: it reads a known-hot address
and a known-dead one, and aborts rather than summarising unmeasured numbers.

---

## The eight-ball-pool target

`hooker/targets/eightballpool.py` is the worked example, and it carries the record of
getting there wrong.

```python
from hooker.targets.eightballpool import PhysicsGate, hunt_engine, resolve_engine

with PhysicsGate(hook) as g:
    cue = g.cue()             # leftmost on-table ball, by POSITION
```

- `BALL` in `hooker/types.py` is validated by `halfwidth == 136.0` at `+0x10`, which is
  what makes a wrong struct fail instead of pass.
- `hunt_engine()` finds the hot code and verifies it by trap. It exists because
  `STEP_OFF = 0x3A94DD4` **went stale**: that function traps 239 times in four seconds
  while the loop the profiler found traps 4.9 million in the same window, 2.2MB away.
  A correct probe pointed at the wrong function is not a broken probe.
- `resolve_engine()` disassembles it. On this build the hot loop reads
  `add x12, x12, #0x18` with `ldr x12, [x10, x11, lsl #3]` — a 24-byte stride over a
  pointer array, which is the ball iteration.
- `ball_id?` at `+0xA8` is marked **UNVERIFIED** and nothing depends on it. Sorting by an
  unverified field propagates a wrong order into every shot predicted from it.

---

## Scope

Written for offline analysis of applications you are authorised to test. The KPM routes
write to the target's `.text` and require a kernel module; the ptrace route is visible to
the target. Know which you are using before you use it against anything that is checking.
