# hooker — Stealth Dynamic Instrumentation & Reverse Engineering for Android ARM64

[![Tests](https://img.shields.io/badge/tests-591%20passed%20(100%25)-brightgreen.svg)]()
[![Platform](https://img.shields.io/badge/platform-Android%20ARM64-blue.svg)]()
[![License](https://img.shields.io/badge/license-MIT-purple.svg)]()
[![Architecture](https://img.shields.io/badge/stealth-zero%20.text%20patches-orange.svg)]()

A high-performance, non-invasive dynamic instrumentation and reverse-engineering framework for Android ARM64 binaries (pure C, C++, Rust, Unreal, Unity, and custom engines). 

Unlike traditional dynamic instrumentation toolkits (such as Frida or Xposed) that inject large JavaScript runtimes, spawn conspicuous tracer threads, or overwrite executable `.text` with software trampolines (`BRK` / hook jumps), **`hooker`** operates purely through **hardware debug registers** (`perf_event_open`), **stealth Global Offset Table (`.got`) redirection**, and a **high-speed C daemon (`hookerd`)**.

Code integrity watchdogs (such as AppDome, SecNeo, Denuvo, and memory-mapping checksum scanners) see zero modifications to executable pages.

---

## Architecture Overview

```mermaid
flowchart TD
    subgraph Host ["Host Workstation (Python 3.10+)"]
        REPL["Interactive Shell (python -m hooker)"]
        Scripts["Analysis & Automation Scripts"]
        Core["hooker Python Package"]
        REPL --> Core
        Scripts --> Core
    end

    subgraph Transport ["Multiplexed Fast Transport"]
        Core -- "Unix Domain Socket (@hooker_sock via adb forward)" --> Daemon["hookerd (Root ARM64 C Daemon)"]
        Core -. "Fallback (adb shell su -c)" .-> ADB["Legacy AdbTransport"]
    end

    subgraph Device ["Android ARM64 Target Process"]
        Daemon --> Mem["/proc/<pid>/mem (pread64 / pwrite64)"]
        Daemon --> HWBP["ARM64 Debug Registers (perf_event_open)"]
        Daemon --> Ptrace["PTRACE_SETREGSET (NT_PRSTATUS & NT_PRFPREG)"]
        
        HWBP -->|Hardware Breakpoints| TargetCode["Live Target .text (Zero Bytes Modified)"]
        Ptrace -->|Call.call / NativeFunction| TargetHeap["Target Memory & Registers"]
        TargetHeap -->|SpeedHack| TargetGOT[".got Redirection (Writable rw-p Data)"]
    end
```

---

## Core Philosophy & Design Invariants

1. **Zero `.text` Modifications:**
   Traditional tracers insert 4-byte software breakpoints (`BRK #0`) or 16-byte jump trampolines into code. Mobile game integrity scanners periodically hash executable pages against the on-disk APK; when a byte differs, the process is instantly killed via `SIGKILL`. `hooker` programs the ARM64 hardware debug registers (`DBGBVR` / `DBGBCR`) via `perf_event_open`. Code pages remain byte-for-byte identical to disk.
2. **Zero Frida Footprint:**
   No injected `frida-agent.so`, no V8/QuickJS runtime, no named pipes, and no recognizable Frida thread names visible in `/proc/<pid>/maps` or `/proc/<pid>/task`.
3. **Hardware-Bus Speed via `hookerd`:**
   Spawning `adb shell su -c` per operation introduces ~192 ms of process creation latency. `hookerd` is an ARM64 root C daemon listening on an abstract Unix socket (`@hooker_sock`), reducing memory operations to **< 1.5 ms** and memory scans to memory-bus speed (< 15 ms).
4. **Main UI Thread Protection (ANR Guard):**
   Freezing an Android application's UI thread for more than 3.5 seconds triggers an ActivityManager ANR crash. `hooker` automatically enforces thread safety by routing ptrace calls and breakpoints to worker threads (e.g. `MCRenderer` or physics pools) rather than the main thread.

---

## Quick Start

### 1. Requirements
* Rooted Android device running ARM64 (kernel 4.14+ with `perf_event_open` and hardware breakpoints enabled).
* Host workstation with Python 3.10+ and ADB installed.
* (Optional for building C probes) Android NDK r27c or `aarch64-linux-android33-clang`.

### 2. Build Native Daemons & Probes
```bash
make arm64_bins
```
All compiled binaries land in `bin/` (`hookerd_arm64`, `speedhack_arm64.so`, `rdwatch_arm64`, `pt_call`, etc.).

### 3. Deploy `hookerd` High-Speed Daemon
```bash
adb push bin/hookerd_arm64 /data/local/tmp/hookerd
adb shell su -c 'chmod 755 /data/local/tmp/hookerd'
adb shell su -c 'nohup /data/local/tmp/hookerd >/dev/null 2>&1 &'
adb forward tcp:19842 localabstract:hooker_sock
```

### 4. Launch the Interactive REPL Shell
Connect to any running package immediately:
```bash
python3 -m hooker com.miniclip.eightballpool
```

```text
================================================================
  HOOKER INTERACTIVE TARGET SHELL
================================================================
  Target Package : com.miniclip.eightballpool
  Target PID     : 27100
  Worker TID     : 27142 (MCRenderer)
  Engine Base    : 0x74c3400000
  Transport      : SocketTransport (device: R9YRB07CKZH)

  Pre-bound interactive variables:
    - hook     : Hook instance (watch, read_float_regs, find_function)
    - dev      : Device instance (sh, transport)
    - mem      : Memory instance (read_u32, read_ptr, write_mem)
    - mods     : ModuleMap (mods['libc.so'], mods.libc_so.base)
    - watch    : Watch instance (trap, sample, read_fpsimd)
    - call     : Call instance (call, load_so)
    - scanner  : MemoryScanner (scanner.first(), scanner.next('decreased'))
    - demangle : Itanium C++ demangler: demangle('_ZN...')
    - dump_vtable : dump_vtable(vtable_addr) -> VTableInfo & RTTI
    - inspect_object : inspect_object(obj_addr) -> ObjectLayout & StructView
    - find_pointer_chain : hook.find_pointer_chain(target_addr, max_depth=3)
    - watch_struct : hook.watch_struct(addr, size=0x80) -> StructWatcher
    - trace_function : hook.trace_function(addr, max_hits=5) -> FunctionTracer
    - set_speed : hook.set_speed(factor) -> adjust physics clock scale
    - make_sig : hook.make_sig(addr) -> shortest unique AOB signature
    - find_sig : hook.find_sig(sig) -> locate signature in memory
================================================================
>>>
```

---

## Universal Power Tools Manual

### 1. Multi-Pass Differential Memory Scanner (`hooker.scanner`)
*CheatEngine-style stateful snapshot memory searcher backed by `hookerd`.*
Find dynamic values (e.g. cue angle, ball speed, health, timer, coins) when the exact initial value is unknown:

```python
from hooker import Hook

hook = Hook("com.example.game")
scanner = hook.scanner(data_type="f32", region="anon")

# 1. Take initial baseline snapshot
scanner.first()                         # e.g., 18,420 candidates

# 2. In game: shoot cue ball or take damage...
scanner.next("decreased")               # Narrows to 214 candidates

# 3. In game: wait while idle...
scanner.next("unchanged")               # Narrows to 18 candidates

# 4. In game: power up cue...
scanner.next("increased")               # Narrows to 1 exact match!

print(f"Target address located at: {scanner.results[0]:#x}")
```

---

### 2. Multi-Level Pointer Scanner & Chain Resolver (`hooker.pointer`)
*Overcomes ASLR and dynamic heap allocation by anchoring to static `.so` sections.*
Discovers multi-hop pointer chains (`libgame.so + 0x3a9480 -> +0x18 -> +0x4d0`) that survive game restarts:

```python
# Discover stable pointer chains pointing to a dynamic heap address
chains = hook.find_pointer_chain(target_addr=0x7b2f4180, max_depth=3)
print(chains[0])
# Output: libgame.so+0x3a9480 -> +0x18 -> +0x4d0

# On any future app launch, resolve the live target address instantly:
live_ball_addr = chains[0].resolve(hook.memory)
```

---

### 3. Universal Stealth Speedhack (`hooker.speed` & `src/speedhack.c`)
*Slow-motion aiming and fast-forward physics without touching `.text`.*
Intercepts Bionic libc's `clock_gettime(CLOCK_MONOTONIC)` and `gettimeofday` by patching Global Offset Table (`.got`) entries across loaded libraries:

```python
# 1. Apply 5x slow-motion aiming inside a context manager
with hook.speed(0.2):
    # Game clock runs at 20% speed; take your time to align your shot
    time.sleep(2)

# 2. Fast-forward physics simulation at 3.0x speed
hook.set_speed(3.0)

# 3. Reset back to normal speed
hook.set_speed(1.0)
```

---

### 4. Live Struct Mutation Watcher (`hooker.diff`)
*ReClass.NET style real-time memory struct observer.*
Monitors unknown memory ranges and classifies modified offsets automatically using typed heuristics:

```python
watcher = hook.watch_struct(addr=0x7f40000000, size=0x80)

# In game: drag the cue stick or trigger a collision...
watcher.show()
```
**Terminal Output:**
```text
=== Live Struct Mutations at 0x7f40000000 (3 fields changed) ===
  +0x10 (f64):  12.3456  ->  18.9021  [DELTA: +6.5565] (cue_power)
  +0x18 (f64):  0.0000   ->  1.5708   [DELTA: +1.5708] (angle_rad)
  +0x28 (u32):  0        ->  1        [STATE TRANSITION: 0 -> 1]
```

---

### 5. Automated Unique AOB Pattern Generator (`hooker.sigmaker`)
*Generates relocation-independent signatures solving the 4,000-prologue ambiguity.*
Common 4-byte ARM64 prologues (`fd7bbda9`) match thousands of functions. `SigMaker` expands forward until finding the shortest pattern that matches **EXACTLY 1 location** in `.text`, automatically masking volatile call and branch offsets (`bl`, `b`, `adrp`):

```python
# Generate shortest unique signature for a function
sig = hook.make_sig(func_addr)
print(sig.pattern)
# Output: "FD 7B BD A9 FD 03 00 91 ?? ?? ?? ?? 00 08 01 91"
print(sig.c_mask)
# Output: "xxxxxxxx????xxxx"

# On future game updates or ASLR shifts:
new_func_addr = hook.find_sig(sig)
```

---

### 6. Automated VTable & Class Struct / RTTI Reconstructor (`hooker.rtti`)
*In-memory C++ class struct & virtual method table reconstructor.*
Walks 8-byte pointer slots, resolves virtual method pointers against `.text`, demangles Itanium C++ signatures, extracts RTTI `type_info` type names, and exports C/C++ headers for Ghidra / IDA Pro:

```python
# Inspect virtual method table
vtable = hook.dump_vtable(vtable_addr)
print(vtable.summary())

# Reconstruct complete object layout and export C header
layout = hook.inspect_object(obj_addr, size=0x80)
print(layout.c_header())
```
**Generated C Header:**
```c
struct TableEngine {
    void*          vtable;     /* -> VTable_74c3984120 (14 methods) */
    double         cuePower;   /* offset +0x08 */
    double         cueAngle;   /* offset +0x10 */
    uint32_t       gameState;  /* offset +0x18 */
    const char*    name;       /* -> "Table_Main_UK" */
};
```

---

### 7. Blackbox Function Telemetry & Call Tracing (`hooker.tracer`)
*Hardware breakpoint call tracing without writing code to `.text`.*
Intercepts function invocations, automatically unpacking incoming AAPCS registers (`x0-x7`, `d0-d7`), caller return addresses (`x30`), and return values (`x0` / `d0`):

```python
with hook.trace_function(func_addr, max_hits=3) as t:
    # Function runs live in game...
    pass
t.show()
```
**Terminal Output:**
```text
=== Function Telemetry: PhysicsEngine::IntegrateBall (2 invocations captured) ===
  [HIT #1] PhysicsEngine::IntegrateBall(x0=0x7f400010, x1=1, d0=0.0167) from libengine.so+0x2500 -> return 0x0
  [HIT #2] PhysicsEngine::IntegrateBall(x0=0x7f400010, x1=1, d0=0.0167) from libengine.so+0x2500 -> return 0x0
```

---

### 8. Native In-Process Function Calling & In-Memory ELF Loader (`hooker.call` & `hooker.so`)
*Frida's `NativeFunction` primitive without Frida.*
Uses ptrace register steering (`PTRACE_SETREGSET`) on owned worker threads to call arbitrary in-process functions with real TLS, heap, and globals. Restores full `NT_PRSTATUS` and `NT_PRFPREG` to prevent floating-point corruption:

```python
with hook.call as c:
    c.gadget_in("com.example.game") # Finds aligned 'b .' park gadget
    result = c.call(add_func_addr, [10, 20]) # Returns 30

# In-memory ELF loader: loads a relocated .so and fires DT_INIT_ARRAY constructors
so = hook.call.load_so("bin/speedhack_arm64.so")
print(f"speedhack loaded at: {so.base:#x}")
```

---

### 9. FP / SIMD Floating-Point Register Engine (`NT_PRFPREG`)
*Inspects 528-byte ARM64 floating-point state.*
Linux kernel `struct pt_regs` does not carry vector registers (`d0-d31`), but `PTRACE_GETREGSET(NT_PRFPREG)` does:

```python
fpsimd = hook.read_float_regs(tid)
print(f"d0 (double): {fpsimd.d[0]}")
print(f"s0 (float) : {fpsimd.s[0]}")
```

---

## Examples Catalog

The repository includes 14 executable, standalone example scripts in [`examples/`](examples/):

| Script | Feature / Focus | Primary APIs Used |
| :--- | :--- | :--- |
| **`01_device_basics.py`** | Transport, root shell, and process/TID rules | `Device`, `SocketTransport`, `require_tid` |
| **`02_memory_and_gate.py`** | Memory read/write and memory-bus speed gates | `Memory`, `Gate`, `read_struct` |
| **`03_watch_and_method.py`** | Hardware breakpoints & non-invasive register capture | `Watch.trap`, `Method.observe` |
| **`04_call_a_function.py`** | Native function calling & in-process execution | `Call.call`, `gadget_in`, `load_so` |
| **`05_profile_and_hunt.py`** | Instruction profiling and hot code hunting | `HotRegionHunter`, `profile` |
| **`06_recording_and_symbols.py`** | Symbol resolution & offline trace replay | `SymbolResolver`, `capture_live`, `replay` |
| **`07_hookerd_daemon.py`** | High-speed abstract Unix socket transport | `hookerd`, `SocketTransport`, `Device` |
| **`08_differential_scanner.py`** | CheatEngine-style snapshot differential memory search | `MemoryScanner`, `first`, `next` |
| **`09_vtable_and_rtti.py`** | Virtual method table walk & Ghidra header export | `dump_vtable`, `inspect_object`, `demangle` |
| **`10_pointer_scanner.py`** | Multi-level pointer chain discovery across ASLR | `PointerScanner`, `PointerChain`, `resolve` |
| **`11_universal_speedhack.py`** | Stealth GOT-level physics clock scaling | `SpeedHack`, `set_speed`, `speed` |
| **`12_struct_mutation_watcher.py`** | Real-time ReClass.NET style struct field diffing | `StructWatcher`, `diff`, `show` |
| **`13_function_call_telemetry.py`** | Zero-`.text` patching AAPCS argument logging | `FunctionTracer`, `trace_function` |
| **`14_automated_sigmaker.py`** | Shortest unique AOB pattern generation | `SigMaker`, `make_sig`, `find_sig` |

Run any example directly:
```bash
python3 examples/08_differential_scanner.py
python3 examples/14_automated_sigmaker.py
```

---

## Engine-Loop Ball Simulator & Live 360° Pool Radar

A complete, production-grade engine-loop physics simulator and real-time 360° polar radar for *8 Ball Pool* (`com.miniclip.eightballpool`):

- **Full Documentation**: See [`ZERO_WRITE_SIMULATOR.md`](ZERO_WRITE_SIMULATOR.md).
- **Forked Engine Loop (exact, ~1 s)**: the engine's own `step()` runs on the clone rack inside a `clone(SIGCHLD)` child on the physics thread. Copy-on-write means the array swap and every scene side effect (node re-parenting, `setVertexZ:`, potted-ball removal) happen in the child and die with it. The parent's ball array, ball structs and render nodes are never touched. `--zero-write` (hardware-breakpoint redirection at `step+0x14c`) remains as the slower ptrace fallback.
- **Per-Rack Table Safety**: `step()`'s first argument is the per-rack Table, not the GameManager. A new rack allocates a new Table and frees the old one, so the verifier validates any supplied or cached Table against the engine's class chain and keys its cache by the ball array (300 s TTL). A Table from a previous rack is never called; see [`docs/CRASH-LOCATED.md`](docs/CRASH-LOCATED.md#2026-10-25-a-different-mcrenderer-crash--the-stale-table-at-tick-0).
- **Ground-Truth Verification**: `[SPACE]` in the HUD passes its live pid, tid, `step`/`fetch`, ball array, and Table straight to `aim_predict.py --forked --verdict-only`, returning `CONFIRMED POT` / `MISS` / a failure without snapshot capture, cross-check, or trajectory transfer. Measured 133 ticks in **1.14 s** of simulation, with the real rack provably untouched.
- **Sub-12ms 360° Polar Sweep**: `game/aim_solver.py` evaluates all 360 stick angles and 5 power levels in under 12 ms (>60 FPS).
- **Engine-Truth Aim & Power**: `game/shot_state.py` reads the game's own shot object (`GameManager → VisualCue`) over read-only `/proc` reads — the real stick angle in radians and the pulled power — at ~4 ms per sample. No touch-coordinate guessing, no breakpoints on the physics thread.
- **Live POT / NO POT Verdict**: while you aim and pull, the HUD answers directly — `★ POT: BALL 9 → BR`, `● ON TARGET … pull to shoot`, or `✖ NO POT` with the first blocking reason and the nearest open pot window.
- **Interactive Terminal Radar**: `game/live_radar.py` renders a circular ASCII radar dial, pot candidate table, and on-demand ground-truth verification.
- **Post-Shot Verdict**: the live dashboard polls the rack at ~5 Hz; when the balls settle it reports what actually happened — balls potted, cue-ball scratch, and whether the pre-shot aim held. The pre-shot angle/power it compares against are latched from the last pulled engine sample, before release resets it.

```bash
# Instant 360° polar radar sweep & pot candidate table
python3 game/live_radar.py --sweep

# Query a specific stick angle
python3 game/live_radar.py --angle 252.0 --power 450

# Live pre-shot HUD + post-shot outcome tracking
python3 game/live_radar.py
```

The engine's raw power is the normalised pull (0..1). The solver speaks its own
100..1000 scale, so the HUD maps `100 + 900 × raw` linearly. That mapping is the
one remaining calibration item — it does not affect the aim/pot geometry, but it
does affect the "needs more power" reason until real shots are measured.

---

## Three Golden Engineering Invariants

Decades of dynamic instrumentation on hardened Android kernels have proven three rules:

1. **Never run two probes on one TID:**
   ARM64 debug registers (`DBGBVR` / `DBGBCR`) are shared per core. Two simultaneous probes on one thread contend for hardware slots and report silently corrupted registers.
2. **Never block the UI main thread:**
   Android's ActivityManager watchdog enforces an ANR timeout (~3.5 seconds). Blocking the UI thread triggers an unconditional SIGKILL. Always attach probes and ptrace callers to worker or physics threads.
3. **A silent control invalidates a run:**
   If a breakpoint reports 0 hits, it is not evidence that code did not execute. Verify that the address was mapped (`is_mapped`), that `sample_period >= 1`, that `PERF_SAMPLE_IP` was set, and that the TID was valid.

---

## Verification & Automated Tests

`hooker` maintains a strict regression test suite covering all tiers:

```bash
cd /home/bld/fridaHooker
PYTHONPATH=. pytest tests/
```

```text
============================= test session starts ==============================
platform linux -- Python 3.14.7, pytest-9.1.0, pluggy-1.6.0
rootdir: /home/bld/fridaHooker
configfile: pyproject.toml
collected 622 items

tests/test_aim_solver.py ......                                          [  1%]
tests/test_audit_fixes.py .........                                      [  2%]
tests/test_cli.py .....                                                  [  3%]
tests/test_clone_is_the_judge.py ..................                      [  6%]
tests/test_demangle.py ......                                            [  7%]
tests/test_diff.py ....                                                  [  8%]
tests/test_hooker.py ................................................... [ 17%]
........................................................................ [ 29%]
........................................................................ [ 40%]
........................................................................ [ 52%]
........................................................................ [ 63%]
.............................                                            [ 70%]
tests/test_improvements.py .......                                       [ 71%]
tests/test_improvements_guard.py ..................                      [ 74%]
tests/test_live_outcome.py ...........                                   [ 76%]
tests/test_pointer.py .....                                              [ 77%]
tests/test_profile_variants.py ......................................... [ 84%]
..                                                                       [ 84%]
tests/test_rtti.py .....                                                 [ 85%]
tests/test_scanner.py ........                                           [ 86%]
tests/test_shot_state.py .........                                       [ 87%]
tests/test_sigmaker.py .....                                             [ 88%]
tests/test_so.py ........................                                [ 92%]
tests/test_speed.py ......                                               [ 93%]
tests/test_tracer.py ...                                                 [ 93%]
tests/test_traj_sampling.py ..............                               [ 96%]
tests/test_transport.py ..................                               [ 99%]
tests/test_watchdog.py .........                                         [100%]

============================= 622 passed in 7.66s ==============================
```
**622 / 622 tests passing (100% green).**
Every public symbol is verified and categorized in the [`hooker/__init__.py`](hooker/__init__.py) documentation ledger.

---

## License

This project is licensed under the MIT License.
