# Engine-Loop Ball Simulator & Live 360° Pool Radar

Complete guide for predicting shots and live aiming in *8 Ball Pool* (`com.miniclip.eightballpool`) using a **forked copy-on-write engine loop** (with zero-write hardware-breakpoint redirection as the fallback) and the **sub-12ms 360° analytical radar**.

---

## 1. Why Not Just Write the Real Rack?

Existing cheats and previous simulator iterations modified the game's live heap memory:
1. Overwriting the game's ball-pointer array with 16 pointer addresses pointing to clones.
2. Holding the physics gate byte high via background memory pokes (`holdbyte`).
3. Relying on fragile `atexit` / signal handlers to restore the real pointers.

### The Failure Modes of In-Memory Restores:
- If interrupted, killed by the system, or errored mid-shot, the game continues stepping the allocated clones.
- When potted, balls transition to chute state (`state == 4`) and the engine frees their internal C++ objects (`ball + 0x18`). Restoring stale pointers over freed memory causes immediate `SIGSEGV` or crashes the physics thread.
- Anti-cheat systems (AppDome) flag frequent `.text` or executable code modifications.

### The Forked Engine Loop (default):
The exact fast path runs the engine's own `step()` on the clones inside a child
process created with `clone(SIGCHLD)` on the physics thread (`src/step_loop_payload.c`,
`step_loop_forked`). The child's pages are copy-on-write, so:
- the 16 pointer writes into the game's ball array happen **in the child and die with it**;
- the pot's scene side effects (re-parenting `ball+0x18` to the Table, `setVertexZ:`,
  removing the visual ball) happen **in the child and die with it** — the "ghost balls"
  that a failed in-process restore used to leave behind cannot occur;
- ball-ball collisions are the engine's own, because the child runs the real `step`,
  not a model and not a per-tick register redirect.

The child reports its final clones through an anonymous `MAP_SHARED` page; the parent
copies them out and reads the pot verdict. A child that crashes or hangs is killed by
the parent and cannot touch the live process. Measured: 133 ticks in 1.14 s, with the
real ball array, all 16 ball structs and all 16 render nodes byte-identical afterwards.

Build it automatically: `sample_traj.py --forked` compiles the payload when it is
missing or older than its source.

### The Zero-Write Fallback:
Instead of modifying game heap or code:
- Cloned ball structs, the 16-pointer array, and synthetic shot control blocks reside **entirely in our own allocated memory block**.
- We call the game's own native `step()` function via `src/pt_call.c` on the `MCRenderer` physics thread.
- At `step + 0x14c` (`0x3a94f4c`), the engine executes `ldur x8, [x29, #-0x58]` to load the ball array base pointer into register `x8`.
- We program an ARM64 hardware execute breakpoint (`NT_ARM_HW_BREAK`, regset `0x402`, control `0x40000001`) at `step + 0x14c`.
- When the trap fires, `pt_call` replaces register `x8` with the address of our clone block and advances `PC` to `step + 0x150`, skipping the load instruction.
- **Result:** The engine integrates our clone balls using its exact native physics. **Zero game memory is written**—no array, no structs, no gate byte.

The fallback is kept for comparison and debugging. It is not the pot oracle any more:
its per-tick redirect does not cover every collision path on this build, so the HUD and
`play_game.py` ask the forked loop instead.

---

## 2. 2-Tier Architecture

Evaluating all 360 stick angles across multiple power levels with ptrace would require 1,800 full physics simulations (taking 1 to 2 hours). We solve this with a 2-Tier design:

```
                            Live Rack State (/proc/$PID/mem)
                                          │
                                          ▼
            ┌────────────────────────────────────────────────────────────┐
            │ TIER 1: Analytical Fast Solver (game/aim_solver.py)        │
            │  - Raycasts 360° stick directions vs 15 balls & cushions   │
            │  - Computes ghost-ball impact normals & cut angles         │
            │  - Matches pocket aperture tolerances & line-of-sight      │
            │  - Execution latency: < 12 ms (60+ FPS)                    │
            └────────────────────────────────────────────────────────────┘
                            │                              │
                (360° Polar Radar Sweep)                   │ (Selected Candidate)
                            │                              ▼
                            │             ┌────────────────────────────────────────┐
                            │             │ TIER 2: Forked Engine Loop             │
                            │             │  - clone(SIGCHLD) on physics thread    │
                            │             │  - Real step() on clones, CoW-isolated │
                            │             │  - Ground-truth cluster & bank check   │
                            │             │  - --zero-write ptrace fallback        │
                            │             └────────────────────────────────────────┘
                            │                              │
                            ▼                              ▼
            ┌────────────────────────────────────────────────────────────┐
            │ TERMINAL DASHBOARD (game/live_radar.py)                    │
            │  - 360° Polar ASCII Radar Band                             │
            │  - Pot Candidate Windows (Ball, Pocket, Min Power, Cut)    │
            │  - Scratch Hazard Warnings & Ground-Truth Verdict          │
            └────────────────────────────────────────────────────────────┘
```

---

## 3. Installation & Setup

### Requirements:
- Rooted Android ARM64 device running kernel 4.14+ (APatch / Magisk).
- Target app: `com.miniclip.eightballpool` (ARM64).
- Host workstation with Python 3.10+ and ADB.
- Android NDK (e.g. NDK r27c or clang toolchain).

### Step 1: Compile Native Binaries
From the root repository directory:
```bash
make pt_call
```

### Step 2: Push Native Binaries to Device
```bash
adb push bin/pt_call /data/local/tmp/pt_call
adb shell "su -c 'chmod 755 /data/local/tmp/pt_call'"
```

### Step 3: Run High-Speed Daemon (Optional, Recommended)
`hookerd` accelerates memory reads and shell calls from ~190ms down to ~15ms:
```bash
adb push bin/hookerd_arm64 /data/local/tmp/hookerd
adb shell "su -c 'chmod 755 /data/local/tmp/hookerd && nohup /data/local/tmp/hookerd >/dev/null 2>&1 &'"
adb forward tcp:19842 localabstract:hooker_sock
```

---

## 4. Usage Guide

Ensure the game is open and currently at an active table (Practice Offline, 1-on-1, etc.).

### Command 1: Instant 360° Polar Radar Sweep
Scans the current table and outputs the 360° ASCII radar band and the ranked table of open pot windows:
```bash
python3 game/live_radar.py --sweep
```

#### Sample Output:
```text
==================== LIVE 360° POOL SIMULATOR RADAR ====================
Target PID: 9553 | Physics TID: 10163
Cue Position: (-63.50, 0.00) | Mode: Forked Engine Ground Truth

[360° Polar Pot Heatmap (Computed in 12.03 ms)]

  0°                   45°                  90°                 135°                 180°
  ├─────────────────────┴────────────────────┼─────────────────────┴────────────────────┤
  ·····*······································································

180°                  225°                 270°                 315°                 360°
  ├─────────────────────┴────────────────────┼─────────────────────┴────────────────────┤
  ····················#······················································:

  ┌──────┬────────┬──────────────┬─────────────┬───────────┬─────────┬──────────┐
  │ Ball │ Pocket │ Stick Angle  │ Min Power   │ Cut Angle │ Score   │ Hazard   │
  ├──────┼────────┼──────────────┼─────────────┼───────────┼─────────┼──────────┤
  │   6  │   TL   │   252.0°     │   150 /1000 │   36.6°   │  0.65   │ Clean    │
  │  15  │   BR   │     6.0°     │   173 /1000 │   28.4°   │  0.42   │ Clean    │
  │   4  │   TM   │   353.0°     │   205 /1000 │   65.1°   │  0.24   │ Scratch! │
  └──────┴────────┴──────────────┴─────────────┴───────────┴─────────┴──────────┘
```

---

### Command 2: Query a Specific Stick Angle
When you aim at an angle on the phone, query that exact angle. Ground-truth verification lives in the live dashboard below ([SPACE]):
```bash
python3 game/live_radar.py --angle 252.0 --power 450
```

#### Output:
```text
Angle: 252.0° | Power: 450
Impact: ball | Target: Ball 6 | Pocket: TL
Potted: False | Cut: 36.6° | Scratch: False
```

---

### Command 3: Live Pre-Shot & Post-Shot Dashboard
```bash
python3 game/live_radar.py
```

- **Engine-truth aim and power.** The HUD reads the game's own shot object
  (`GameManager → VisualCue`) over read-only `/proc` reads: the stick angle in
  radians and the pulled power, ~4 ms per sample (`game/shot_state.py`). Touch
  input is only a fallback while the shot object is being located.
- **Explicit pre-shot verdict.** While you aim and pull, the HUD answers
  directly: `★ POT: BALL 9 → BR`, `● ON TARGET … pull to shoot`, or
  `✖ NO POT` with the first blocking reason and the nearest open pot window.
- Shows the Tier-1 trajectory prediction (`<0.05 ms`) before the shot.
- Polls the live rack at ~5 Hz and, once the balls settle, reports what the
  shot actually did: balls potted, cue-ball scratch, and whether the shown aim
  held. The verdict is a diff of the settled rack against the pre-shot one
  (`state 4` = off the table), so it is independent of the prediction. The
  angle/power it compares against are latched from the last pulled engine
  sample, before release resets the pull.
- Keys: `[←/→]` aim, `[↑/↓]` power (a 2.5 s test override), `[SPACE]` run the
  forked engine-loop ground truth (~1–3 s for a typical shot), `[Q]` quit.
- `[SPACE]` hands the verifier its live pid, tid, `step`/`fetch`, ball array and
  Table, so it never re-derives addresses or reuses a Table from a previous
  rack. The Table is validated against the engine's class chain: a new rack
  allocates a new Table and frees the old one. With `--verdict-only`, the run
  reads the child's final clones instead of a trajectory and prints
  `CONFIRMED POT`, `MISS`, or a failure. A child crash or timeout is reported as
  a failure, never as a pot; the game is untouched either way.

The engine's raw power is a normalised pull (0..1) and the solver uses its own
100..1000 scale, so the HUD maps `100 + 900 × raw`. The geometry verdict does
not depend on that mapping; only the "needs more power" reason does, until it
is calibrated against real launch velocities.

---

### Command 4: Direct Simulated Shot via `sample_traj.py`
Simulate a complete shot with arbitrary cue velocity `(vx, vy)` and spin, in the
forked child:
```bash
python3 sample_traj.py --forked --vx 586.28 --vy 127.57 --shooter -75.58,-23.36 --out /tmp/shot.json
```
- Writes the final clone states to `/tmp/shot.json` (`source: fork-loop`); there is
  no trajectory because the whole loop runs in ~1 s inside the child.
- Reports the pot verdict and `real balls moved: 0/16`.
- `--zero-write` still exists as the slower ptrace fallback.

---

### Command 5: High-Level Query with `ask/ask_traj.py`
Ask the engine where each ball goes for a given aim angle and power:
```bash
python3 ask/ask_traj.py --zero-write --aim 46.0 --power 600
```

---

### Command 6: Autonomous Table Play via `game/play_game.py`
Plays the active table automatically (reads whose turn it is, finds legal pot candidates, validates each with the forked engine loop, and executes the best shot):
```bash
python3 game/play_game.py --rounds 10
```

---

## 5. Interpreting the Radar & Table

### Radar Dial Symbols
The radar band splits $360^\circ$ into 72 bins (5° per character):
| Symbol | Meaning |
|---|---|
| `.` | No legal line-of-sight to any ball |
| `:` | Weak graze / thin cut ($> 70^\circ$) |
| `-` / `=` / `+` | Low to moderate pot probability |
| `*` / `#` | Strong, high-confidence direct pocket alignment |
| `@` | Dead-center pot window ($< 1^\circ$ alignment error) |
| `▲` | Active stick direction marker |

### Table Columns
- **Ball**: Target ball ID ($1..7$ solids, $8$ eight-ball, $9..15$ stripes).
- **Pocket**: Destination pocket, named from the rendered table (`TL`: Top-Left, `TR`: Top-Right, `BL`: Bottom-Left, `BR`: Bottom-Right, `TM`: Top-Middle, `BM`: Bottom-Middle).
- **Stick Angle**: Exact cue stick angle in degrees ($0^\circ..360^\circ$, counter-clockwise as rendered, $+x$ right, $+y$ up).
- **Min Power**: Minimum impulse required ($0..1000$) to overcome cloth friction and reach the pocket mouth.
- **Cut Angle**: Angle between cue trajectory and ball exit vector ($0^\circ$ = head-on full ball, $80^\circ$ = extreme thin cut).
- **Hazard**: Flags `Scratch!` if the deflected cue ball path enters any pocket mouth.

---

## 6. Safety Guards & Invariants

1. **Watchdog Guard**:
   `pt_call` strictly refuses execution on thread ID equal to process ID (`tid == pid`). Halting the Android UI thread for $>3.5$ seconds triggers an unrecoverable ANR crash. Breakpoints are attached only to the `MCRenderer` worker thread.
2. **Read-Only Table State**:
   Game memory addresses are verified read-only during simulation. Real ball coordinates are validated with `fresh_read_many`:
   ```text
   real balls moved: 0/16
   ```
3. **No Hardware Trap Contention**:
   Hardware breakpoints are armed via Linux `ptrace(PTRACE_SETREGSET, pid, NT_ARM_HW_BREAK, &iov)`. `pt_call` explicitly clears debug registers on exit, timeout, or signal (`SIGINT` / `SIGTERM`), preventing trapped thread leaks.
4. **AppDome Compliance**:
   No instructions in `.text` are modified. All code pages remain checksum-identical to the original APK.

---

## 7. File Map

| Path | Purpose |
|---|---|
| `game/aim_solver.py` | Tier 1 vectorized analytical 360° solver (< 12 ms) |
| `game/live_radar.py` | Terminal dashboard, ASCII polar dial, and live tracker |
| `src/pt_call.c` | Native ARM64 ptrace call engine with hardware breakpoint array redirect |
| `sample_traj.py` | Full shot trajectory recorder; `--forked` exact verdict, `--zero-write` fallback |
| `ask/ask_traj.py` | Query direction and pot outcome for a given aim/power |
| `game/play_game.py` | Autonomous 2-player turn-based pool runner |
| `game/fire_real.py` | Fires a physical shot on the real game table |
| `tests/test_aim_solver.py` | Offline unit tests & execution latency benchmarks |
