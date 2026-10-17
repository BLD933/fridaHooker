# Prediction verified live — and what this session actually contributed

Date: 2026-10-17. Device SM-A037G, `com.miniclip.eightballpool` pid 18921, tid 19316
(MCRenderer), engine base `0x773544b000`.

## The result

```
$ python3 predict_open.py 0 250
PREDICTED MOVEMENT  (1 balls)
  id= 0 (  -63.500,    0.000) -> (  -63.500,   38.521)  d=(   0.000,   38.521)
VERDICT: PREDICTION COMPLETE -- no gesture used.
restored 16 balls, the flag and the dt
```

The cue ball starts at `(-63.5, 0)`, is given `v = (0, 250)`, and moves **pure +y by
38.521** — exactly the injected direction, with a magnitude consistent with the reach curve
in `docs/CONSOLIDATED.md` (below ~40 units reach is monotonic in |v|; past ~40 the cue
reaches the rack and collisions dominate).

A shot with collisions also ran clean:

```
$ python3 predict_open.py 250 0
  id= 3 (  89.933, -15.294) -> ( 112.369,  -46.783)  d=( 22.436, -31.489)
  id=11 (  89.920,  15.265) -> (  19.849,   18.358)  d=(-70.071,   3.093)
  id= 5 (  83.318, -11.465) -> (  75.170,  -39.092)  d=( -8.149, -27.627)
  ... 15 balls moved
```

16 balls captured, impulse written at `+0x30`, engine integrated, **every ball byte, the
gate flag and the timestep restored**.

## The addresses all still hold

`docs/CONSOLIDATED.md` was written on 2026-10-13 and every address in it still disassembles
to what it claims, in this build:

| symbol | offset | disassembly |
|---|---|---|
| `physics_step` | `0x3A94DD4` | full frame setup: `stp d9,d8,[sp,#-112]!` … `add x29,sp,#0x10` |
| ball fetch | `0x3A94F50` | `ldr x26, [x8, x27, lsl #3]` — exactly as documented |
| `IntegrateBall` | `0x3A90FD8` | live code |
| `RunShotSingleStep` | `0x3A9583C` | `sub sp,sp,#0x40` … `mrs x19, tpidr_el0` |

Probed with a control (the analytics hot loop at `engine+0x3cba3f8`, 36,925–44,327 traps
in 4s):

```
engine+0x3a94dd4  ->  4 traps      step is entered even at rest
engine+0x3a94f50  ->  0 traps      the BODY is gated off on an idle table
engine+0x3a9583c  ->  3 traps
```

This resolves the discrepancy this session flagged. `STEP_OFF = 0x3A94DD4` measuring
**239 traps in 4s** was not evidence of a stale offset: on an idle table the physics body
is skipped by the gate byte `ldrb w8,[x22]; cbz w8`, so a handful of entries and **zero**
fetches is the designed idle state. The offset was correct all along. What was stale was my
claim that the documented prologue `fd7bbda9` sat at that offset — it does not, and the
entry is a `stp d9, d8, [sp, #-112]!` instead.

## What this session contributed, honestly

Very little of the prediction capability — it already existed in `predict_shot.py`,
`predict_open.py` and `hooker/types.py`. This session spent hours rediscovering it by memory
scanning, having not read `docs/CONSOLIDATED.md` or `README.md` first. Three findings that
do stand:

1. **`profile.py` bug**: the callchain parser stored a leaf's `file`/`symbol` under a nested
   key while every consumer read the flat ones, so `callers_of()` answered `samples: 0`
   for an address `hot_pcs()` counted at 539. Fixed, with two tests that fail on the old
   code. See commit `8866243`.

2. **Both stack-walking routes are closed on this engine**, each measured with a working
   control: DWARF chains never contain two consecutive engine frames, and `x29` is not a
   frame pointer (`REJECTED` at frame 0 across three runs, while the identical command walks
   two real frames on `pt_spin`). See `ENGINE-STACK.md`.

3. **The engine's hottest function is analytics lookup**, not physics — `x19` resolves to
   `isGameStarted`, `worldToNodeTrans`, `opacity`. So heat profiling found a distraction.
   See `ENGINE-HOTLOOP.md`.

Also: the gate-and-fetch chain, `BALL` (0x180 struct, `halfwidth == 136.0` validator) and
the whole prediction route are already in `hooker/` — which is what the "why write scripts
when you have a tool" question was pointing at, and it was correct to ask.

## Still open

`BALL.ball_id` at `+0xA8` is marked UNVERIFIED in `hooker/types.py`, and its own `TO VERIFY`
note says how: read it across a rack with a known number of balls, and check it runs
`0..N-1` and stays put for a given ball between frames. That is a five-minute measurement
against a captured snapshot, and it is the one loose end this document leaves.