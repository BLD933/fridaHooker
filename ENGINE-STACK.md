# The engine has no walkable stack — both routes measured, with a control

Date: 2026-10-16. Target: `com.miniclip.eightballpool`, pid 18921, engine tid 19316
(`MCRenderer`). Engine base `0x773544b000` (66MB, packer-unpacked, `(deleted)`).

## What this rules out

The plan was to find the simulate by walking the call graph from the hot loop. Both
ways of walking a stack are closed, and each closure was measured rather than assumed.

### 1. DWARF unwinding stops at the engine boundary

simpleperf recorded with `-g` produced 31k records, of which 22k carry callchains, and
engine frames appear at every depth. But the chain *shape* is decisive:

```
.E        2649     E         2312     ...E      2296     ..E       1923
.....E    1469     ....E     2235     .......E   920     ........E 434
```

Every chain contains **at most one engine frame, always the innermost**. Never two
consecutive. Aggregating the frames produced **0 engine-to-engine edges** against 186
distinct engine offsets and 13,000+ entries from outside. The unwinder emits GLES frames,
then the engine frame, then stops — consistent with the unpacked image carrying no
`.eh_frame`.

### 2. x29 is not a frame pointer in the engine

`rdbt` walks the x29 chain from inside the trap. At the hot loop `base+0x3cba3f8`:

```
ip=0x77391053f8 x29=0x77ad5304d0
frame 0: REJECTED fp=0x77ad5304d0 ret=0x7501658008 (not in a mapped executable range)
traps=62907 shown=1 head=32760 tail=0 lost=0 lapped=0
```

Three runs, all REJECTED at frame 0. The x29 values sit in `0x77ad53xxxx` — a data
segment, not the text range the engine's code occupies — and one run read `ret=0`, an
earlier one `ret=0x3f80000000000000`, which is IEEE-754 **1.0**. A float where a return
address belongs is not a frame pointer.

**The control, which is what makes this a finding rather than a probe defect:** the same
command on `pt_spin` (built `-O1 -g`, keeps x29) walks two real frames:

```
ip=0x632a887b60 x29=0x7fe78c3a40
frame 0: fp=0x7fe78c3a40 ret=0x77b0f54e14
frame 1: fp=0x7fe78c3aa0 ret=0x632a8879b4
frame 2: REJECTED fp=0x7fe78c3b00 ret=0        <- end of stack, legitimately
traps=51609
```

So the walker works. On the engine it rejects at frame 0.

## What is still true

The hot loop at `base+0x3cba2d0`–`base+0x3cba408` is real and reproduces across
launches at a stable **file offset** (the base moves with ASLR; the offset does not).
Confirmed by trap as well as by profile: 66,564 / 64,541 / 63,528 traps in 3–4s.

The loop is **not** the simulate. Disassembly shows an unordered_map lookup:

```
0x...5394  ldr  w8, [x20]              ; bucket count
0x...53a8  ldr  x12, [x9, #8]          ; node key
0x...53ac  cmp  x10, x12               ; key == our key?
0x...53b4  subs w11, w11, #1
0x...53bc  b.ne 0x...53a8
0x...53f4  ldur x15, [x12, #-16]       ; bucket chain
0x...53f8  cmp  x15, x14
0x...5404  add  x12, x12, #0x18        ; 24-byte node stride
0x...5410  ldr  x12, [x10, x11, lsl #3]
```

An earlier session described that 24-byte stride as "the ball iteration". **That was
wrong** — it is a hash node. It is corrected here so the next session does not build on it.

## Consequence for the plan

Neither the profiler nor the frame walker can name the simulate's caller. The remaining
route is to find it from data rather than from control flow:

1. Chase the ball struct through the probe's pointer-chase (`chase_spec` on rdbt /
   `ptr_chase` in the API), reading the position fields directly.
2. Find the *write* of the new position — arm a data watchpoint on the position field
   once the ball struct's address is known, and read the instruction pointer that stores
   to it. That is the simulate, named by where it writes.

Route 2 is the one that does not need a call graph at all.