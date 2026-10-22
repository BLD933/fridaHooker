# The engine DOES execute — and the ladder sweep was wrong, not the engine

**This supersedes the earlier finding.** It said the 66MB `r-xp (deleted)` engine mapping
executes on zero of 307 threads. That conclusion came from probing offsets on a grid, and
the grid stepped over the hot code.

## What the profile says

`simpleperf record -p 19316 --duration 8 -g` on MCRenderer, then attributing
`report-sample`'s `vaddr_in_file` records against `/proc/<pid>/maps` host-side:

```
43278 samples recorded, 98 lost

   9643  libGLESv2_mtk.so   1MB
   8555  (deleted)          66MB   <-- THE ENGINE, 19.8% of user samples
   3878  libc.so
   1682  boot.oat           12MB
   1563  libart.so           8MB
```

The engine is the **second-hottest region in the process**, behind the GPU driver. Its
hot PCs cluster hard:

```
 478  0x77391053ac
 477  0x77391053f8
 227  0x77391052d4
 198  0x77391052d0
 189  0x77391053b4
```

A **312-byte window**, `0x77391052d0`–`0x77391053f8`.

## Confirmed by trap, not by sample

A sample says the PC was observed. A trap says a breakpoint counts there. They were
measured separately, with `libc free()` as the control in the same run:

```
CONTROL  libc free @ 0x78d00e8f30:  196303 hits   (MCRenderer 178020)

  0x77391053ac    4599996 hits   MCRenderer
  0x77391053f8    3975020 hits   MCRenderer
  0x77391052d0     655733 hits   MCRenderer
  0x77391052d4     614910 hits   MCRenderer
  0x77391053b4    4691356 hits   MCRenderer
  0x7739105300       9325 hits   MCRenderer
```

**4.6 million traps in a 4-second window**, and every one of them on tid 19316,
MCRenderer. No other thread reaches this code.

## Why the ladder sweep missed it

```
engine base                 0x773544b000
hot window is               +0x3cba2d0  (61MB into the mapping)
nearest 256KB ladder point  +0x3c80000  = 0x77390cb000
distance from it            0x3a2d0     (232KB)
```

A 256KB stride across 66MB is 258 probes. The hot window is 312 bytes wide. **The grid
had a 1-in-800 chance of landing near it**, and it did not.

That is not a near miss. It is the same failure as every other one in this project wearing
a different hat: a bounded probe whose budget makes "nothing" indistinguishable from
"nothing can happen", read as a finding about the game.

## Two API errors that hid this for a while

Neither was a game property. Both are recorded because they are the same class:

1. **The libc control read zero twice.** First a hardcoded offset carried from a
   different build; then `base + st_value` instead of `(base − file_offset) + st_value`,
   which lands 0x48000 (294KB) past the symbol. The control refused to let either become
   a finding, which is the only reason the arithmetic got fixed instead of written up.

2. **`report-sample` parses as `vaddr_in_file: 7129db90`** — hex, **no `0x` prefix**. Two
   parsers that required one reported *zero samples* against a 389,510-line dump. The
   third printed the raw format first and read the shape off it. A parser written against
   a format nobody looked at reports nothing, and nothing is what a broken probe reports.

Also worth recording: `simpleperf record -p <tid>` did **not** restrict to that thread —
the dump contains samples from 6 different tids. The profile is of the whole process with
that tid emphasised.

## Where this leaves the goal

There is now a verified, device-confirmed executing address inside the engine, on a known
thread, with a control. What is still missing is the next step: resolve the function at
`0x77391052d0`, walk back to its entry point, and find the call site that hands it the
ball array — which is what `find_step_and_fetch` was written to do and has never had an
address to work from.

**The tool was ready. What was missing was an instrument: simpleperf, which was on the
device the whole time and never wired in.**
