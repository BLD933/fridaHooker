# Ghidra setup, and why auto-analysis hung

## The symptom
Auto-analysis reported `analyzing: true` with the function count frozen at exactly 19,801
across an entire session. It was not slow; it was wedged. Every "0 callers" result was
therefore a lower bound rather than proof of absence -- which is what made the two shot
wrappers look unreferenced and sent the search down the wrong path.

## The cause
A 70 MB raw blob imported with no ELF structure, no entry point, and the full default
analyzer set. Three of those analyzers are super-linear on a blob with no structure:

    Create Address Tables              scanning for pointer tables across 70 MB
    Embedded Media                     scanning for embedded codecs
    Basic Constant Reference Analyzer  propagating pointer types across everything

With no entry point, `Disassemble Entry Points` and `Function Start Search` also have to
sweep the whole image to find anything.

## The fix, in order
1. close the wedged program WITHOUT saving, so a poisoned database is not reused
2. re-import with `auto_analyze: false` -- analysis is controlled explicitly from then on
3. disable those three analyzers before starting anything
4. seed the functions already known from live probing, so analysis has anchors instead
   of sweeping to discover them:
       physics_step          0x7888D07DD4
       IntegrateBall         0x7888D071D0
       RunShotSingleStep     0x7888D0883C
       RunShotSingleStepZero 0x7888D0879C
5. `reanalyze`

Result: **completed in milliseconds, 4 functions, no wedge.** The expensive analyzers were
the whole cost.

## What the seeded analysis immediately proved
`physics_step` gained a caller it never showed before:

    0x7888D07D9C  UNCONDITIONAL_CALL   <- was never resolved
    0x7888D08810  RunShotSingleStepZero
    0x7888D088A8  RunShotSingleStep

`0x7888D07D9C` is inside `physics_step`'s own body (which starts at 0x7888D07DD4... no,
it is BELOW it, so it is its own code). Either way it is a direct branch to step that the
wedged analysis never resolved, and it is the third caller found by raw scanning.

## The rule
**Auto-analysis on a structureless blob is not a discovery pass, it is a hang.** Seed
from live measurements, disable the super-linear analyzers, then let analysis fill in.
And treat any xref result from an incomplete analysis as a lower bound -- "0 callers"
from a wedged database looks exactly like "0 callers" from a real absence.

## Related: this dump is only a slice
The program is the engine's FIRST executable mapping, 70,197,248 bytes, ending at
0x7889564FFF. The touch-input layer sits above it and was never captured. Two plausible
Ghidra finds died at runtime (five `str d0,[x?,#0x30]` sites, and the aim function
FUN_7888D06720 at file offset 0x3A93720 -- probed with a real shot and a control firing
32 traps, so the sampler was fine).

Decoding proves the code exists. Only a trap proves it runs.

## The engine is fully dumped now, and the aim path still is not in it

The engine is not one 70 MB mapping. It is four, and the three above the first were
never captured:

```
0x788deca000 .. 0x78921bc000   70,197,248 bytes   <- the original dump
0x78921bc000 .. 0x78921bd000        4,096 bytes   <- never analysed
0x78921bd000 .. 0x78921c6000       36,864 bytes   <- never analysed
0x78d1803000 .. 0x78d1813000       65,536 bytes   <- never analysed
```

So the gap was 106 KB, not a mystery. All three were pulled and imported, and they
analyse cleanly -- 40, 14 and 35 functions respectively, in 5.3 s, 0.3 s and 4.4 s. The
wedge was purely a function of the 70 MB blob, not of the analyzer set.

**The search for a writer of the gate byte came back negative, and that is the result.**

The shot object's gate at `+0x18` has 171 readers in the physics cluster and exactly one
writer in the original dump -- `strb w8, [x0, #0x18]` at `0x7888D06A40`, inside
`FUN_7888D06720`, the function proven dead at runtime (0 traps, real shot, control 32).

Searching the three newly-analysed mappings for the same store:

```
0x78921BFD2C   strb w8, [x20, #0x18]   (m11)   traps=0
0x78921BCDF0   strb w9, [x19, #0x18]   (m10)   traps=0
control        ball fetch              traps=48
```

Control 48 with both candidates at zero, so the sampler was working and the answer is
real: **neither candidate writes the gate byte during a shot load.**

So across the engine's entire code, every write of the byte that gates the physics is in
code this build does not execute. The live writer is outside all four engine mappings.

Where that leaves it. Three independent lines now agree:

  1. the only in-engine writer of the gate byte is dead code
  2. neither `physics_step` nor `IntegrateBall` contains any trig or libm call, so the
     live chain consumes a pre-set velocity and never computes one
  3. the two newly-analysed mappings contain no live writer either

The aim path is not hidden in a slice we failed to dump. It is in code that is not part
of this engine image at all -- most likely the game's Java/Kotlin layer calling into the
engine through a JNI boundary, or a separate library. The remaining lead is
`RunShotSingleStepCaller` at `0x7888BCB7F4`, which itself has no caller in the engine.

**Method note worth keeping.** The first probe of these two candidates returned zero for
the candidates AND zero for the control. That is the signature of a test measuring
nothing, and it is why the control is run first and alone. A control that is silent
invalidates the run; it is not evidence of absence.
