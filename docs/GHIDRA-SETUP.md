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
