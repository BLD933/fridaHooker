# Running the Ghidra analysis, reproducibly

## Why this directory exists

The analysis was previously run through the MCP bridge, which imports into an **in-memory
copy**. `/eng_ghidra.bin` reported "edits apply but cannot be saved", so the whole
database was discarded when the program closed. Every name this project has —
`physics_step`, `IntegrateBall`, `RunShotSingleStepCaller` — was read off such a session
and typed into `symbols.json` by hand. That is why the table carries a build number and
a warning about not mixing builds: nothing could check it.

These scripts do the same work headlessly, into a project on disk, so the result survives
and can be regenerated.

## The scripts

| Script | Does |
|---|---|
| `SeedEngine.java` | Disables the three super-linear analyzers; seeds the known functions. Leaves analysis to the driver. |
| `AnalyzeEngine.java` | Runs analysis, then reports the function count and the callers of each seeded function. |
| `ExportSymbols.java` | Writes the analyzed function list as `symbols_export.json`, for diffing against `symbols.json`. |

`symbols_export.json` deliberately does **not** overwrite `symbols.json`: that file's
entries are annotated with how each was verified, which a decompiler cannot know. The
export is what the database says; the diff between them is the review.

## Running it

```sh
GH=/home/bld/ghidra_12.1.4_PUBLIC
PROJ=/home/bld/engproj
SCRIPTS=$(dirname "$0")

$GH/support/analyzeHeadless $PROJ EngineProj \
  -import /home/bld/.claude/jobs/3d85e4cf/tmp/eng_ghidra.bin \
  -processor AARCH64:LE:64:v8A \
  -noanalysis \
  -scriptPath "$SCRIPTS" \
  -postScript SeedEngine.java \
  -postScript ExportSymbols.java ../symbols_export.json

# analysis, separately -- it takes a long time and is the slow part
$GH/support/analyzeHeadless $PROJ EngineProj \
  -process eng_ghidra.bin -noanalysis \
  -scriptPath "$SCRIPTS" \
  -postScript AnalyzeEngine.java
```

Note `-noanalysis` on BOTH commands. The first must not analyse (the script is preparing
the program); the second must not either, because the headless `-process` form otherwise
runs its own analysis pass first and the script's own `analyzeAll` is then a second,
redundant one.

## What each thing taught, in the order it taught it

The setup cost four wrong API guesses, each caught by the compiler rather than by
assuming:

- the language is `AARCH64:LE:64:v8A`. `ARM:LE:64:Cortex` does not exist — the ARM
  processor module ships only 32-bit languages, and AArch64 is a **separate** processor
  directory that is easy to miss when looking for "the ARM one".
- `setAnalysisOption(program, name, value)` returns **void** in Ghidra 12. There is no
  boolean overload and no four-argument form.
- `getAnalysisOption` **does not exist** on `GhidraScript`, so a value cannot be read
  back that way. `getCurrentAnalysisOptionsAndValues(program)` is what lists the real
  option names, which matters: a mistyped analyzer name makes the setter silently do
  nothing and the run still looks successful.
- `getReferencesTo` takes an **Address**, not a Function.
- `getLoadedAddressSet()` is on the Program, not the Listing, and `MemoryBlock` is not in
  `ghidra.program.mem`.

The general rule this earned: **read the real API out of Ghidra's own bundled scripts**
(`/home/bld/ghidra_12.1.4_PUBLIC/Ghidra/Features/*/ghidra_scripts/`) rather than guessing
signatures. `GetAndSetAnalysisOptionsScript.java` is the reference for analyzer options.

## The analyzer options are found, not assumed

`SeedEngine` lists the 124 options the program actually has and matches the three
supposedly-super-linear ones against them by name, reporting any it cannot find. If one
goes missing the script says so and prints the candidates, because a silently-ignored
analyzer option leaves the wedge in place while the run reports success.

## What is expected in the output

Decompiling warnings of the form:

```
pcode error at 043f66e0: Could not follow disassembly flow into non-existing memory
```

are **expected, not a fault**. This dump is a slice — the engine's first executable
mapping only, ending at 0x043fffff — so calls and jumps into the unmapped upper region
have nowhere to go. The same reason `docs/CALLING-GAME-PHYSICS.md` records that two
plausible functions died at runtime: the code exists in the slice only up to that edge.

Function-creation failures mentioning a "referring thunk" are likewise benign — they mean
two candidate starts overlapped, and Ghidra kept one.

## What is NOT done here

`RunShotSingleStepCaller` still shows no caller. That is the finding from the previous
session, and a persisted database is what makes it re-checkable rather than a claim: if a
later run does find a caller, it will disagree with `docs/CALLING-GAME-PHYSICS.md` and
that disagreement is worth chasing. Until then the backtrace walk on the live device is
the stronger instrument — it sees the stack the game actually built, rather than the
branches a decompiler inferred from a partial dump.