# What the existing 8 Ball Pool cheats actually do — and what it corrects

Date: 2026-10-18. Sources: GameGuardian's long-line script threads (8 Ball Pool "Long line"
v4.1 by Hamzababas, and "8 Ball Pool Hack" v1.4.0), plus a Steemit walkthrough.

## The method every one of them uses

**GameGuardian memory scanning + `pwrite` to `/proc/<pid>/mem`.** Not an Xposed module,
not native injection, not a `.text` patch. The long-line cheat searches for a DWORD, writes
a neighbouring DWORD, and the aim line changes.

That is exactly the gate route this project already uses, and it explains the whole split
seen in this session:

| route | writes | AppDome |
|---|---|---|
| GameGuardian / `holdbyte` | `/proc/pid/mem` | survives — no `.text` touched |
| kfrida `hook_func` | a 4-byte BRK into `.text` | **killed** — "security threat detected" |

So the cheat community converged on the same constraint this session measured, and the
route that works is the one already built.

## The aim length is a float, and the constant is not magic

The walkthrough says: search `1075734118`, then change `107` to `108`.

Decoded: `1075734118` = `0x401E6666` = a float32 of **2.475**. `1075734119` is the very
next representable float — one ULP above it. So the cheat is **nudging a float by one ULP**,
not setting pi. I initially mis-read the bytes as `0x40210006`; the decode says 2.475.

Consequences:

1. **The aim line length is a plain writable float32**, held in memory and nudged, not
   computed through a chain of calls. It is reachable with the mechanism already proven.
2. **It may not be in the engine mapping.** GameGuardian scans the whole process, and one
   cheat is described as working only on emulators (Gameloop / SmartGaga), which suggests
   part of it lives outside the engine's `.so`.
3. **`docs/CONSOLIDATED.md` section 9 is wrong on one point.** It concludes "the aim
   computation is outside this engine image -- most likely the Java/Kotlin layer calling in
   through JNI", from three converging zero-trap probes. Cheats change a float without
   touching the engine's code at all, which is compatible with the computation being
   inside the engine and merely *not called* on the paths those probes covered. The
   conclusion that no in-engine writer exists may survive; the conclusion that the
   computation is out-of-process does not follow from the evidence and is now doubtful.

## What this opens, and in what order

1. **Scan for the float.** Find 2.475 across the process's writable mappings. Cheap,
   read-only, and it either lands immediately or refutes the whole approach.
2. **If found, nudge it and confirm the line changes.** That is the aim control, achieved
   through the one write path this game permits.
3. Only then consider anything involving the physics.

This is strictly better than the trap route that AppDome closed, because it is the mechanism
the cheats themselves use.

## Caveat on the sources

The scripts are distributed as **compiled Lua bytecode**, so the working addresses are not
readable. The 1075734118 value comes from a forum walkthrough for an older version
(2018, and the "cue changer" thread predates that). The current build's value may differ.
That is exactly why step 1 is a *scan* rather than a write: the number is a hypothesis to
test, not a constant to trust.
