# AppDome on this exact game — what a published analysis establishes

Source: `ngiokweng.github.io/2026/04/17/Appdome分析` — same package
(`com.miniclip.eightballpool`), version 56.19.0. The author reverse-engineered AppDome's
protection on the retail build. This is the first external evidence about the thing that has
blocked every `.text` route in this project, and it independently confirms what was measured
here by experiment.

## The engine dump is the game

The article names the game logic module:

    libgame-BPM-GooglePlay-Gold-Release-Module-3919.so

and states it **is** the decrypted `8peQFPY8peRAVCWABhddi9W5QtKCqKuZAsUc0k9xOkoP69jApP` —
the packed payload. That is the 70 MB `r-xp (deleted)` mapping this project dumps as
`eng_live.bin`. So the dump really is the game's own code, and Ghidra is analysing the right
binary once the dump is taken from the live process (see LIVE-PHYSICS.md).

## Why a KPM BRK+XOL hook kills the game, and a heap write does not

The article traces the detection chain (their offsets, different build):

    sub_268CB8   entry: reads /proc/<pid>/maps
      sub_26952C filters EXECUTABLE, FILE-BACKED mappings with a pathname
        sub_26D158 opens the file those mappings came from, mmaps it, and compares
                  the in-memory segment against the file on disk (sha256)
          sub_2E2AFC raises the threat event

**It is a file-versus-memory integrity check on executable, file-backed mappings.**

That explains, exactly and without further experiment:

| route | writes to | file-backed .text? | result |
|---|---|---|---|
| GameGuardian / holdbyte | `/proc/pid/mem`, heap | no | survives |
| kfrida `hook_func` BRK+XOL | `.text` bytes | **yes** | "Security Threat Detected", process ends |

Our own measurement agrees: the `.text` hook produced a deliberate exit with no tombstone,
no dmesg line and no fatal signal, and the game printed "security threat detected". The
article's chain says that message originates from the integrity comparison, not from a
Frida-string scan or a port check.

Consequence worth stating plainly: **any route that modifies file-backed executable pages is
detectable, and defeating that check would mean defeating AppDome itself.** The gate route is
correct precisely because it never does.

## The game exposes a named function table

The article reports:

    struct FunctionTableItem { char* name; char* paramsFormat; void* fn; }

and that hooking `canMoveBalls()` at `base + 0x2DC11E8` on 56.19.0 made every ball movable.
It also says the ball-coordinate APIs are reachable through the same table.

**This build has the names.** Found in the verified live dump:

| name | engine offset |
|---|---|
| `canMoveBalls` | `0x23E5CDA` |
| `getBallPositionForNumber:` | `0x242BB3C` |
| `setVelocity:` | `0x22D2F45` |
| `setPosition` | `0x224293A` |
| `getPositionForIndex:` | `0x224B493` |
| `ballPositions` | `0x248C7C8` |

plus `BallPositions"{unordered_map<int, MC...` in the serialisation metadata, which says the
ball map is an `unordered_map<int, ...>` — consistent with the hash lookup the hot loop was
doing (ENGINE-HOTLOOP.md), though that specific loop resolved analytics names.

**The table is not a static record array in the image** — a search for 24-byte
`{name*, format*, func*}` records found none.

**Nor is it reachable by a pointer to the name at runtime.** Measured: the string
`canMoveBalls` is confirmed present at `engine+0x23E5CDA` (read back and verified), and a
device-side search of every readable mapping in the process found **0 mappings containing a
qword pointing at it**.

So the table is either built per-call and torn down (so nothing points at the name while the
game idles), or it stores names inline rather than as pointers. Either way it is not a
resident structure that can be located by pointer-chasing from a name — the article's
approach (hook a known table index) works because the hook fires *while the table exists*.

Reaching it would mean trapping on a call that uses the table, which is the same class of
work as every other `.text`-adjacent route here. Not pursued.

What the names are still good for: `getBallPositionForNumber:`, `setPosition`, `setVelocity:`
and `ballPositions` exist as strings, which confirms the game exposes ball coordinates
through a named API, and `BallPositions"{unordered_map<int, MC...` confirms the ball map is
an `unordered_map<int, ...>`. Those are facts about the game's design; the addresses behind
them are not currently reachable.

## What this changes about the plan

* The `.text` route is confirmed dead by an independent source, not just by our own crash.
  Stop revisiting it.
* The named table is a better target than the physics internals, because it is *names*, and
  names do not need decompilation or a symbol table.
* `setVelocity:` existing as a named function is notable: it suggests velocity is meant to be
  set through an API, which is consistent with the measurement that `+0x30` is a real input.

## Caveat

The article is for **56.19.0** and every offset in it differs from this build. Only the
*structures* transfer: the detection chain's shape, the table's layout, and the method
names. Treat every number in it as belonging to a different image, for the same reason
`docs/CONSOLIDATED.md`'s offsets turned out to be stale.
