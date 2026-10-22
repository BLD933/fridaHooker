# Why restoring the real balls crashes the game — and why cloning is mandatory

Date: 2026-10-18. Evidence: `logcat -b crash`, engine pid 23822, tid 24100 (`MCRenderer`).

## The crash

```
Cmdline: com.miniclip.eightballpool
pid: 23822, tid: 24100, name: MCRenderer
signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0072617764726170
x8         0x6572617764726168
```

Those two values decode as ASCII:

```
fault addr  0x0072617764726170  ->  "pardwar\0"
x8          0x6572617764726168  ->  "hardware"
```

**The engine dereferenced a string as if it were a pointer.** Reading little-endian text out
of a fault address is the signature of a corrupted pointer, and "hardware"/"pardwar" are
heap strings — the ball struct's memory had been freed and reused for something else, and a
write landed on the new occupant.

The crash is on the **physics thread**, in engine code, reached from
`com.miniclip.utils.NativeRunnable.run` through JNI — not from a shot and not from a UI
thread.

## What this proves

Restoring "the old bytes" over a real ball struct is not a safe operation:

1. Pocketing a ball changes the engine's container. The struct at that address is no longer
   the ball it was.
2. The freed block is reused. Writing 384 bytes of the previous occupant over it corrupts
   whatever now lives there.
3. The corruption surfaces later, as the engine dereferences a string.

That is why the restore failed by growing amounts — **1, then 3, then 12 balls differing** —
and why it is not a bug in `Memory.restore()`. `restore()` writes exactly what it was given.
The address is what went stale.

## Why this makes cloning mandatory rather than optional

Every route that writes to the real ball structs and tries to put them back has the same
failure mode. The only safe way to ask "would this shot pocket that ball" is to run the shot
on **copies**, leaving the real structs untouched, so there is nothing to restore.

That was tried (the sandbox) and it worked mechanically — the engine integrated sixteen
copies and the originals did not move by 1e-3 — but it died because the copies were placed
in memory the game owned. Two placements were tried and both failed:

| placement | outcome |
|---|---|
| a 6144-byte zero run in the game's writable segment | passed a 5s window, then the allocator zeroed it mid-run and the game died |
| the array's spare slots (16..23) | they are not spare: they hold unaligned addresses into the executable segment |

The game's own allocator is reachable in principle — the decompilation shows
`func_0x043f6480` is `malloc` and `FUN_03a95f10` allocates fixed structures at startup — but
> **Retracted (2026-10-18).** This paragraph used to read: *"calling it requires executing
> code in the process, which requires writing `.text`, which AppDome kills"*. Neither half
> holds. `PtraceLeave` already writes registers without touching code, and a ptrace attach
> to the physics thread (`MCRenderer`) has since been **measured to survive** — attach, run,
> hold stopped, detach, game alive afterwards. No `.text` write is involved. See
> `SURVIVES-TRACING.md`. What the Appdome analysis actually shows is a maps-plus-byte-compare
> integrity check over executable mappings **that have a pathname**, which a data write to
> anonymous memory does not violate.

There is no Lua or JavaScript VM in the image to script through: the verified live dump
contains no `luaL_newstate`, no `lua_pcall`, no `ScriptingCore`.

## What is still true and usable

* The **oracle answers**: a chosen ball, at a chosen position, went `state 1 -> 4` when the
  shot geometry picked was played. Twice, independently.
* Velocity at `+0x30` and state at `+0xA4` are both real inputs.
* The gate route writes only `/proc/pid/mem` and has never triggered AppDome.
* `Memory.read_region`, `write_mem` chunking, `alive_for`/`restart_of`, `is_tgid` and the
  chain parser are all fixed with tests — 418 passing.

## The one route left for a repeatable oracle

Ask once, read the answer, and **let the game keep its own state** — do not restore. That
means accepting the shot happened, which is fine for a single question and unworkable for a
search.

For a search, the clone has to be placed somewhere the game will not reclaim, and the only
such place that has been identified is memory the game itself allocates. Reaching it needs
code execution. So the search route is blocked at the same wall as everything else:
**content with data, closed on code.**
