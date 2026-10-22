# The five paths, measured

Date: 2026-10-18. Every entry is a measurement, not a judgement.

## A. Early allocation in a free heap region — CLOSED

One page of magic written 90% into the 402.7 MB low arena
(`0x0002000000..0x001a000000`), then the game played hard for 40s with the gate held and
four balls in flight:

```
t+04s INTACT    t+08s INTACT    t+12s INTACT    t+16s INTACT
t+20s INTACT    t+24s INTACT    t+28s INTACT    t+32s CHANGED (first diff at +0x0)
game alive: 12169
```

**28 seconds, then the allocator claimed it.** Longer than any previous attempt, and still
not ownership. A single page was used deliberately: it either survives or it does not, and
a failure costs one page rather than an object graph.

This is also the probe that should have been run before the sandbox. The sandbox wrote 6KB
of ball structs into a region that passed a 5-second window, the allocator zeroed it
mid-run, and the game died.

## B. Ask only about non-pocketing shots — VIABLE, untested

Every restore failure so far followed a pocket (`state -> 4`). Restores on an untouched
table are clean (16/16, measured repeatedly). So asking "where does this ball end up"
without pocketing should be safe. Not yet tried.

## C. One restore at the end — VIABLE, leaves the table dirty

Restoring *between* asks compounds damage (1 blob, then 3, then 12). One restore has one
chance to be wrong. Rejected earlier because it leaves the user's table modified.

## D. Redirect the ball container — OPEN, harder than assumed

The decompilation and the live disassembly together say exactly how the engine gets its
balls:

```
3b94f00  sub  x2, x29, #0x60      buffer A on the stack
3b94f04  sub  x3, x29, #0xe0      buffer B on the stack
3b94f08  mov  x0, x25             the container object
3b94f14  mov  w4, #0x10           CAPACITY IS AN IMMEDIATE: 16
3b94f18  blr  x8                  iterate(container, 16, bufA, bufB)
3b94f20  cbz  x0, skip            count == 0 -> skip everything
3b94f2c  ldr  x28, [x8]           begin
3b94f30  mov  x27, xzr            i = 0
3b94f50  ldr  x26, [x8, x27, lsl #3]     THE FETCH
```

and the loop re-reads a bound from memory **every iteration**:

```
3b94f34  ldur x8, [x29, #-0x50]
3b94f38  ldr  x8, [x8]
3b94f3c  cmp  x8, x28
3b94f40  b.eq done
```

So the earlier plan -- "write the container's bounds" -- does not apply as stated: the
capacity is a hardcoded 16, and the count comes back in a register. What IS writable is the
stack slot the loop re-reads each pass, but that requires trapping **inside** the loop on
the physics thread, which is a larger piece of work than anything attempted so far.

Measured alongside: the array address is stable across ticks (`0x6cae790f80`, 5 samples),
it lives in `[anon:libc_malloc]`, 16 of its entries validate as balls, and the bytes
immediately before it are physics doubles rather than pointers -- so it is an inline buffer
inside a larger object, not a vector with begin/end/cap that could be redirected.

## E. Consolidate — this document

## What is proven and does not depend on any of the above

* `IntegrateBall` behaviour: `+0x30` velocity is a real input, `+0x2A4`... correction,
  `+0xA4` state is writable and honoured, `state == 4` means pocketed.
* A **chosen** ball was pocketed twice, on shots that geometry computed (ghost-ball
  direction, power from the measured reach curve).
* The live physics is decompiled from a dump verified 10/10 against the running process:
  the substep driver, the per-ball integrator, the swept-AABB collision test, and the
  constants (`1.5`, `120`, `1e-11`, `2.5`, `2/7`, `2pi`, `3pi/2`, `sqrt(3)`).
* The old `eng_ghidra.bin` is a different build; every offset in
  `docs/CONSOLIDATED.md` is stale against the running game.
* The oracle answers correctly but cannot be *repeated* safely, because restoring a
  pocketed ball to its original bytes is not always possible.
