# Static cross-check of the live findings against the stored Ghidra analysis

Date: 2026-10-20. Project `/home/bld/engproj/EngineProj.gpr`, program `eng_ghidra.bin`
(version 9, 38,545 functions). Runtime base on this run `0x77c906e000`, pid 26879.

## The address conversion, and the mistake it catches

```
engine_offset  = runtime_address - engine_base
ghidra_address = engine_offset + 0x100000          (LIVE-PHYSICS.md)
```

My first pass disassembled `0x3a94dd4` — the **engine offset**, not the Ghidra address — and
read a 16-byte allocator and a list-node swap instead of the physics step. That is the exact
failure this project keeps paying for: a plausible disassembly of the wrong address. The
check that catches it is the prologue. At `0x3b94dd4` the code opens with `stp d9,d8,[sp,#-0x70]!`
followed by eight register saves and `sub sp,sp,#0x230` — a 2272-byte function. At `0x3a94dd4`
it opened with `ldr x0,[x1,#0x20]` into a ten-instruction stub.

## Verified: every load-bearing claim

| claim | evidence in `eng_ghidra.bin` | |
|---|---|---|
| gate is `ldrb w8,[x22]; cbz` | `0x3b94e7c ldrb w8,[x22]` / `0x3b94e80 cbz w8,0x3b94ea0` | **exact** |
| gate byte is cleared at the end of the step | `0x3b95674 strb wzr,[x8]`, x8 = param_2 | **exact** |
| `x22` is the timestep struct | `x22 <- param_2` in the prologue (`mov x20,x0; mov x22,x1`) | **exact** |
| ball array fetch | `0x3b94f50 ldr x26,[x8,x27,LSL #3]` — same `LSL #3` the heap dumps showed | **exact** |
| the fetch is at step+0x17c | `0x3b94f50 - 0x3b94dd4 = 0x17c` | **exact** |
| ball type at `+0xA0` | `0x3b94258 ldp w8,w23,[x20,#0xa0]` then `cmp w8,#0x9` | **exact** |
| ball state at `+0xA4` | `0x3b943dc ldr w8,[x0,#0xa4]` / `cmp w8,#0x1`; `0x3b945ec ldr w19,[x20,#0xa4]` | **exact** |
| state 2 = moving, state 1 = resting | `0x3b94644 cmp w19,#0x2` branches one way, `0x3b9464c cmp w19,#0x1` the other, and the `+0xA0 == 9` test sits under the `state==1` arm | **exact** |
| position and velocity are SIMD pairs | `0x3b947e4 ldp q0,q1,[x29,#-0xc0]` holds pos.xy and vel.xy; the whole update is `v0.2D` ops | **exact** |
| integrate = `pos += (vel + spin*K - offset) * (dt*friction)` | `fmul v1,v1,v2` (spin×K), `fadd v0,v0,v1`, `fsub v0,v0,v2`, `fmul v0,v0,v1` (× dt·friction), `fadd v0,v1,v0` (× pos) | **exact**, and it is the doc's formula term for term |
| swept collision | `0x3b945e0 bl 0x3b93d98` — the address LIVE-PHYSICS names for the swept-AABB test | **exact** |

## One claim that is right but was not proven here

`velocity at ball+0x30` is not a load the integrator makes: the ball is read through its
vtable, so the position and velocity arrive in `q` registers from a call, not from a fixed
offset. `hooker/types.py` records the offset from a heap diff taken while a ball was in
flight, and the write demonstrably works — every shot in this session was fired by writing
`+0x30`. So it is **measured, not statically confirmed**, and it is recorded as such rather
than promoted.

## The two labels that are wrong in the stored analysis

- **`physics_step` at `0x03a94dd4`** is an 8-byte stub that ends in `br x2`. The real
  function is at `0x3b94dd4`, 0x100000 higher: the stored name was attached to an
  engine-offset address inside a Ghidra program based at `0x100000`.
- **`IntegrateBall 0x03a90fd8`** and **`RunShotSingleStep 0x03a9583c`** have the same
  +0x100000 problem. The real integrator is `0x3b941d0`; the shot step is `0x3b9583c`,
  whose decompilation (`accumulator += dt; step(shot, 1)`) is what LIVE-PHYSICS quotes.

These three names are the ones the project carried from the pre-`LIVE-PHYSICS` dump. The
lesson is not "the names are junk": it is that **a symbol name in a Ghidra database is a
claim about a base address**, and a database imported from a raw dump has no base to check
it against.

## What this does not establish

The statements above are properties of `eng_ghidra.bin`. That program was dumped from an
earlier launch, but the offsets are corroborated three ways: they are the addresses the
running process traps at, the documented line lengths match instruction-for-instruction,
and the `step+0x17c` fetch lands on the `ldr ...LSL #3` the heap dumps produce. The
static/run match here is `0x3b94f50 - 0x100000 = 0x3a94f50` = `fetch - base` measured live.
