# The live physics engine, decompiled — and why the old analysis was wrong

Date: 2026-10-18. All measurements against pid 20880, engine base `0x6edfce3000`,
verified dump `/home/bld/engproj/eng_live.bin` (70,197,248 bytes,
md5 `f1f30a018d2e13e5d9b993c22f70167d`).

## The dump that the whole project was built on is a DIFFERENT BUILD

`eng_ghidra.bin` does not match the running game. Measured at ten spread offsets:

```
+0x0       SAME      +0x2100000  DIFF
+0x100000  DIFF      +0x2900000  DIFF
+0x900000  DIFF      +0x3100000  DIFF
...
0 of 9 identical
```

So every offset in `docs/CONSOLIDATED.md` — `physics_step 0x3A94DD4`,
`ball fetch 0x3A94F50`, `IntegrateBall 0x3A90FD8`, `RunShotSingleStep 0x3A9583C` — was
derived from an image that is not the one running. That explains, without any further
mystery: "IntegrateBall" decoding as a destructor epilogue, `0x2C4856C` decoding as SVE
garbage, and the tiny trap counts on a supposedly hot "physics_step".

A fresh dump was taken and **verified against the live process at ten offsets, 10/10
identical** before anything was analysed from it.

## Address conversion

```
engine_offset  = runtime_address - engine_base
ghidra_address = engine_offset + 0x100000      (Ghidra base 0x100000)
```

## The shot step: `FUN_03b9583c` = engine+0x3A9583C

The one documented offset that survived into this build. Decompiled:

```c
void FUN_03b9583c(double dt, undefined8 shot)
{
  lVar2 = func_0x03b95ff0(0x5451850, &shot, ..., &puStack_30, &uStack_31);
  *(double *)(lVar2 + 0x20) = *(double *)(lVar2 + 0x20) + dt;   // accumulator += dt
  func_0x03b94dd4(uStack_40, lVar2 + 0x18, 1);                  // step(shot, w2=1)
}
```

`+0x20` is a **running double accumulator**, exactly as CONSOLIDATED.md recorded. That
claim was right; the offsets around it were not.

## The driver: `FUN_03b94dd4` = engine+0x3A94DD4

Not a prologue — a 2272-byte loop. Its shape:

```c
dVar19 = *(double *)(param_2 + 8);          // param_2+0x8 = REMAINING time
while (plVar21 < dVar19) {                   // while substep < remaining
    ... walk balls ...
    iVar2 = *(int *)(lVar17 + 0xa4);         // ball state at +0xA4
    if ((iVar2 == 1 && isMoving()) || iVar2 == 2) { ... }
    *(double *)(param_2 + 0x10) += substep;  // param_2+0x10 = accumulated
}
*param_2 = '\0';                             // param_2+0x0 = THE GATE FLAG
```

**`param_2` is the timestep struct**, and its three fields are exactly what the gate route
has been writing:

| offset | meaning |
|---|---|
| `+0x0` | the gate byte — the thing `holdbyte` holds at 1 |
| `+0x8` | remaining time for this tick |
| `+0x10` | accumulated time |

## The per-ball integrator: `FUN_03b941d0`

```c
iVar10 = *(int *)(param_3 + 0xa4);            // state
if (*(int *)(param_3 + 0xa0) == 9) ...        // +0xa0 = ball TYPE

if (iVar10 == 2) {                            // MOVING
    dVar16 = dVar16 * dRam0000000005451810;   // FRICTION constant
    new_x = pos_x + ((vel_x + spin_x * K) - offset_x) * dVar16;
    new_y = pos_y + ((vel_y + spin_y * K) - offset_y) * dVar16;
    setPosition(new_x, new_y);                // virtual at vtable+0x... (0x4ec6ec8)
}
else if (iVar10 == 1 && type != 9) {          // RESTING
    // swept collision against every other ball, resolve, set state
}
```

The update is explicit and readable: **position += (velocity + spin term) × dt × friction**.
That is the integrate, and it is arithmetic on plain doubles — no hidden solver.

## The swept-collision test: `FUN_03b93d98`

```c
dVar4 = pos_x + vel_x * dt;
dStack_38 = pos_y + vel_y * dt;
// build a swept AABB from (pos, pos+vel*dt)
uVar2 = func_0x03a56980(&x0,&y0,&x1,&y1,&box,&box2);
return uVar2 & 1;                             // 1 = the swept path hits the box
```

This is literally "does this ball's path reach this box" — the pocket question, already
implemented by the engine.

## The live ball struct, read field by field

```
+0x000  vtable pointer
+0x008  335.5556
+0x010  136.0        <- halfwidth, the validator
+0x018  heap pointer
+0x020  -63.5        <- pos_x (the cue)
+0x040  3.80048      <- radius
+0x084  0.00003      <- spin
+0x088  0.5f
+0x0A0  ball type
+0x0A4  1            <- state, the field the integrator branches on
```

The decompiled offsets and the live struct agree. The struct in `hooker/types.py` is
correct for this build; the function offsets around it were not.

## What this changes

* The physics is **not** opaque. It is a 2K-byte function doing 2D kinematics with a
  friction constant, plus a swept-AABB collision test.
* `state == 2` means moving, `state == 1` resting — the integrator branches on both, and
  pocketing was observed to set `state == 4`.
* The gate byte, the timestep and the accumulator are all fields of one struct, which is
  why holding one byte makes the whole thing run.

## The physics constants, read from the live process

The executable dump does NOT contain them: `0x5451810` is a Ghidra address, so engine offset
`0x5351810`, which is 87 MB into a 70 MB image. The engine is four mappings and only the
`r-xp` code segment was dumped; the constants live in a data mapping, so they had to be read
from the live process at `engine_base + (ghidra - 0x100000)`.

All as **f64** (the f32 view of these is the misaligned half of each value, which is why
reading the width wrong turns 1.5 into 1.9375):

| offset | value | role |
|---|---|---|
| `0x5451800` | 0.02 | |
| `0x5451808` | 0.01 | |
| `0x5451810` | **1.5** | the constant multiplied into the moving-case update |
| `0x5451818` | **120** | resting-case factor |
| `0x5451820` | **1e-11** | substep threshold — near-zero, not a timestep |
| `0x5451828` | **2.5** | spin term K |
| `0x5451830` | 0.285714285714 | = **2/7** |
| `0x5451838` | 6.28318530718 | = **2pi** |
| `0x5451840` | 4.71238898038 | = **3pi/2** |
| `0x5451848` | 1.73205080757 | = **sqrt(3)** |

`2/7` and `sqrt(3)` are not arbitrary: they are the billiard mass ratio for a solid against
the cue (7/2 = cue/solid) and the rack geometry constant. Their presence is the strongest
evidence that this block is the billiards model and not some unrelated math table.

### What is NOT yet established, and must not be claimed

The decompiler shows the moving-case update as

    pos += (vel + spin*K) * dt * dRam_5451810        // dRam_5451810 = 1.5

**1.5 as a direct multiplier on a position update would make balls accelerate**, which is
not what a friction model does. So one of these is true and has not been distinguished:

  * 1.5 is not the friction factor and the decompiled expression is not the real
    arithmetic — a Ghidra artifact from the switch tables in this function (the function
    contains jump tables, which decompilers routinely mis-render);
  * 1.5 scales a different quantity (a substep count, or an inverse);
  * the friction is applied elsewhere and this is a coefficient on something else.

Until that is settled the integrator can be DESCRIBED but not EVALUATED. Running the engine
remains the only trustworthy way to get an answer, and the gate route already does that
correctly.

### The honest state of "evaluate by hand"

Not achieved. The constants are known, the control flow is known, and the struct layout is
verified against the live process — but the one expression that matters has a decompiler
artifact in it, and guessing which term is really the friction is exactly the kind of
plausible-looking wrong number this project keeps getting bitten by.
