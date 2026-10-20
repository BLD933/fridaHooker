# The MCRenderer crash, located statically

Crash observed 2026-10-20 12:01 on pid 2306:

```
Fatal signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x40 in tid 2602 (MCRenderer)
Cause: null pointer dereference
          #00 pc 0000000003cba348   (engine + 0x3CBA348)
          #01 pc 0000000002c482cc   (engine + 0x2C482CC)
```

`0x3cba348` is a **runtime offset**. The Ghidra address is `offset + 0x100000` =
**`0x3dba348`** (see STATIC-CROSSCHECK.md for the conversion and why it bites).

## The instruction

```
0x3dba338  stp x29,x30,[sp,#-0x30]!
0x3dba348  ldr x20,[x0,#0x40]      <-- fault: x0 == 0, fault addr 0x40
```

So `x0` was **NULL**, and the load is `param_1 + 0x40`, *not* the ball's radius
(`ball+0x40`). Two different structs, same offset — the coincidence is why the
first reading was "the radius field of a null ball", which is the wrong shape of
the right idea.

## The function: a handle -> object lookup cache

`FUN_03dba338` decompiled:

```c
piVar9 = *(int **)(param_1 + 0x40);        // the cache, lazily allocated
if (piVar9 == NULL) {
    lock(0x548b4a8);
    if (*(long *)(param_1 + 0x40) == 0) {  // double-checked
        piVar9 = malloc(0x648);
        *piVar9 = 0;                       // count = 0
        *(int **)(param_1 + 0x40) = piVar9;
    } else { piVar9 = NULL; }
    unlock(0x548b4a8);
}
iVar1 = *piVar9;
for (i = 0; i < iVar1; i++)
    if (*param_2 == *(long *)(piVar2 + 2)) return piVar2[0xca];   // HIT
... walk param_1 -> *(param_1+8) -> ... looking in each node's child list ...
LAB: uVar10 = *puVar7;
if (iVar1 < 100) { lock; *piVar9 = iVar1+1; store(handle, uVar10); unlock; }  // MISS: cache it
return uVar10;
```

It is a **100-entry handle→pointer cache**, keyed on a handle in `*param_2`, and it
fills by walking a chain of parent objects (`param_1 + 8`) and their child tables
(`param_1 + 0x38`). A miss returns a default and caches it.

The function **guards `param_1 + 0x40` but never guards `param_1` itself.**

## The caller, and the one unguarded path

`FUN_03dba2bc(param_1, param_2)` — **called from 8,613 sites** — is the engine's
general resolver, and it does guard:

```c
if (param_1 != NULL) {
    plVar3 = *param_1;
    if (plVar3 != NULL && !(plVar3[4] >> 2 & 1)) { ...register... }
    return FUN_03dba338(plVar3, param_2);
}
return FUN_03dba30c;              // NULL handle -> a stub that returns 0
```

This is the path the **physics** uses. The ball fetch is:

```
0x3b94f50  ldr  x26,[x8,x27,LSL #3]   ; the ball pointer
0x3b94f5c  bl   0x3dba2bc             ; resolve its vtable/handle
0x3b94f6c  blr  x8                    ; CALL THE RESULT, unconditionally
0x3b94f70  tst  w0,#0xff              ; then test the returned byte
```

The second caller is where the guard is missing:

```c
void FUN_03dba494(long param_1)
{
  FUN_03dba338(*(undefined8 *)(param_1 + 8));   // no NULL check on the loaded field
}
```

## Why this is the likely cause of the intermittent deaths

The engine treats a failed resolve as "returns 0" rather than "does not happen":
`FUN_03dba30c` is a 20-byte stub that returns 0, and the physics immediately
executes `blr x8` on it. A null object entering through `FUN_03dba494` — which
passes `*(param_1+8)` unchecked — hits the cache with `param_1 == NULL` and faults
on the very first load, exactly at `+0x40`.

This fits the observed shape: it is **not** tied to a particular shot, it lands in
`MCRenderer`, and it is rare. An object-graph lookup that walks parent chains will
race with anything that tears down or re-creates a node while the physics thread is
resolving through it — which is precisely what writing the ball array is.

## What this does not yet prove

The static argument says **how** the crash can happen, not that a given run caused
it. Closing that needs the faulting value of `x0` — from a tombstone unwind or a
watchpoint on the array during a fire — and that has not been captured. Until it
is, "the array write tears down a node the resolver is walking" is a hypothesis
with a mechanism behind it, not a measured fact.
