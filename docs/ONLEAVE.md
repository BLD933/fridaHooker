# onEnter / onLeave

Frida's shape, over arm64 hardware breakpoints. Both halves are here; read the table
above first for which of them touches the target's code.

**Read the `.text` note first — it is the one thing here that is not what it looks
like.**

| mechanism | writes the target's `.text`? | used by |
|---|---|---|
| perf breakpoint (`rdwatch`, `rdbt`, `hook_hw`) | **no** — programs the arm64 debug registers | reading, on both sides |
| BRK + XOL (`hook_func`, `write_reg`, `write_ret`, `skip_func`) | **yes** — plants a 4-byte `BRK` with `access_remote_vm(KF_FOLL_WRITE\|KF_FOLL_FORCE)` | every WRITE |

So the writes here are not free of the integrity surface the perf path avoids. The BRK
is restored on the unhook path and every write is read back and verified, but a scanner
that reads the code at that instant sees a `BRK`, not the original instruction. Nothing
in this file claims otherwise, and neither should a caller: `write_ret` is a
**kernel-side** write, and the honest description of the whole write surface is "needs
root, needs a kernel module, and briefly replaces four bytes of code".

If the target is checked hard enough to notice, use the perf path and accept that
writing is then impossible — `struct pt_regs` is the only handle, and userspace perf has
no way to write through it.

## The surface

| | read | write |
|---|---|---|
| **onEnter** — arguments | `capture_at(addr, regs)` | `write_reg(addr, v, reg)` |
| **onLeave** — return value | `exit_at(addr)` | `write_ret(addr, v)` |

```python
hook.interceptor.attach(oneshot, on_enter=on_e, leave_value=0xCAFE)
```

## What each one does

- `write_reg(addr, v, reg)` — writes x0–x3 **at the entry**, before the first
  instruction. The function **sees** a different argument.
- `write_ret(addr, v)` — writes x0 **at the caller's resume address**, after the body
  has run. The caller **receives** a different return.
- `skip_func` — writes x0 *and* redirects pc to lr. The body **never runs**. Not the
  same as either of the above.

## The ordering constraint

`write_ret` arms a breakpoint at the address the caller resumes at, and that address is
captured when the function is **entered**. So:

1. arm the entry
2. let the function be called **once**
3. arm the return

Before any call, the module answers `ERR: function not entered yet`. It does not arm
at address 0 — that would be a trap in an unmapped page.

`Interceptor.attach` does all three in order and waits for the first call.

## What this hardware will not do

These are refused, not silently approximated:

- **`on_leave` as a callback.** The leave trap is consumed in the kernel; the target
  never returns to userspace, so there is no moment to run Python at the return.
  Use `leave_value=<int>`, which arms the same trap with a constant.
- **Float/SIMD registers.** `struct pt_regs` is `regs[31] + sp + pc + pstate`, and
  `perf_reg_value()` caps at 33. There is no `d0` to read or write through any
  mechanism built on this kernel. A float is reached through the address it points at.
- **Per-call writes.** A rule belongs to an address, not an invocation. `set_arg` and
  `set_retval` persist until changed or detached.
- **A synchronous `this.context`.** A hardware breakpoint does not stop the thread, so
  a callback runs after the function has already started.

## Verifying

```
python3 checks/onleave_delivery.py     # the caller RECEIVES the value (needs the phone)
python3 checks/onleave_check.py        # the refusals and the arming
```

`btshape` needs its `exit2` mode for the delivery test: a return hook can only be armed
*after* a call, so a target that calls once per process can prove the hook arms and
never that the caller receives anything.
