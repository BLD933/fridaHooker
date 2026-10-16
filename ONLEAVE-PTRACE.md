# .text-free onLeave: what this device can and cannot do

## The question

`onEnter`/`onLeave` including the register write, **without writing to `.text`**.

Every previously verified onLeave in this project came from the KPM's BRK+XOL engine,
which plants a 4-byte `BRK` at the patch site with
`access_remote_vm(FOLL_WRITE|FOLL_FORCE)`. That writes code, and
`hooker/intercept.py` says so itself:

> WRITING does. Every write here goes through the KPM's BRK+XOL engine... read
> freely and stealthily; write with root and a kernel module, accepting four bytes of
> code are briefly not the original.

So the write half never met the bar. Reading does: `perf_event_open` programs the
arm64 debug registers, which is why `rdwatch` gets 1.3M hits inside a game that
SIGKILLs a process for a `BRK` in its code.

## The answer: no, not with what this device has

Measured on kernel `4.19.191-27193134-abA037GXXS8CYE1`, arm64, 2026-10-16. Every
claim below is a measurement with the binary that produced it.

| # | Question | Answer | Evidence |
|---|---|---|---|
| 1 | Can ptrace read/write a tracee's registers at all? | **Yes** | `pt_diag.c` |
| 2 | `PTRACE_GETREGS` / `PEEKTUSER`? | **No — EIO** | `pt_diag.c` |
| 3 | `PTRACE_GETREGSET(NT_PRSTATUS)`? | **Yes, 272 bytes** | `pt_diag.c` |
| 4 | Can `PTRACE_SYSCALL` cross a *blocking* syscall? | **No** | `pt_syscall.c` |
| 5 | Can `PTRACE_SINGLESTEP` cross one? | **No** | `pt_cross.c` |
| 6 | Can ptrace program a hardware breakpoint (`NT_ARM_HW_BREAK`)? | **No — ENOSPC** | `pt_hwbreak.c`, `pt_slots.c` |
| 7 | Is the ENOSPC transient, or does the device grant zero execute slots? | **Zero** | `pt_slots.c` |
| 8 | Can `orig_x8 = -1` skip a blocking syscall? | **No — kills the target** | `ptrace_onleave.c` |

### 1–3: the write mechanism exists, but not the accessor everyone uses

```
waitpid -> 7894 status=0x80057f stopped=1 sig=5
GETREGS: I/O error
GETREGSET ok: kernel took 272 bytes
  [ 0] x0   = 0x00000000ffffff9c
  [31] sp   = 0x0000007fd56dbff0
  [32] pc   = 0x0000007f424ea4e4
  [33] pstate = 0x0000000080001000
```

A perfectly good SIGTRAP stop, and `GETREGS`/`PEEKTUSER` both answer `EIO` while
`GETREGSET` works. Every arm64 ptrace example on the web uses the old accessor, so
this reads as "register access is blocked on this device" — the same shape of mistake
as concluding hardware breakpoints do not work here, which this project retracted
once already (`docs/HW-BREAKPOINTS-RETRACTED.md`).

### 4–5: and you cannot walk to the address either

The walk is a ptrace stop per instruction, because no breakpoint may be planted and
nothing may be written. Both step modes fail at a blocked syscall:

```
=== pt_syscall.c, thread parked in read() on the gate, 10 stops asked for ===
 1 SIGTRAP   pc=0x75eeb554e8 x8=0x38 (nr=56)
   ...nothing until the 20s cap
```

`nr=56` is `__NR_read`: the syscall **entry** stop, and no exit stop while it blocks.

```
=== pt_cross.c, single-stepping toward svc #0, gate released at 6s ===
attached at pc=0x75021224e4
never landed on svc (pc=0x7502141630, 1999 stops)
```

1999 single steps, never once on `svc #0`. Both mechanisms hand the tracer back to
the kernel and never come back.

### 6–7: so try the feature that avoids the walk

`PTRACE_SETREGSET(NT_ARM_HW_BREAK)` programs the debug registers — the same
hardware perf uses — with nothing written to code. If that worked, the whole problem
dissolves. It returns `ENOSPC`, and the follow-up localises it:

```
1 breakpoint, len 4                -> ERR No space left on device
4 breakpoints, len 4               -> ERR No space left on device
1 breakpoint, len 99 (invalid)     -> ERR No space left on device
1 breakpoint at address 1          -> ERR Invalid argument
1 data watchpoint, len 8           -> Invalid argument
```

`address 1` gives `EINVAL` while a **valid** address gives `ENOSPC`. The kernel
validates the address *before* it consults slot availability, so `ENOSPC` means the
execute-breakpoint pool is empty — not full, not contended, empty. arm64 splits the
registers (6 BAS, 6 BVR, 4 SSR), so six execute slots should exist.

The KPM is not the holder: identical before and after a detach. (That detach itself
failed on the superkey, so "the KPM does not hold them" is supported by the
unchanged result rather than proven by a clean release.)

### 8: and the last workaround kills the target

Rewriting `orig_x8` (`__NR_x8`, slot 8 of the same register array) to `-1` at a
syscall-entry stop makes the kernel refuse the call. It is not accepted as a syscall
number on this kernel, and it does not skip anything — it just corrupts the stop:

```
GETREGSET at 22 stops: No such process
```

## What follows

`perf_event_open` is the only `.text`-free mechanism on this device, and it is
read-only: `perf_reg_value()` caps at `PERF_REG_ARM64_MAX` (33) = `x0..x30`, `sp`,
`pc`. There is no `d0`/`s0` and no write-back path. The KPM's BRK+XOL engine is the
only working write path, and it writes four bytes of code.

So the goal is **not achievable on this device** with the available mechanisms. Not
"not yet implemented" — the enabling capability is absent.

## What still works, and is verified

`ptrace_onleave.c` demonstrates the whole shape against a known pc, with the target
already parked there: read the arguments, rewrite `x0` at the entry, capture `lr`,
redirect `x30` to a trampoline so the return cannot be missed, rewrite `x0` as the
function returns, restore `lr`, detach. No instruction is patched, no code page is
made writable. The limitation is *arriving* at the address, not the hook once there.

`pt_target.c` is the test target: `victim()` takes an argument and returns `arg + 1`,
so every call's return value is distinct and a rewrite is unmistakable. It parks on a
host-released gate, because the walk is slow and a target that finishes first proves
nothing. Its first version was `volatile` arithmetic with a constant result, which
`-O1` deleted outright — every "call" returned what the surrounding `usleep`
returned (`d85091117d6ce577`, identical on all 8 rows). A target whose output does
not vary with its input is not a target.

## Files

| file | what it is |
|---|---|
| `ptrace_onleave.c` | the hook: enter-write, lr capture, x30 trampoline, leave-write |
| `pt_target.c` | gate-parked target with a varying return value |
| `pt_diag.c` | which register accessor works (GETREGS vs GETREGSET) |
| `pt_syscall.c` | does `PTRACE_SYSCALL` cross a blocking syscall |
| `pt_cross.c` | does `PTRACE_SINGLESTEP` cross one |
| `pt_hwbreak.c` | can ptrace set a hardware breakpoint |
| `pt_slots.c` | ENOSPC vs EINVAL: empty pool or contention |
| `devenv.sh` | the `su` helper, written once after three quoting bugs |
| `pt_run4.sh` | the end-to-end run, with the gate released by the target's own READY |

## NOT USED, deliberately

- `MDSCR_EL1`, `DBGBCR<n>_EL1`, `DBGBVR<n>_EL1` written by hand. `msr mdscr_el1, 1`
  panicked the phone on 2026-10-03; `kfrida.c`'s `kf_mdscr_enable_all()` is
  forbidden. Asking the *kernel* to program debug registers through `ptrace` is not
  that, and `NT_ARM_HW_BREAK` was tried precisely to find out.
- `perf_event_create_kernel_counter()` — panicked this device
  (`ipanic_die+0x3c` in pstore). `kregs.c` keeps the record. The userspace
  `perf_event_open` path is the working one.
