# .text-free onEnter/onLeave — via ptrace, on this device

**It works.** Device-verified twice, on two different pids, with the mapped `r-xp`
hashed before and after:

```
############ RUN 1 ############
pid=26095 entry=0x620147aa20 range=[0x620147aa38,0x620147d000)
mapped r-xp BEFORE: bytes=4096/4096 fnv=13c40003dd55f33c
  RETURN POINT at pc=0x620147ab30 (pc == x30, near the entry)
ON-LEAVE: wrote x0 = 0xfeed0000cafe; the caller receives this
ONLEAVE_LANDED at call 273838348: the CALLER received 0xfeed0000cafe
mapped r-xp AFTER:  bytes=4096/4096 fnv=13c40003dd55f33c
TEXT UNCHANGED (4096 bytes of the mapped r-xp, hashed on both sides)

############ RUN 2 ############   (different pid, same result)
ONLEAVE_LANDED at call 259812399: the CALLER received 0xfeed0000cafe
```

`ONLEAVE_LANDED` is the **target's own** `cmp x0, x25` matching — the caller receiving
the written value, not the hook's opinion of itself.

No instruction is patched, no code page is made writable, and no kernel module is
involved. `perf_event_open` stays the read path; this is the write path.

## Why this took as long as it did

Four properties of this device, each measured, and each the opposite of the obvious guess.
Full detail in the commit message (`5efbe67`).

| # | | |
|---|---|---|
| 1 | **`GETREGSET`, not `GETREGS`** | `PTRACE_GETREGS` and `PEEKTUSER` answer **EIO**; `GETREGSET(NT_PRSTATUS)` returns 272 bytes of real registers on the same good SIGTRAP stop. Every arm64 ptrace example uses the one that doesn't work here. |
| 2 | **A blocked thread cannot be stepped out of** | 400 steps → none received. 1.08M, 1.23M, 8.3M stops at one bionic address. A **running** thread reaches the target in **fourteen** steps (`pt_reach.c`). |
| 3 | **The call is found at its *return address*** | `x30 == entry` lasts one stop and is never sampled — ptrace reports registers from *before* its step. `pc == x30` is the onLeave position anyway. |
| 4 | **The `.text` check must be able to fail** | The first version hashed **nothing** (`printf '%d' 0x…` isn't valid in toybox, so `dd` never ran) and printed `TEXT UNCHANGED`. `pt_text.c` prints how many bytes it read. |

Point 2 has a consequence worth stating plainly: **a gate cannot work.** A gate parks the
thread in a blocking `read()` — the one state this device cannot single-step out of. Every
gate-based attempt (`btshape`, and four versions of the test target) ground to a halt for
exactly that reason.

## The per-call property

This write affects **one call**, not every subsequent one. A hardware breakpoint does not
stop the thread — the kernel consumes the exception and execution continues — so a write
through it is necessarily *standing*, and `intercept.py` has to warn about that. Here the
thread is stopped inside the trap holding the live `struct pt_regs`, so the next call is
unaffected.

## The cost

One ptrace stop per instruction. `rdwatch` reads 1.3M hits through perf because perf's
ring costs the target nothing; this is for **control** — rewrite what one function
returns — not for observation.

## Still untrue on this device

- `PTRACE_SETREGSET(NT_ARM_HW_BREAK)` → **ENOSPC**. A valid address gives ENOSPC while
  address 1 gives EINVAL, so the kernel validates the address before consulting slots: the
  execute-breakpoint pool is **empty**, not contended.
- `perf_event_open` is **read-only** here — `perf_reg_value()` caps at 33 registers.
- The KPM's BRK+XOL engine writes 4 bytes of code and remains the only path that hooks a
  target whose call loop a tracer cannot catch.

## Files

| file | what it is |
|---|---|
| `onleave2.c` | the hook: single-step to the return point, onEnter write, x30 trampoline, onLeave write, restore, detach |
| `pt_spin.c` | target: reports its own pid and addresses, one `nanosleep` **before** the loop, then spins on calls until the hook lands |
| `pt_text.c` | hashes the tracee's mapped `r-xp` through `/proc/<pid>/mem`, and **reports how many bytes it read** |
| `verify_landed.sh` | the run: two iterations, `.text` hashed on both sides, a short read is a failure |
| `pt_reach.c` | measures that a running thread reaches the target in 14 steps |
| `devenv.sh` | `su` and device-script helpers, written after three quoting bugs and one race that lost |

## The pattern that cost the most

Five times this session a probe reported a *mechanism* problem that was a *probe*
problem — a step budget too small to reach anything, an address parsed wrong, a page
argument toybox rejected. A bounded check reports "nothing happened", and that is
indistinguishable from "nothing can happen". Every one of those is recorded above with the
measurement that corrected it, because the next person to touch this will be tempted by
the same shortcut.
