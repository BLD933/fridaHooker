# Loading a compiled library into the target — `Call.load_so`

Date: 2026-10-19. **Device-verified** on the live game (pid 2141, `com.miniclip.eightballpool`),
plus host-verified by executing the loader in Unicorn.

## What this is

`Call` could run raw machine code in the target (a page of bytes, a PC, a return value).
That is not the same as running a *program*. A compiled `.so` is not a flat blob, and
loading one is where a naive loader fails in ways that surface much later.

This is `hooker/so.py` (parse + relocate, no device) and `Call.load_so` (mmap + write + call).

```python
addrs = c.load_so("/tmp/payload.so")
c.call(addrs["add3"], [1, 2, 3])      # -> 6
```

## Why a .so is not a flat blob

Three things, all measured on a real aarch64 library:

**1. Segments have distinct virtual addresses, and they are not the file offsets.**

```
LOAD  offset 0x000000  vaddr 0x000000  R
LOAD  offset 0x0005a8  vaddr 0x0015a8  R E     <- .text
LOAD  offset 0x000670  vaddr 0x002670  RW
```

`.text` is at file offset `0x5a8` and vaddr `0x15a8`. Segment bytes go to
**base + p_vaddr**, never base + p_offset. A symbol's `st_value` is a **vaddr**, so a
symbol's runtime address is **load_base + st_value**.

**2. The image must be sized by `memsz`, not `filesz`.** The last segment carries a
`.bss` tail (memsz > filesz) and it is usually the last segment, so sizing by filesz
places the image short and every reference past the end faults.

**3. Imports need their addresses written into the GOT before they can be called.**

```
R_AARCH64_RELATIVE   x3    base + addend
R_AARCH64_JUMP_SLOT  x3    the imported function's address
```

Leave a `JUMP_SLOT` unrelocated and the GOT slot still points at the dynamic loader's
resolver — the payload loads cleanly and dies at the first call.

## The load base

**`load_base = mapping_start - mapping_file_offset`.** Not the mapping start.

The first mapping of a `.so` has file offset 0, but the first *executable* segment does
not have vaddr 0, so the two differ by that gap. On this device's libc that gap is
`0x48000` — and using the mapping start put a live `getpid` call 0x48000 bytes past the
intended function. The target died of `stack corruption detected`, which reads as a bug
in the method rather than in the address arithmetic.

`load_base_of()` implements it, and it is unit-tested against a real maps line.

## Proof, and it is offline

`tests/test_so.py` — 18 tests, all on the host, no device. The load is **executed in
Unicorn**, so the relocation math is proven by running code, not by inspection:

```
add3(1,2,3)        -> 6       PASS
dmul(2.5,4.0)      -> 10.0    PASS
say(21)            -> 42      PASS   (calls an imported function)
```

**And the mutation test**, which is the part that matters:

```
RELOCATED   useputs() -> 0x1234
UNRELOCATED useputs() -> unicorn error: Invalid memory fetch (UC_ERR_FETCH_UNMAPPED)
```

Without the relocations the import call faults. With them it works. A relocation layer
that is applied but never verified is the same as one that is not applied — the payload
still loads, and still crashes later, in a place that does not look like the loader.

A second mutation (writing segment bytes at the file offset instead of the vaddr) was
also checked: 4 of the 18 tests fail. The suite is not vacuous.

## On the device

The whole chain, on the live game:

```
load_so('/tmp/payload.so')
  add3                 0x7078088690
  dmul                 0x707808869c
  say                  0x70780886a4

add3(1,2,3)      -> 6      PASS
add3(10,20,30)   -> 60     PASS
dmul(2.5,4.0)    -> 10.0   PASS
say(21)          -> 42     PASS   (calls libc puts -- the GOT relocation, on the device)
```

`say(21)` returning 42 is the important one: it means the call went through the GOT slot
to the REAL libc `puts` and came back. An unrelocated GOT slot points at the dynamic
resolver, and that is not there.

`free()` then released the page: 1 freed, `leaked_pages` 0, and the address gone from
`/proc/<pid>/maps`. The game stayed alive throughout, same pid, zero crash entries.

### Three bugs found by running it

**1. The resolver's grep pattern matched nothing.** `grep ' libc.so'` — with a leading
space — matches a maps line only if the path begins with a space. The path here is
`/apex/com.android.runtime/lib64/bionic/libc.so`, where a SLASH precedes the name. So the
grep returned nothing, every import was reported unresolved, and the load was REFUSED.

The refusal was correct behaviour and the diagnosis was wrong, which is the worst
combination: a loader that says "unresolved import" when it means "I could not find the
library" sends you hunting in the wrong place. The pattern is now `grep 'libc.so'` with
the path matched by `endswith("/" + library)` rather than a substring.

**2. A zero return looked like a failed call.** The probe prints x0 with `%#PRIx64`, and
C's alternate-form flag omits the `0x` prefix for ZERO — so a function returning 0 prints
`RETURN  x0=0`. The parser required the prefix, so it failed to match. `munmap` returns 0
on success, and that success was reported as a broken call. The pattern is now
`(0x[0-9a-f]+|0)\b`, and there is a test that the pattern in `Call.call` itself accepts a
bare `0`.

**3. A refused load leaked a page.** The page is allocated before the relocations are
computed, so a failure there left it behind. Since a load can be refused for reasons
outside the loader (as bug 1 made it), that was a page per attempt. The failure path now
unmaps, and the test asserts the anonymous-mapping count does not grow.

### The page address, which is a trap

The page a library is loaded at is NOT the address of its first symbol: symbols sit at
`page + vaddr`, and the vaddr is nonzero. Rounding a symbol down to a page boundary
gives a different address, and `munmap` on it unmaps nothing. That cost a confusing
measurement here — "freed 0" while the page was in fact still mapped, because the right
address was never unmapped. `Call._loaded` holds the real page; the test had been
guessing it.

### The intermittency, still unexplained

An executable anonymous mapping succeeded on some attempts and failed on others in the
same session. `kfrida.c:608` records that `+x` anonymous mappings are execmem-denied in
the *kernel module* context, but from inside the process via ptrace it worked —
repeatedly, on a Samsung device with `dontaudit`. `_map_rwx` retries six times and then
reports the failure rather than passing it off as a load error. **It is the least
understood part of this and the thing most likely to make it unreliable in a loop.**

## The page leak

Every `load_so` puts a page in the target and nothing else reclaims it — these are
anonymous mappings, not the game's heap, so the game's allocator never touches them. A
search loop that loads per iteration would put thousands of pages into the game.

`Call.free()` unmaps them (via the target's own `munmap`; writing `/proc/pid/mem` cannot
unmap, only overwrite) and `Call.leaked_pages` counts what is outstanding.

## What is left

**The `mmap` intermittency is uncharacterised** and is the one thing that could make this
unreliable in a loop. It worked on every attempt in the final runs, but it failed on
others earlier in the same session, and the reason was never found.

**Only 2-instruction leaves and one small library have been called.** A payload that
reaches deep into the game's own structures — which is the point — has not been tried.

**The loader leaks on a hard kill.** `free()` reclaims the page, but a `Call` that dies
mid-flight leaves it. `Call` does not hold a handle to the target's mappings, so it
cannot clean up after itself.
