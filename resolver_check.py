"""Check the resolver against the live process, where V3 is the whole point.

The unit tests cover precedence and the honesty boundary against a fake symtab. What they
cannot show is that a REAL pulled library parses and names an address a frame walk
actually yields -- and that is the claim worth making, because the frame walk's libc
frames are the ones no engine table could ever name.

So: pull the libc the process actually has mapped, parse it, and resolve a return address
inside a real exported function. A name here means the chain reached a system library and
came back with a symbol rather than "(outside the engine table)".

Read-only.
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hooker import Hook, ModuleMap, Resolver
from hooker.symbols import table

PKG = "com.miniclip.eightballpool"

hook = Hook(PKG, serial="R9YRB07CKZH")
sh = hook.device.sh

pids = sh(f"pidof {PKG}").split()
if not pids:
    raise SystemExit(f"{PKG} is not running (pidof said {sh(f'pidof {PKG}')!r})")
pid = pids[0]

mm = ModuleMap.of(pid, hook.device)
r = Resolver(curated=table(), modules=mm)
r.set_device(hook.device)

print(f"pid={pid}, {len(mm)} modules mapped\n")
print("=== 1. the modules a frame walk actually lands in ===")
for name in ("libc.so", "libGLESv2.so", "libart.so"):
    m = mm.by_name(name)
    print(f"  {name:18s} {'base ' + hex(m.base) if m else 'NOT MAPPED'}"
          + (f"  mapped {m.size:#x}" if m else ""))

libc = mm.by_name("libc.so")
if not libc:
    raise SystemExit("libc.so is not mapped; this check cannot run")

print("\n=== 2. pull and parse it ===")
note = r.pull_library(libc.path)
print(f"  {libc.path}")
print(f"  -> {note}")
lib = r._libs[libc.path]
print(f"  symbols: {len(lib)}  kind: {lib.kind}")

if not len(lib):
    raise SystemExit("the pulled libc yielded no symbols -- V3 is a dead end and this "
                     "check says so rather than moving on")

print("\n=== 3. resolve a RETURN ADDRESS inside a real exported function ===")
# A frame walk yields the instruction after a call, so resolve an address INSIDE a
# function rather than at its entry -- that is what every real frame looks like.
wanted = [n for o, n in lib._pairs if n in ("memset", "memcpy", "sprintf", "abort",
                                             "strlen", "malloc")]
seen = set()
for name in wanted:
    if name in seen:
        continue
    seen.add(name)
    off = next(o for o, n in lib._pairs if n == name)
    for delta in (0, 0x1C):
        addr = libc.base + off + delta
        res = r.resolve(addr)
        tag = "entry" if delta == 0 else f"entry+{delta:#x}"
        print(f"  {name:8s} {tag:12s} {addr:#x} -> {res.label()}")

print("\n=== 4. the honesty boundary, on a REAL library ===")
last = max(o for o, _ in lib._pairs)
inside = libc.base + last + 0x2000
# Keep it inside libc's mapping so this tests "past the last symbol", not "unmapped".
inside = min(inside, libc.base + libc.size - 8)
res = r.resolve(inside)
print(f"  past the last symbol, still inside libc -> {res.label()}")
print(f"  named: {res.resolved}   (must be False)")

print("\n=== 5. every result carries its provenance ===")
a = libc.base + next(o for o, n in lib._pairs if n == "memset")
res = r.resolve(a)
print(f"  source: {res.source}")
print(f"  module: {res.module}   offset: {res.offset:#x}")

print()
checks = [
    ("libc pulled and parsed with symbols", len(lib) > 0),
    ("a real function resolves with its source", res.source and res.source.startswith("ondisk")),
    ("an address past the last symbol claims no name", not r.resolve(inside).resolved),
    ("the module is still named for an unnamed frame", r.resolve(inside).module == "libc.so"),
]
for name, ok in checks:
    print(f"  {'ok  ' if ok else 'FAIL'} {name}")

print("\n=== 6. a whole chain, formatted ===")
res = r.resolve(a)
print(f"  {res.label()}")

print("\nNOTE: this names ONE address. A frame walk on a live game produces these rows")
print("for every frame, and the engine's own frames resolve through the curated table")
print("with source=curated. What this check establishes is that the OUTSIDE-the-engine")
print("frames are no longer dead ends.")