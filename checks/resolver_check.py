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

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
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
# libc's symbols are sorted by ADDRESS and __gdtoa sits near the end of the text
# segment, so "past the last symbol" has to be measured against the last symbol that is
# actually inside libc's mapping -- not against the highest offset in the table, which
# can belong to a segment libc no longer has. An earlier version clamped the test address
# back into __gdtoa and the resolver correctly answered "__gdtoa+0xbd8", so the check
# was testing nothing while appearing to pass.
last = max((o for o, _ in lib._pairs if o < libc.size), default=None)
if last is None:
    print("  no symbols inside libc's mapping; skipping the boundary check")
    raise SystemExit(0)
inside = libc.base + last + 0x2000
if last + 0x2000 >= libc.size:
    # Not enough room after the last symbol to test the cap. Say so rather than
    # clamping into a real function and reporting a false pass.
    print(f"  only {libc.size - last:#x} bytes after the last symbol; "
          f"cannot test the delta cap without landing in real code")
    inside = None
res = r.resolve(inside) if inside is not None else None
if res is not None:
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
    # The delta cap is NOT testable on libc: its last symbol sits only 0xbe0 bytes
    # before the end of the mapping, so any address "past the last symbol" lands inside
    # __gdtoa and the resolver is right to name it. Testing the cap needs a library whose
    # layout is known -- tests/test_hooker.py does that with a synthetic table. Here the
    # honest result is that this library does not permit the test.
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