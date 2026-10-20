"""Example 6: capture/replay, and the symbol layer.

    python3 examples/06_recording_and_symbols.py

Capture and replay exist so the PARSER can be tested without a phone. The recording
keeps the tool's raw output verbatim and `replay()` runs it back through the real
parse path -- so a fixture cannot drift from what the tool actually prints.

WHAT A REPLAY IS NOT. A replay is not a measurement and must never be reported as one.
Every conclusion in this project came from a LIVE control run in the same window as the
target. A recording cannot be checked that way: it says only that these bytes came out
of a tool once. So a replayed WatchResult carries replay=True, and there is deliberately
no "replay this and give me the answer" entry point.

The symbol layer (SymbolTable, ModuleMap, RegionMap, Resolver) turns raw addresses into
names, and says so when it cannot.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hooker import (Device, ModuleMap, RegionMap, Resolver, SymbolTable, Watch,
                    capture_live, replay, replay_multi, resolver, save_recording)
from hooker.targets.eightballpool import PKG


def main():
    dev = Device()
    pid = int(dev.pid_of(PKG) or 0)
    if not pid:
        print(f"{PKG} is not running -- the capture half needs a live target")
        return

    watch = Watch(dev)
    hook_base = dev.engine_base(pid)
    addr = hook_base + 0x3A94DD4

    # A TID, not the pid. perf_event_open's pid field wants a thread id, and a tgid is
    # accepted and records nothing -- zero traps, no error.
    tid = int(dev.require_tid(dev.tasks(pid)[0]))

    # --- capture -------------------------------------------------------------------
    # The raw text of the tool's output, kept verbatim.
    raw = dev.sh(f"timeout 12 /data/local/tmp/rdwatch {tid} "
                 f"{addr:x} 3 8 1 2>&1")
    rec = capture_live(dev, tool="rdwatch", raw=raw, addrs=[addr], tid=tid)
    # save_recording writes the RECORDING (a dict of raw text). save_capture writes a
    # parsed WatchResult instead -- two different things, and pairing them wrongly is a
    # TypeError.
    path = save_recording(rec, "/tmp/hooker_capture.json")
    print(f"captured to {path}")

    # --- replay --------------------------------------------------------------------
    # The same bytes, parsed by the same code, with no device involved.
    result = replay(path)      # replay takes a path or a dict
    print(f"replayed: traps={result.traps}  replay={getattr(result, 'replay', '?')}")
    if result.first():
        print(f"  first: { {k: hex(v) for k, v in result.first().items()} }")

    # A replay is marked as such. Check it before believing it.
    print(f"  is this a measurement? {'NO - it is a recording' if getattr(result, 'replay', False) else 'yes'}")

    # --- the symbol layer ------------------------------------------------------------
    # SymbolTable: name lookup with a bounded delta, because a symbol can be a little
    # off and "not found" for a near-miss is less useful than "this close to that".
    st = SymbolTable({0x1000: "my_function", 0x2000: "another"})
    print(f"\nSymbolTable.name(0x1000): {st.name(0x1000, base=0)}")
    print(f"SymbolTable.lookup(0x1008): {st.lookup(0x1008, base=0)}")

    # ModuleMap: which .so is an address in? It takes Module objects, not dicts --
    # a Module is a file plus every mapping the process made of it.
    from hooker.modules import Module
    from hooker.regions import Region
    mods = ModuleMap([Module("/data/app/libfoo.so", [(0x1000, 0x2000, "r-xp")]),
                      Module("/data/app/libbar.so", [(0x2000, 0x3000, "r-xp")])])
    print(f"\nModuleMap.name(0x1500): {mods.name(0x1500)}")
    print(f"ModuleMap.by_name('libbar.so'): {mods.by_name('libbar.so')}")

    # RegionMap: is an address code, data, or a heap? A Region carries the perms and
    # classifies itself from them.
    regs = RegionMap([Region(0x1000, 0x2000, "r-xp", "/data/app/libfoo.so"),
                      Region(0x2000, 0x3000, "rw-p", "/data/app/libfoo.so")])
    print(f"RegionMap.classify(0x1500): {regs.classify(0x1500)}")
    print(f"RegionMap.is_code(0x1500):  {regs.is_code(0x1500)}")
    print(f"RegionMap.classify(0x2500): {regs.classify(0x2500)}  (data)")

    # Resolver: the same job against real libraries, and it says so when it cannot.
    res = resolver(device=dev)
    try:
        r = res.resolve(hook_base + 0x3A94DD4, engine_base=hook_base)
        print(f"\nResolver.resolve: {r}")
        # `resolved` is a PROPERTY, not a method: it says whether a NAME was found. A
        # frame that resolved to nothing but a module is still a finding -- it names the
        # library -- so the two are kept separate.
        print(f"  resolved: {r.resolved}   name={r.name} module={r.module} note={r.note!r}")
        print(f"  label(): {r.label()}")
    except Exception as e:
        print(f"\nResolver could not: {type(e).__name__}: {e}")
    print(f"  notes: {res.notes()}")


if __name__ == "__main__":
    main()
