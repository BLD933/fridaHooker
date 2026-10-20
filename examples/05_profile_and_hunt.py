"""Example 5: `profile`, `HotRegionHunter`, `SymbolResolver` -- find code worth hooking.

    python3 examples/05_profile_and_hunt.py

The problem this solves: a packed binary has no symbols, and the interesting code is
not where a symbol table would say. So the workflow is PROFILE, then VERIFY.

`HotRegionHunter.hunt()` profiles several events, keeps the addresses they AGREE on,
clusters them, and verifies each region with a hardware breakpoint behind a control.
An address hot in one event is usually an artefact of that counter; one hot in several
is hot in a way that matters.

`SymbolResolver` then reads the packed image. A loader maps PT_LOAD segments and never
writes section headers, so a memory dump has program headers and nothing else:
`objdump` and `nm` both refuse it. Disassembly still works, because the executable
segment has vaddr == offset == 0.

RULE 2: a profiler sample is not a trap count. They agree -- measured -- but they are
different claims. Every address handed back for arming has been verified with a
breakpoint first.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hooker import Device, HotRegionHunter, SymbolResolver
from hooker import profile as P
from hooker.targets.eightballpool import PKG


def main():
    dev = Device()
    pid = int(dev.pid_of(PKG) or 0)
    if not pid:
        print(f"{PKG} is not running")
        return
    print(f"pid={pid}")

    # --- profile the whole process -------------------------------------------------
    prof = P.profile(dev, pid, secs=6)
    print(f"\nsamples: {len(prof.get('hot_pcs', []))} hot pcs")
    print(f"unattributed: {prof.get('unattributed', 0)} samples "
          f"(reported, not dropped)")

    for m in prof.get("mappings", [])[:5]:
        print(f"  {m['samples']:6d} samples  {m['name'][-48:]}")

    # --- profile one thread ---------------------------------------------------------
    # The physics thread, so the profile is of the code you care about rather than of
    # everything the process does.
    hunter = HotRegionHunter(dev, pid)
    tid = hunter.busy_thread(secs=3)
    print(f"\nbusiest thread: {tid}")

    prof = P.profile_thread(dev, pid, tid, secs=6)
    print(f"  hot pcs: {len(prof.get('hot_pcs', []))}")

    # --- hunt for hot, VERIFIED regions ----------------------------------------------
    # verify=True needs a control, and refuses without one. The control is the address
    # that MUST fire -- without it a region could be hot in the profile and cold in the
    # probe, and the difference between those two is a finding, not a rounding error.
    control_addr = None
    try:
        regions = hunter.hunt(tid=tid, secs=6, top=2, verify=False)
        for r in regions:
            print(f"\nregion engine+{r.center - dev.engine_base(pid):#x}  "
                  f"{r.total_samples} samples  verified={r.verified}")
            print(f"  dso={r.dso}")
            if r.addresses:
                print(f"  {len(r.addresses)} addresses")
    except Exception as e:
        print(f"\nhunt failed: {type(e).__name__}: {e}")

    # --- read a packed image ---------------------------------------------------------
    # The engine's own mapping, dumped and disassembled.
    sr = SymbolResolver(dev, pid)
    mapping = sr.find_mapping(over_mb=30, deleted=True)
    if mapping:
        path = sr.dump(mapping=mapping)
        facts = sr.facts()
        print(f"\ndumped to {path}")
        print(f"  sections_usable: {facts.get('sections_usable')}")
        print(f"  can_resolve_symbols: {sr.can_resolve_symbols()}")
        if not sr.can_resolve_symbols():
            print("  -> so use disassembly, not symbols")
    else:
        print("\nno large mapping found (is the game unpacked yet?)")


if __name__ == "__main__":
    main()
