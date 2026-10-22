"""Compare symbols.json against what the Ghidra database actually says.

WHY A DIFF AND NOT A MERGE. symbols.json has twelve hand-annotated entries, each
carrying a note about how it was verified -- a trap count, a live measurement, a control
that fired. The database has 38,537 functions, nearly all auto-named FUN_xxxx. Those are
different kinds of knowledge: the table says what was PROVED, the database says what
EXISTS. Overwriting one with the other would throw away the annotations, and a
transcription slip in the table would be silently corrected rather than noticed.

So this reports, it does not merge:

  * entries in symbols.json that the database also found  -- the table is corroborated
  * entries in symbols.json the database did NOT find    -- the table may be wrong, and
    that is the case worth looking at
  * auto-named functions NEAR each annotated entry         -- what Ghidra calls the code
    the table names something else, which would mean a wrong offset

The third case is the one with teeth. If symbols.json says physics_step is at 0x3A94DD4
and the database has FUN_xxxx there instead, the name is attached to the wrong code and
every symbolized frame is wrong while looking perfectly reasonable.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

TABLE = os.path.join(HERE, "symbols.json")
EXPORT = sys.argv[1] if len(sys.argv) > 1 else \
    os.path.join(HERE, "symbols_export.json")


def load(p):
    with open(p) as f:
        return json.load(f)


tab = load(TABLE)
exp = load(EXPORT)

annotated = tab["symbols"]
sites = {k: v for k, v in (tab.get("_sites") or {}).items() if not k.startswith("_")}

# KEYS ARE PARSED, NOT COMPARED AS STRINGS.
#
# symbols.json writes 0x3A94DD4 and the export writes 0x3a94dd4 -- same address, and a
# string-keyed lookup reports all twelve entries as missing. Every "NOT FOUND" in the
# first run of this script was that, not a disagreement about the code: the addresses
# agree exactly where the table says they do.
exported = {int(k, 16): v for k, v in exp["symbols"].items()}

print(f"symbols.json      : {len(annotated)} annotated entries, build {tab.get('build')}")
print(f"database export   : {len(exported)} functions, image base {exp.get('image_base')}")
print()

# THE COMPARISON, AND THE SECOND TRAP IN IT.
#
# The export stores offsets as (entry - image_base), so 0x3a94dd4 there is entry
# 0x3b94dd4 in the database. But Ghidra's AUTO-GENERATED NAME is built from the raw
# entry address, so that same function is called FUN_03b94dd4 -- 0x100000 away from the
# offset. So the names cannot be compared for equality either: an auto-name will never
# equal a hand-written one. The only thing that settles the question is the ADDRESS --
# does the database have a function starting exactly here.

print("=== every annotated entry, checked by ADDRESS ===")
print(f"{'offset':>10}  {'name':<26} {'database name':<18} verdict")
ok = miss = 0
for off, name in sorted(annotated.items(), key=lambda kv: int(kv[0], 16)):
    o = int(off, 16)
    hit = exported.get(o)
    if hit is None:
        near = sorted(((a, v) for a, v in exported.items() if abs(a - o) < 0x40),
                      key=lambda x: abs(x[0] - o))
        verdict = f"NOT a function start, nearest {[hex(a) for a, _ in near[:2]]}" \
            if near else "NOT FOUND"
        miss += 1
    else:
        ok += 1
        verdict = "ok -- address is a function start"
    print(f"{o:#10x}  {name:<26} {str(hit or '-'):<18} {verdict}")

print()
print(f"=== {ok} of {len(annotated)} annotated entries are function starts in the "
      f"database; {miss} are not ===")
for off, name in sorted(sites.items(), key=lambda kv: int(kv[0], 16)):
    o = int(off, 16)
    print(f"  site {off} {name:<24} database: {exported.get(o, '(not an entry)')}")

# What Ghidra calls the code the table names something else, and -- the part with real
# investigative value -- which database entry a frame at each annotated address would
# actually resolve to.
print()
print("=== nearest database entry at each annotated offset ===")
print("(this is the same nearest-entry rule hooker/symbols.py uses, so it answers:")
print(" what would a frame landing here be named, if resolved against the database?)")
by_off = sorted(exported.items())
for off, name in sorted(annotated.items(), key=lambda kv: int(kv[0], 16)):
    o = int(off, 16)
    lo, hi = 0, len(by_off)
    while lo < hi:
        mid = (lo + hi) // 2
        if by_off[mid][0] <= o:
            lo = mid + 1
        else:
            hi = mid
    if lo == 0:
        print(f"  {o:#10x} {name:<24} below every database entry")
        continue
    noff, nname = by_off[lo - 1]
    exact = "EXACT" if noff == o else f"+{o - noff:#x}"
    print(f"  {o:#10x} {name:<24} -> {nname:<18} @ {noff:#x}  {exact}")