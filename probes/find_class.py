"""Find the class that owns the aim/power method list, from the list address.

1. Walk back from a known record to the list header (count at +8, records at +0x10).
2. Scan image data for pointers to the list -> method-table entries.
3. Walk back to the table base, scan for pointers to the table -> class+0x38.
4. Validate class descriptors and print names.
"""
import os, struct, sys
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import predict_shot as P
from sel_resolve import cstr

pid = int(P.sh(f"pidof {P.PKG}").split()[0])
base = P.engine_base(pid)
dev = P._dev().transport
CODE_HI = base + 0x42f2000
REC_START = 0x7825a8f0f0


def u64(addr):
    b = P.read_mem(pid, addr, 8)
    return struct.unpack("<Q", b)[0] if b else 0


def rec(addr):
    b = P.read_mem(pid, addr, 24)
    return struct.unpack("<QQQ", b) if b and len(b) == 24 else None


def code_ptr(w):
    return base <= w < CODE_HI and (w & 3) == 0


# ---- 1. the list header -------------------------------------------------
first = REC_START
while True:
    r = rec(first - 24)
    if not r:
        break
    if not (cstr(pid, r[0]) and cstr(pid, r[1]) and code_ptr(r[2])):
        break
    first -= 24

head = first - 0x10
print(f"first record {first:#x}  list header {head:#x}")
b = P.read_mem(pid, head, 0x20)
print("  header " + " ".join(f"{w:#x}" for w in struct.unpack("<4Q", b)))
count = struct.unpack_from("<I", b, 8)[0]
print(f"  count field {count}")
print(f"  first key {cstr(pid, u64(first))!r}")

# ---- 2. who points at the list? -----------------------------------------
rw = []
maps = P.root(f"cat /proc/{pid}/maps")
for line in maps.splitlines():
    parts = line.split()
    if len(parts) < 2 or not parts[1].startswith("r"):
        continue
    lo_s, hi_s = parts[0].split("-")
    lo, hi = int(lo_s, 16), int(hi_s, 16)
    if lo < base or lo >= base + 0x6000000:
        continue
    if "x" in parts[1]:
        continue
    rw.append((lo, hi))
print(f"\ndata ranges: " + ", ".join(f"{lo:#x}-{hi:#x}" for lo, hi in rw))

hits = []
for lo, hi in rw:
    hits += dev.mem_scan(pid, pattern=struct.pack("<Q", head),
                         lo=lo, hi=hi, max_hits=512, timeout=180)
print(f"\npointers to list: {len(hits)}")
for h in hits[:40]:
    print(f"  {h:#x} -> list")

# ---- 3. walk back to the table base ------------------------------------
tables = set()
for h in hits:
    t = h
    while t - 8 >= base:
        w = u64(t - 8)
        if not (base <= w < base + 0x6000000) or (w & 7):
            break
        t -= 8
    tables.add(t)
print(f"\ntable bases: {[hex(t) for t in tables]}")

cls_hits = []
for t in tables:
    for lo, hi in rw:
        cls_hits += dev.mem_scan(pid, pattern=struct.pack("<Q", t),
                                 lo=lo, hi=hi, max_hits=512, timeout=180)
print(f"pointers to table: {len(cls_hits)}")
for h in cls_hits[:40]:
    print(f"  {h:#x} (as class+0x38 -> class {h-0x38:#x})")
    for off in (-0x38,):
        c = h + off
        cs = P.read_mem(pid, c, 0x48)
        if not cs or len(cs) < 0x48:
            continue
        words = struct.unpack("<9Q", cs)
        name = cstr(pid, words[2]) or cstr(pid, words[3]) or cstr(pid, words[4])
        print(f"     class {c:#x} words " + " ".join(f"{w:#x}" for w in words[:8]))
        if name:
            print(f"     name? {name!r}")
