import os
import struct
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
os.chdir("/home/bld/fridaHooker")
import predict_shot as P                                       # noqa: E402
from sel_resolve import read_cache, read_method_lists           # noqa: E402

pid = int(P.sh("pidof com.miniclip.eightballpool").split()[0])
base = P.engine_base(pid)
table = 0x789feff808
b = P.read_mem(pid, table, 8)
print("class ptr bytes:", b.hex() if b else None, flush=True)
cls = struct.unpack("<Q", b)[0]
print(f"class {cls:#x}   (Ghidra {cls - base + 0x100000:#x})", flush=True)

ml = read_method_lists(pid, cls)
print(f"{len(ml)} methods in the method lists", flush=True)
for name, impl in sorted(ml.items()):
    print(f"    {name:38s} {impl:#x}  (engine {impl - base:#x})", flush=True)

cache = read_cache(pid, cls)
print(f"\n{len(cache)} in the lookup cache", flush=True)
for name, impl in sorted(cache.items()):
    print(f"    {name:38s} {impl:#x}  (engine {impl - base:#x})", flush=True)
