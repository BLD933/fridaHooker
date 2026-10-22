import os
import struct
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
os.chdir("/home/bld/fridaHooker")
import predict_shot as P                                       # noqa: E402

pid = int(P.sh("pidof com.miniclip.eightballpool").split()[0])
base = P.engine_base(pid)


def cstr(addr, n=64):
    b = P.read_mem(pid, addr, n)
    if not b:
        return None
    raw = b.split(b"\x00")[0]
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError:
        return None


cls = 0x77cb9afaf8
if len(sys.argv) > 1:
    cls = int(sys.argv[1], 16)
blob = P.read_mem(pid, cls, 0x60)
print(f"the class descriptor at {cls:#x}:")
for off in range(0, 0x60, 8):
    v = struct.unpack_from("<Q", blob, off)[0]
    print(f"  +{off:02x}  {v:#018x}")

parent = struct.unpack_from("<Q", blob, 0x08)[0]
listarr = struct.unpack_from("<Q", blob, 0x38)[0]
cache = struct.unpack_from("<Q", blob, 0x40)[0]
print(f"\nparent    {parent:#x}")
print(f"method list array {listarr:#x}")
print(f"lookup cache      {cache:#x}")

print("\n=== the method lists ===")
for i in range(16):
    p = P.read_mem(pid, listarr + i * 8, 8)
    if not p:
        break
    lst = struct.unpack("<Q", p)[0]
    if not lst:
        break
    head = P.read_mem(pid, lst, 0x20)
    if not head:
        continue
    count = struct.unpack_from("<i", head, 0x08)[0]
    print(f"\n  list[{i}] at {lst:#x}  count={count}")
    body = P.read_mem(pid, lst + 0x10, 24 * min(count, 64)) if count > 0 else None
    if not body:
        continue
    for k in range(min(count, 64)):
        key = struct.unpack_from("<Q", body, 24 * k)[0]
        impl = struct.unpack_from("<Q", body, 24 * k + 0x10)[0]
        nm = cstr(key) if key else None
        print(f"      {nm!s:40s} impl {impl:#x}  (engine {impl - base:#x})")
