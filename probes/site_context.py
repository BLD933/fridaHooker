import os, sys
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import predict_shot as P
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

pid = int(P.sh(f"pidof {P.PKG}").split()[0])
base = P.engine_base(pid)
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

SITES = {
    "aim#1": 0x30721A4,
    "aim#2": 0x30721BC,
    "power#1": 0x30721E0,
    "power#2": 0x30721F8,
    "english#1": 0x30722B8,
    "english#2": 0x30722D0,
}

# Disassemble one shared window covering the first six sites (they are ~300 bytes apart).
lo = base + 0x3072000
hi = base + 0x30723A0
for name, off in SITES.items():
    print(f"\n=== {name} engine {off:#x} runtime {base+off:#x} ===")

blob = P.read_mem(pid, lo, hi - lo)
print(f"\nwindow {lo:#x}..{hi:#x} bytes={len(blob) if blob else 0}")
if not blob:
    raise SystemExit("unreadable")

for ins in md.disasm(blob, lo):
    mark = ""
    if ins.address in [base + o for o in SITES.values()]:
        name = [n for n, o in SITES.items() if base + o == ins.address][0]
        mark = f"   <<<< {name}"
    print(f"  {ins.address:#x}  {ins.mnemonic:8s} {ins.op_str}{mark}")
