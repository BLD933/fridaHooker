"""Full disassembly of the real setter IMPs and the helper aim delegates to."""
import os, sys
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import predict_shot as P
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

pid = int(P.sh(f"pidof {P.PKG}").split()[0])
base = P.engine_base(pid)
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

FUNCS = {
    "setAimAngle: (cand)": 0x3b9578c,
    "setPower: (cand)": 0x3b95810,
    "setEnglish: (cand)": 0x3b9ed08,
    "simulateShot:time:": 0x3076504,
    "aim helper": (0x78247cb1d8 - base),
}

for name, off in FUNCS.items():
    addr = base + off
    blob = P.read_mem(pid, addr, 0x200)
    print(f"\n=== {name}  engine +{off:#x}  runtime {addr:#x} ===")
    if not blob:
        print("  unreadable"); continue
    for ins in md.disasm(blob, addr):
        print(f"  {ins.address-base:#x}  {ins.mnemonic:8s} {ins.op_str}")
