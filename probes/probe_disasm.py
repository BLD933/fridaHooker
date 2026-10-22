import os, sys
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
import predict_shot as P
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
PKG="com.miniclip.eightballpool"
pid=int(P.sh(f"pidof {P.PKG}").split()[0]); base=P.engine_base(pid)
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM)
for name, off in [("FUN_03b941d0 (Ghidra) -> runtime 0x3a941d0", 0x3A941D0),
                  ("SIM-FUNCTION.md IntegrateBall engine+0x2c4856c", 0x2C4856C),
                  ("the step 0x3a94dd4 (known good)", 0x3A94DD4)]:
    blob = P.read_mem(pid, base+off, 48)
    print(f"\n=== {name}  runtime {base+off:#x} ===")
    if not blob:
        print("  unreadable"); continue
    for ins in md.disasm(blob, base+off):
        print(f"  {ins.address:#x}  {ins.mnemonic:8s} {ins.op_str}")
