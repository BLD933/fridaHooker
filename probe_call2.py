import os, sys
sys.path.insert(0, "/home/bld/fridaHooker")
import predict_shot as P
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
PKG="com.miniclip.eightballpool"
pid=int(P.sh(f"pidof {P.PKG}").split()[0]); base=P.engine_base(pid)
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM)
blob=P.read_mem(pid, base+0x3A94F50, 0x80)
print("=== live code around the call site (runtime 0x3a94f50) ===")
for ins in md.disasm(blob, base+0x3A94F50):
    mark = "   <== the call" if ins.address == base+0x3A94F90 else ""
    print(f"  {ins.address:#x}  {ins.mnemonic:8s} {ins.op_str}{mark}")
