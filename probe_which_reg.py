import os, sys
sys.path.insert(0, "/home/bld/fridaHooker")
import predict_shot as P
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
PKG="com.miniclip.eightballpool"
pid=int(P.sh(f"pidof {P.PKG}").split()[0]); base=P.engine_base(pid)
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM)
blob=P.read_mem(pid, base+0x3A941D0, 0x400)
print("=== the first 40 instructions of runtime 0x3A941D0 ===")
n=0
for ins in md.disasm(blob, base+0x3A941D0):
    print(f"  {ins.address:#x}  {ins.mnemonic:8s} {ins.op_str}")
    n+=1
    if n>=40: break
