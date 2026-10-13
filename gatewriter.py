"""Do the two strb candidates actually write the gate byte at runtime?

Two byte-stores to +0x18 were found in mappings that were entirely unanalysed until now:

    0x78921BFD2C  strb w8, [x20, #0x18]   (m11, 36 KB mapping)
    0x78921BCDF0  strb w9, [x19, #0x18]   (m10,  4 KB mapping)

The first attempt at this returned traps=0 for BOTH candidates -- and also for the
control, which is the tell that the test measured nothing: the gate was not held, so
physics was idle and nothing could fire. A control that is silent invalidates the run,
and that guard is the reason this is redone rather than reported as a null result.

So: hold the gate, prove the control fires, and only then believe a zero.

Read-only apart from holding the gate, which the Gate harness releases.
"""
import sys
import time

sys.path.insert(0, "/home/bld/fridaHooker")
import predict_shot as P

TID = int(sys.argv[1]) if len(sys.argv) > 1 else 11246
FETCH = 0x789195EF50
CANDS = [0x78921BFD2C, 0x78921BCDF0]

pid = P.sh(f"pidof {P.PKG}").split()[0]
print(f"pid={pid} tid={TID}\n", flush=True)

with P.Gate(pid, secs=200, verbose=False, tid=TID) as g:
    print(f"gate open, array {g.arr:#x}", flush=True)
    print(">>> LOAD A SHOT AND DRAG THE STICK <<<\n", flush=True)
    time.sleep(2)

    # Control FIRST, alone. If this is silent the whole run is void.
    o = P.sh(f"timeout 16 /data/local/tmp/rdwatch {TID} {FETCH:x} 0x1 10 1 2>&1",
             timeout=35)
    ctrl = int(o.split("traps=")[1].split()[0]) if "traps=" in o else -1
    print(f"CONTROL ball fetch: {ctrl} traps in 10 s")
    if ctrl <= 0:
        raise SystemExit("CONTROL SILENT -- the gate is not driving physics. "
                         "Aborting rather than reporting a meaningless zero.")

    print()
    for a in CANDS:
        o = P.sh(f"timeout 16 /data/local/tmp/rdwatch {TID} {a:x} 0x1 10 2 2>&1",
                 timeout=35)
        n = int(o.split("traps=")[1].split()[0]) if "traps=" in o else -1
        x20 = None
        for line in o.splitlines():
            if "ip=" in line:
                for k in ("x19", "x20"):
                    if f"{k}=" in line:
                        v = int(line.split(f"{k}=")[1].split()[0], 16)
                        if k == "x20":
                            x20 = v
        tag = ""
        if n > 0 and x20 and P.MIN_POS <= x20 <= P.MAX_POS:
            try:
                blob = P.read_mem(pid, x20, 0x28)
                if blob is not None:
                    tag = f"   x20={x20:#x} gate byte now {blob[0x18]:#04x}"
            except Exception:
                pass
        print(f"  {a:#x}  traps={n}{tag}")

print("\nrestored by the Gate harness")