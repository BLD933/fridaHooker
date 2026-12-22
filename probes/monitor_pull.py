#!/usr/bin/env python3
import time
import struct
import predict_shot as P

pid = int(P.sh("pidof " + P.PKG).split()[0])
log = P.sh('su -c "grep -o \"gm=0x[0-9a-f]*\" /data/data/com.miniclip.eightballpool/hud.log | tail -n 1"')
gm = int(log.split("=")[1], 16)
shot = struct.unpack("<Q", P.read_mem(pid, gm + 0x4d0, 8))[0]
holder = struct.unpack("<Q", P.read_mem(pid, shot + 0x3b8, 8))[0]

print(f"Monitoring shot 0x{shot:x} for 10s. PULL AND RELEASE THE CUE ON YOUR PHONE!")
t0 = time.time()
samples = []
while time.time() - t0 < 10.0:
    data = P.read_mem(pid, shot + 0x3b8, 0x80)
    p3c0 = struct.unpack_from("<d", data, 0x8)[0]
    p428 = struct.unpack_from("<d", data, 0x70)[0]
    if p3c0 > 0.005:
        samples.append((time.time() - t0, p3c0, p428))
    time.sleep(0.015)

print(f"Captured {len(samples)} pull samples.")
if samples:
    for t, p1, p2 in samples[::max(1, len(samples)//20)]:
        print(f"  t={t:5.2f}s | p3c0 (raw)={p1:6.4f} | p428={p2:6.4f}")
    peak_p1 = max(s[1] for s in samples)
    last_p1 = samples[-1][1]
    print(f"Peak p3c0: {peak_p1:.4f}, Final sample before drop: {last_p1:.4f}")
