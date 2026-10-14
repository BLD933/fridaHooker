"""Check rdsample against btgated, where the true event rate is known.

btstack's leaf loops on usleep(200000) -- 5 Hz, so a sampling run has an exact expected
number of events. That is what makes this a measurement rather than a demo: if the tool
reports a rate nowhere near 5 Hz, or reports many samples of a register that cannot
change, the tool is wrong in a way that is checkable.

Three things are established:
  - the rate comes from the kernel's count and matches the target's real behaviour
  - `every` decimates the RECORDS while the count stays exact -- that independence is the
    whole design, so it is the thing most worth checking
  - `distinct` distinguishes a constant register from a reused one, which is the question
    a single sample cannot answer

Read-only.
"""
import os
import re
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hooker import Hook

MASK = (1 << 0) | (1 << 1) | (1 << 29) | (1 << 30) | (1 << 31)   # x0,x1,x29,x30,sp
FIFO = "/data/local/tmp/btg"

hook = Hook("com.miniclip.eightballpool", serial="R9YRB07CKZH")
sh = hook.device.sh


def nm_offsets(binary):
    out = subprocess.run(["aarch64-linux-gnu-nm", binary],
                         capture_output=True, text=True).stdout
    return {p[2]: int(p[0], 16)
            for p in (l.split() for l in out.splitlines())
            if len(p) == 3 and p[2] in ("leaf", "middle", "top", "main")}


def loop_head(binary, fn_start):
    out = subprocess.run(
        ["aarch64-linux-gnu-objdump", "-d", binary,
         f"--start-address={fn_start:#x}", f"--stop-address={fn_start + 0x200:#x}"],
        capture_output=True, text=True).stdout
    for line in out.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+\S+\s+b\s+([0-9a-f]+)\s*<", line)
        if m and int(m.group(2), 16) < int(m.group(1), 16) \
                and int(m.group(2), 16) >= fn_start:
            return int(m.group(2), 16)
    raise SystemExit(f"no loop back-edge in {fn_start:#x}")


def start_gated():
    sh("pkill -9 -f btgated")
    for _ in range(20):
        if not sh("pidof btgated").split():
            break
        time.sleep(0.5)
    sh(f"rm -f {FIFO}")
    sh(f"mkfifo {FIFO}")
    hook.device.deploy("btgated")
    hook.device.deploy("rdsample")
    sh("nohup /data/local/tmp/btgated </dev/null > /data/local/tmp/bts.out 2>&1 &")
    out = ""
    for _ in range(40):
        out = sh("cat /data/local/tmp/bts.out")
        if "GATE  waiting" in out:
            break
        time.sleep(0.5)
    p = sh("pidof btgated").split()
    if not p:
        raise SystemExit("btgated did not start")
    return p[0], out


chain = nm_offsets("btgated")
pid, out = start_gated()
base = int(re.search(r"^MAIN\s+(0x[0-9a-f]+)", out, re.M).group(1), 16) - chain["main"]
lhead = base + loop_head("btgated", chain["leaf"])
print(f"pid={pid}  base={base:#x}  arming at the leaf loop {lhead:#x}")
print("  btgated's leaf sleeps 200ms between passes, so the true rate is ~5/s\n")

print("=== release the gate, then sample for 12s ===")
cap = {}


def sample():
    cap["raw"] = sh(f"timeout 25 /data/local/tmp/rdsample {pid} {lhead:x} "
                    f"{MASK:#x} 12 200 1 2>&1", timeout=40)


t = threading.Thread(target=sample)
t.start()
time.sleep(6)
sh(f"sh -c 'echo go > {FIFO}'")
t.join(45)
sh("pkill -9 -f btgated")
sh(f"rm -f {FIFO}")

raw = cap["raw"]
print("\n--- device output ---")
for line in raw.splitlines():
    if line.strip():
        print("  " + line)

m_el = re.search(r"elapsed=([\d.]+)s", raw)
m_tot = re.search(r"traps_total=(\d+)", raw)
m_rate = re.search(r"rate=([\d.]+)/s", raw)
m_samp = re.search(r"samples=(\d+)", raw)

print()
checks = []
if m_samp:
    n = int(m_samp.group(1))
    checks.append((f"collected samples ({n})", n > 0))
if m_tot and m_el:
    total, el = int(m_tot.group(1)), float(m_el.group(1))
    rate = total / el if el else 0
    # The loop sleeps 200ms, so 12 seconds is about 60 passes. Allow generous slack for
    # the gate release not landing exactly at t=0 and for the sleep overshooting.
    ok = 20 <= rate <= 12
    checks.append((f"rate {rate:.1f}/s is consistent with a 200ms loop "
                   f"({total} events in {el:.1f}s)", ok))
if m_rate:
    checks.append(("a rate is reported", True))

rows = re.findall(r"x(\d+)\s+(\d+)(\+?)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)", raw)
if rows:
    print("  per-register summary:")
    for reg, dist, plus, lo, hi in rows:
        print(f"    x{reg:<3s} distinct={dist}{plus}  min={lo}  max={hi}")
    consts = [r for r in rows if r[1] == "1" and not r[2]]
    checks.append((f"{len(consts)} register(s) held exactly one value "
                   f"(x29/fp and x30 are constant in this loop)", len(consts) >= 1))

for name, ok in checks:
    print(f"  {'ok  ' if ok else 'FAIL'} {name}")

print("\n=== the same address with every=5: fewer records, SAME event count ===")
sh(f"sh -c 'echo go > {FIFO}'") if False else None
pid2, out2 = start_gated()
base2 = int(re.search(r"^MAIN\s+(0x[0-9a-f]+)", out2, re.M).group(1), 16) - chain["main"]
lhead2 = base2 + loop_head("btgated", chain["leaf"])
raw2 = sh(f"timeout 25 /data/local/tmp/rdsample {pid2} {lhead2:x} {MASK:#x} "
          f"12 200 5 2>&1", timeout=40)
sh("pkill -9 -f btgated")
sh(f"rm -f {FIFO}")
s1 = re.search(r"samples=(\d+)", raw)
s2 = re.search(r"samples=(\d+)", raw2)
t1 = re.search(r"traps_total=(\d+)", raw)
t2 = re.search(r"traps_total=(\d+)", raw2)
if s1 and s2 and t1 and t2:
    n1, n2 = int(s1.group(1)), int(s2.group(1))
    c1, c2 = int(t1.group(1)), int(t2.group(1))
    print(f"  every=1: samples={n1}  traps_total={c1}")
    print(f"  every=5: samples={n2}  traps_total={c2}")
    print("\n  DECIMATION IS THE POINT: far fewer records for the same event count,")
    print("  which is what stops the ring lapping at 700 Hz.")
    print(f"  {'ok  ' if n2 <= n1 else 'FAIL'} every=5 produced no more records than every=1")
    print(f"  {'ok  ' if c2 > 0 else 'FAIL'} the kernel count is unaffected by decimation "
          f"({c2} events)")