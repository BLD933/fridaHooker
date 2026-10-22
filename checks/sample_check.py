"""Measure rdsample's rate against a target whose rate is known exactly.

btstack's leaf sleeps 200 ms between passes, so 5 Hz. Anything far from that is the tool
being wrong rather than the target being odd, which makes this a measurement instead of
a demo.

TWO THINGS THIS GETS RIGHT THAT THE FIRST VERSION DID NOT, both found by the numbers
disagreeing with expectation:

  - ELAPSED INCLUDES TIME BEFORE THE TARGET WAS RUNNING. The first version started the
    sampler, slept 6 s to let the arming land, THEN released the gate -- so 12 s of
    elapsed covered 6 s of a process parked on a FIFO. It reported 2.6/s for a 5 Hz loop
    and the tool was right: 31 events over the ~6 s it actually ran is 5.2/s. Here the
    gate is released FIRST and the sampler starts on a process already looping, so the
    window is the window.

  - EVERY=5 NEEDS THE TARGET RUNNING TOO. The second run in the first version started a
    fresh gated process and sampled it without ever releasing the gate, so leaf never
    executed and every=5 reported zero events -- which looked like a decimation bug and
    was a released-gate bug.

DECIMATION IS THE CLAIM UNDER TEST: fewer RECORDS for the same EVENT COUNT. That
independence is the entire reason sample_period is set device-side rather than filtering
in user space.
"""
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
from hooker import Hook

MASK = (1 << 0) | (1 << 1) | (1 << 29) | (1 << 30) | (1 << 31)
FIFO = "/data/local/tmp/btg"
EXPECT_HZ = 5.0            # usleep(200000) in btgated's leaf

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


def start_and_release():
    """A process that is ALREADY looping by the time the sampler arms.

    Release first, sample second. Every first-run failure in this check came from
    sampling a process that had not started doing the thing being measured.
    """
    sh("pkill -9 -f btgated")
    for _ in range(20):
        if not sh("pidof btgated").split():
            break
        time.sleep(0.5)
    sh(f"rm -f {FIFO}")
    sh(f"mkfifo {FIFO}")
    sh("nohup /data/local/tmp/btgated </dev/null > /data/local/tmp/bs.out 2>&1 &")
    out = ""
    for _ in range(40):
        out = sh("cat /data/local/tmp/bs.out")
        if "GATE  waiting" in out:
            break
        time.sleep(0.5)
    p = sh("pidof btgated").split()
    if not p:
        raise SystemExit("btgated did not start")
    sh(f"sh -c 'echo go > {FIFO}'")
    # Confirm it really is descending before anything measures it.
    for _ in range(20):
        if "LEAF" in sh("cat /data/local/tmp/bs.out"):
            break
        time.sleep(0.25)
    st = sh("cat /data/local/tmp/bs.out")
    if "LEAF" not in st:
        raise SystemExit(f"btgated never reached leaf:\n{st}")
    return p[0], out


def run_sample(pid, addr, secs=12, n=200, every=1):
    return sh(f"timeout {secs + 5} /data/local/tmp/rdsample {pid} {addr:x} "
              f"{MASK:#x} {secs} {n} {every} 2>&1", timeout=secs + 25)


chain = nm_offsets("btgated")
hook.device.deploy("rdsample")
hook.device.deploy("btgated")

print("=== 1. the rate, against a loop that sleeps 200ms ===\n")
pid, out = start_and_release()
base = int(re.search(r"^MAIN\s+(0x[0-9a-f]+)", out, re.M).group(1), 16) - chain["main"]
addr = base + loop_head("btgated", chain["leaf"])
print(f"  pid={pid}  arming at the leaf loop {addr:#x}")
print(f"  expected {EXPECT_HZ}/s from usleep(200000)\n")

raw = run_sample(pid, addr, secs=12, n=200, every=1)
for line in raw.splitlines():
    if line.strip():
        print("  " + line)

m_el = re.search(r"elapsed=([\d.]+)s", raw)
m_tot = re.search(r"traps_total=(\d+)", raw)
m_rate = re.search(r"rate=([\d.]+)/s", raw)
m_samp = re.search(r"samples=(\d+)", raw)

print()
checks = []
if m_samp and m_tot and m_el:
    n_s, total, el = int(m_samp.group(1)), int(m_tot.group(1)), float(m_el.group(1))
    rate = total / el
    # Generous, because the loop is usleep -- not sleep -- and every arm costs the
    # render thread something. But a factor of two is not tolerable: that is the error
    # the gate-wait mistake produced, and it looked like a working tool.
    checks.append((f"{n_s} samples over {el:.1f}s", n_s > 0))
    checks.append((f"rate {rate:.2f}/s is within a factor of two of "
                   f"{EXPECT_HZ}/s", EXPECT_HZ / 2 <= rate <= EXPECT_HZ * 2))
if m_rate:
    checks.append(("a rate is reported", True))

rows = re.findall(r"x(\d+)\s+(\d+)(\+?)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)", raw)
if rows:
    print("  per-register summary:")
    for reg, dist, plus, lo, hi in rows:
        print(f"    x{reg:<3s} distinct={dist}{plus}  min={lo}  max={hi}")
    consts = [r for r in rows if r[1] == "1" and not r[2]]
    # x29 and sp are the frame pointer and the stack pointer: constant by construction
    # inside a loop that never pushes or pops.
    checks.append((f"{len(consts)} register(s) constant across every sample "
                   f"(the frame pointer is)", len(consts) >= 1))

for name, ok in checks:
    print(f"  {'ok  ' if ok else 'FAIL'} {name}")

print("\n=== 2. every=5: fewer records, the SAME event count ===\n")
pid2, out2 = start_and_release()
addr2 = int(re.search(r"^MAIN\s+(0x[0-9a-f]+)", out2, re.M).group(1), 16) \
    - chain["main"] + loop_head("btgated", chain["leaf"])
raw2 = run_sample(pid2, addr2, secs=12, n=200, every=5)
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
    # The whole design in two numbers: the RECORD count drops, the EVENT count does not.
    ok2a = n2 <= n1
    ok2b = c2 > 0 and abs(c2 - c1) <= max(4, c1 // 2)
    print(f"  {'ok  ' if ok2a else 'FAIL'} every=5 produced no more records "
          f"({n2} <= {n1})")
    print(f"  {'ok  ' if ok2b else 'FAIL'} the event count is unaffected by decimation "
          f"({c2} vs {c1})")
    if n2 < n1:
        print(f"\n  records fell by {n1 / max(n2, 1):.1f}x while the event count held --")
        print("  that is the kernel decimating for us, and it is why the ring cannot")
        print("  lap at 700 Hz.")
else:
    print(f"  could not parse both runs:\n{raw2}")

print("\n=== 3. a silent address reports no samples rather than a rate ===\n")
dead = base + 0x100000
raw3 = run_sample(pid if sh("pidof btgated").split() else "1", dead, secs=4, n=10)
line = next((l for l in raw3.splitlines() if "NO SAMPLES" in l), "")
print(f"  {line.strip() or raw3.strip()[:90]}")
print(f"  {'ok  ' if 'NO SAMPLES' in raw3 else 'FAIL'} silence is named, not implied "
      f"by an empty summary")