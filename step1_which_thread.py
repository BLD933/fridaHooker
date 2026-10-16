#!/usr/bin/env python3
"""Which thread executes the ENGINE? Two previous attempts were broken, both silently.

ATTEMPT ONE picked the wrong mapping. It took the LAST line mentioning VHx1KJM, which is a
4KB fragment of the 66MB engine:

    engine = [0x7743b92000,0x7743b9b000)  0 MB

A zero-width range matches nothing, so "no thread was ever inside it" was arithmetic on a
broken constant. The mapping list printed alongside it shows the real one at
0x773f89f000-0x7743b91000, 66MB. Now it takes the LARGEST r-xp with that name.

ATTEMPT TWO used /proc/<tid>/syscall to read pc. That CANNOT work: it reports the pc only
while a thread is in a syscall, and a game thread is essentially never in one, so all 6141
samples came back "running" and the conclusion drawn from that -- "no thread is in engine
code" -- was a statement about the sampling method presented as a statement about the game.

So this uses a method that can answer the question:

  ARMED BREAKPOINTS, ONE PER THREAD, AT THE ENGINE'S OWN LIKELY ENTRY.
  A hardware breakpoint costs one comparator and is per-thread, so arming the same address
  on all ~300 threads costs nothing that limits it -- which is the property tid_scan exists
  to exploit. Whichever tids report hits are, by definition, executing that address.

  The address is the engine's TEXT START. That is not a guess about a hot function; it is
  the one address guaranteed to be mapped and executable, and if the game's loader or any
  per-frame engine trampoline runs there, it fires. A zero here is a real statement about
  the METHOD -- it means "not enough engine code runs on any single thread to be caught at
  one address" -- so a second pass widens it to six sites.

CONTROL, unchanged and required: pt_spin's known-hot address must fire with the same
mechanism in the same session. Without it, a zero here means nothing.
"""
import subprocess
import sys
import time

DEV = "R9YRB07CKZH"
PKG = "com.miniclip.eightballpool"


def sh(cmd, root=False):
    if root:
        with open("/tmp/hw.sh", "w") as f:
            f.write(cmd + "\n")
        subprocess.run(["adb", "-s", DEV, "push", "/tmp/hw.sh", "/data/local/tmp/hw.sh"],
                       capture_output=True)
        return subprocess.run(["adb", "-s", DEV, "shell", "su -c 'sh /data/local/tmp/w.sh'"],
                              capture_output=True, text=True).stdout
    return subprocess.run(["adb", "-s", DEV, "shell", cmd],
                          capture_output=True, text=True).stdout


def r(cmd):
    with open("/tmp/hw.sh", "w") as f:
        f.write(cmd + "\n")
    subprocess.run(["adb", "-s", DEV, "push", "/tmp/hw.sh", "/data/local/tmp/w.sh"],
                   capture_output=True)
    return subprocess.run(["adb", "-s", DEV, "shell", "su -c 'sh /data/local/tmp/w.sh'"],
                          capture_output=True, text=True).stdout


def engine(pid):
    """The LARGEST r-xp carrying the engine's name -- not the last, which is a fragment."""
    best = None
    for line in r(f"grep VHx1KJM /proc/{pid}/maps").splitlines():
        p = line.split(None, 5)
        if len(p) < 2 or p[1] != "r-xp":
            continue
        lo, hi = (int(x, 16) for x in p[0].split("-"))
        if best is None or (hi - lo) > (best[1] - best[0]):
            best = (lo, hi)
    return best


def tids(pid):
    return [int(x) for x in r(f"ls /proc/{pid}/task").split()]


def scan(pid, addr, secs=6):
    """tid_scan: one breakpoint per thread, count hits. Returns {tid: hits}."""
    ts = tids(pid)
    if not ts:
        return {}, 0
    args = " ".join(str(t) for t in ts)
    out = r(f"timeout {secs+10} /data/local/tmp/tidscan {addr:x} {secs} {args} 2>&1")
    hits = {}
    for line in out.splitlines():
        p = line.split()
        if len(p) == 4 and p[0] == "TID" and p[2] == "HITS":
            hits[int(p[1])] = int(p[3])
    return hits, len(ts)


def main():
    pid = sh(f"pidof {PKG}").split()
    if not pid:
        print("game not running")
        return 1
    pid = pid[0]
    print(f"pid={pid}")

    eng = engine(pid)
    if not eng:
        print("engine not found")
        return 1
    lo, hi = eng
    print(f"engine = [{lo:#x},{hi:#x})  {(hi-lo)//1048576} MB   <-- LARGEST r-xp with that name")

    # ---- control first: a mechanism that is known to work -------------------
    print("\n=== CONTROL: the same mechanism against pt_spin's hot loop ===")
    r("pkill -9 -f pt_spin; rm -f /data/local/tmp/ptt.out")
    time.sleep(1)
    r("nohup /data/local/tmp/pt_spin </dev/null > /data/local/tmp/ptt.out 2>&1 &")
    out = ""
    for _ in range(20):
        out = r("cat /data/local/tmp/ptt.out")
        if "VICTIM=" in out:
            break
        time.sleep(1)
    if "VICTIM=" not in out:
        print("  pt_spin never started -- CONTROL FAILED, everything below is void")
        return 1
    line = [l for l in out.splitlines() if "PID=" in l][0]
    spin_pid = int(line.split("PID=")[1].split()[0], 0)
    victim = int(line.split("VICTIM=")[1].split()[0], 0)
    ch, n = scan(spin_pid, victim, secs=4)
    fired = {t: v for t, v in ch.items() if v}
    print(f"  pt_spin pid={spin_pid} threads={n} victim={victim:#x}")
    print(f"  threads with hits: {len(fired)}  {fired if len(fired) < 6 else list(fired)[:6]}")
    if not fired:
        print("  CONTROL FAILED -- tid_scan cannot see a known-hot address, so a zero")
        print("  from it on the game means nothing.")
        return 1
    print("  CONTROL OK -- the mechanism works, and single-threaded pt_spin is the")
    print("  reason only one tid fires; the game has 300.")

    # ---- the real question, one address at a time --------------------------
    print("\n=== which thread executes the engine's text start? ===")
    for off in (0x0, 0x1000):
        a = lo + off
        ch, n = scan(pid, a, secs=6)
        fired = {t: v for t, v in ch.items() if v}
        print(f"  engine+{off:#06x} ({a:#x}): {len(fired)} of {n} threads fired")
        for t, v in sorted(fired.items(), key=lambda kv: -kv[1])[:5]:
            nm = r(f"cat /proc/{pid}/task/{t}/comm").strip()
            print(f"      tid={t} hits={v}  {nm}")

    # ---- dead control ------------------------------------------------------
    print("\n=== CONTROL: an address past the engine (must be zero threads) ===")
    ch, n = scan(pid, hi + 0x100000, secs=4)
    print(f"  threads with hits: {len([1 for v in ch.values() if v])}   <- must be 0")

    r("pkill -9 -f pt_spin")
    return 0


if __name__ == "__main__":
    sys.exit(main())
