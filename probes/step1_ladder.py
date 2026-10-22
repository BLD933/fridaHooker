#!/usr/bin/env python3
"""Why does tidscan fire on pt_spin's single thread and not on the game's 307?

Every zero in the last two sweeps is currently unattributable. Three candidate causes,
told apart here rather than guessed:

  1. ARM LIMIT. arm64 has SIX execute breakpoint slots PER THREAD, so 307 threads is not
     the constraint -- but perf_event_open is called 307 times and any one of them failing
     is silent unless tidscan reports it. The device has 8 CPUs; if the counter is
     per-CPU rather than per-thread, ~8 would arm and the rest would fail, and tidscan
     might not say which.

  2. CROSS-PROCESS. perf_event_open's pid argument is a tid in the SAME process, which is
     what is being done. If tidscan takes a different code path for many tids, that shows.

  3. SIMPLY TOO MANY ARMS AT ONCE, or a per-process event limit.

The measurement is a LADDER: one tid, then two, then four, then eight, then thirty, then
all of them -- at an address that is KNOWN HOT in this very process. The game's hot libc
address is the right probe for this, because it fires 731/1093/2126 through rdwatch on one
tid, so it is known hot AND in the game.

If one tid fires and eight do not, the limit is somewhere between. If even ONE tid in the
game does not fire through tidscan while the same tid fires through rdwatch, the two
paths differ and tidscan is not a valid multi-thread mechanism here -- which would make
Step 2 unrunnable as planned.
"""
import subprocess
import sys

DEV = "R9YRB07CKZH"
PKG = "com.miniclip.eightballpool"


def r(cmd):
    with open("/tmp/hl.sh", "w") as f:
        f.write(cmd + "\n")
    subprocess.run(["adb", "-s", DEV, "push", "/tmp/hl.sh", "/data/local/tmp/l.sh"],
                   capture_output=True)
    return subprocess.run(["adb", "-s", DEV, "shell", "su -c 'sh /data/local/tmp/l.sh'"],
                          capture_output=True, text=True).stdout


def sh(cmd):
    return subprocess.run(["adb", "-s", DEV, "shell", cmd],
                          capture_output=True, text=True).stdout


def libc_hot(pid, name="free"):
    """The runtime address of a hot libc symbol in THIS process."""
    out = r(f"grep libc.so /proc/{pid}/maps")
    path = None
    rows = []
    for line in out.splitlines():
        p = line.split(None, 5)
        if len(p) >= 6 and p[5].strip() == path or (path is None and len(p) >= 6 and "libc.so" in p[5]):
            if path is None:
                path = p[5].strip()
            if p[5].strip() == path:
                rows.append((int(p[0].split("-")[0], 16), int(p[0].split("-")[1], 16),
                             int(p[2], 16), p[1]))
    ex = next((x for x in rows if "x" in x[3] and "w" not in x[3]), None)
    if not ex:
        return None
    lo, hi, off, _ = ex
    subprocess.run(["adb", "-s", DEV, "pull", path, "/tmp/libc.so"], capture_output=True)
    nm = subprocess.run(["aarch64-linux-gnu-nm", "-D", "/tmp/libc.so"],
                        capture_output=True, text=True).stdout
    for line in nm.splitlines():
        p = line.split()
        if len(p) == 3 and p[1] in ("T", "t", "W") and p[2].split("@")[0] == name:
            a = lo + (int(p[0], 16) - off)
            if lo <= a < hi:
                return a
    return None


def hits(addr, tids, secs=3):
    args = " ".join(str(t) for t in tids)
    out = r(f"timeout {secs+10} /data/local/tmp/tidscan {addr:x} {secs} {args} 2>&1")
    got = {}
    for line in out.splitlines():
        p = line.split()
        if len(p) == 4 and p[0] == "TID" and p[2] == "HITS":
            got[int(p[1])] = int(p[3])
    return {t: v for t, v in got.items() if v}, out


def main():
    got = sh(f"pidof {PKG}").split()
    if not got:
        print("game not running")
        return 1
    pid = int(got[0])
    allt = [int(x) for x in r(f"ls /proc/{pid}/task").split()]
    print(f"pid={pid} threads={len(allt)}  CPUs={sh('nproc').strip()}")

    addr = libc_hot(pid, "free")
    if addr is None:
        print("could not resolve a hot libc symbol")
        return 1
    print(f"known-hot address in THIS process: free = {addr:#x}")
    print("  (rdwatch fired 2126 hits here on MCRenderer in an earlier run)")

    print("\n=== rdwatch on the busiest tid, same address ===")
    r("sh /data/local/tmp/hooks_sampler.sh " + str(pid) + " > /tmp/x1")
    r("sh /data/local/tmp/hooks_sampler.sh " + str(pid) + " > /tmp/x2")
    out = r("cat /tmp/x2")
    pairs = {}
    for line in out.splitlines():
        p = line.split()
        if len(p) == 2 and p[0].isdigit():
            pairs[int(p[1])] = int(p[0])
    top = sorted(pairs.items(), key=lambda kv: -kv[1])[:1]
    busy = top[0][0] if top else allt[0]
    o = r(f"timeout 8 /data/local/tmp/rdwatch {busy} {addr:x} 0x60003 5 2 2>&1")
    tr = [l for l in o.splitlines() if "traps=" in l]
    print(f"  busiest tid={busy} -> {tr[-1].strip() if tr else 'no traps line'}")

    print("\n=== the LADDER: tidscan at the same address, growing the tid list ===")
    order = [busy] + [t for t in allt if t != busy]
    for n in (1, 2, 4, 8, 16, 32, 64, len(order)):
        use = order[:min(n, len(order))]
        h, raw = hits(addr, use, secs=3)
        tag = "ALL" if n >= len(order) else str(n)
        first = f"  {tag:>3} tids: {len(h)} fired"
        if h:
            first += f"   top {max(h.items(), key=lambda kv: kv[1])}"
        else:
            # Did the device REFUSE any of them? tidscan prints per-tid errors.
            errs = [l.strip() for l in raw.splitlines()
                    if "ERROR" in l or "EPERM" in l or "EINVAL" in l]
            if errs:
                first += f"   first refusal: {errs[0][:70]}"
            else:
                first += "   (no refusal lines either)"
        print(first)
    return 0


if __name__ == "__main__":
    sys.exit(main())
