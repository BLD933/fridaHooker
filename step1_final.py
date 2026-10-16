#!/usr/bin/env python3
"""One run, two addresses, the SAME tid list: libc `free` and an engine offset.

This is the comparison that settles whether the engine's zeros mean the offsets are cold
or the mapping does not run. Everything runs in one pass, one tid list, one window, so
there is no variable left that could differ between the two answers:

  - libc `free` fires on ~19 threads with 139k hits (measured, step1_ladder.py)
  - an engine offset, same tids, same seconds

If the first fires and the second does not, "tidscan is broken" is excluded by a
measurement made in the same breath, and the engine zeros are about the engine.

Then it varies the offset inside the engine finely enough to matter. Eleven offsets over
66MB is one probe per 6MB; a 6MB run of code contains thousands of functions, so a single
probe per 6MB is nearly the same as probing random bytes. This does 4KB-strided probes
over a 256KB window in one region, which is the difference between "a 6MB slab" and
"somewhere in 256KB of code" -- still coarse, but it tests whether ANY of a contiguous
stretch is hot, rather than whether one point in 6MB is.
"""
import subprocess
import sys

DEV = "R9YRB07CKZH"
PKG = "com.miniclip.eightballpool"


def r(cmd):
    with open("/tmp/hp.sh", "w") as f:
        f.write(cmd + "\n")
    subprocess.run(["adb", "-s", DEV, "push", "/tmp/hp.sh", "/data/local/tmp/p.sh"],
                   capture_output=True)
    return subprocess.run(["adb", "-s", DEV, "shell", "su -c 'sh /data/local/tmp/p.sh'"],
                          capture_output=True, text=True).stdout


def sh(cmd):
    return subprocess.run(["adb", "-s", DEV, "shell", cmd],
                          capture_output=True, text=True).stdout


def libc_hot(pid, name="free"):
    out = r(f"grep libc.so /proc/{pid}/maps")
    path = None
    for line in out.splitlines():
        p = line.split(None, 5)
        if len(p) >= 6 and "libc.so" in p[5]:
            path = p[5].strip()
            break
    if not path:
        return None
    rows = []
    for line in out.splitlines():
        p = line.split(None, 5)
        if len(p) >= 6 and p[5].strip() == path:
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
            return a if lo <= a < hi else None
    return None


def scan(addr, tids, secs=4):
    args = " ".join(str(t) for t in tids)
    out = r(f"timeout {secs+12} /data/local/tmp/tidscan {addr:x} {secs} {args} 2>&1")
    hits = {}
    for line in out.splitlines():
        p = line.split()
        if len(p) == 4 and p[0] == "TID" and p[2] == "HITS":
            hits[int(p[1])] = int(p[3])
    return {t: v for t, v in hits.items() if v}


def main():
    got = sh(f"pidof {PKG}").split()
    if not got:
        print("game not running")
        return 1
    pid = int(got[0])
    ts = [int(x) for x in r(f"ls /proc/{pid}/task").split()]
    print(f"pid={pid}  tids={len(ts)}")

    # The engine: LARGEST r-xp carrying the name (the last match is a 4KB fragment).
    rows = []
    for line in r(f"cat /proc/{pid}/maps").splitlines():
        p = line.split(None, 5)
        if len(p) >= 2:
            rows.append((int(p[0].split("-")[0], 16), int(p[0].split("-")[1], 16),
                         p[1], p[5].strip() if len(p) > 5 else ""))
    eng = max((m for m in rows if "VHx1KJM" in m[3] and "x" in m[2]),
              key=lambda m: m[1] - m[0])
    lo, hi = eng[0], eng[1]
    print(f"engine [{lo:#x},{hi:#x}) {(hi-lo)//1048576} MB")

    print("\n=== A. libc `free`, same tid list -- the POSITIVE in this run ===")
    fa = libc_hot(pid, "free")
    print(f"  free = {fa:#x}" if fa else "  free unresolved")
    if fa:
        h = scan(fa, ts, secs=4)
        tot = sum(h.values())
        print(f"  {len(h)} threads fired, {tot} hits total")
        for t, v in sorted(h.items(), key=lambda kv: -kv[1])[:4]:
            nm = r(f"cat /proc/{pid}/task/{t}/comm").strip()
            print(f"      tid={t} {v:>7} hits  {nm}")

    print("\n=== B. one engine offset, same tid list, same window ===")
    a = lo + 0x1000000
    h = scan(a, ts, secs=4)
    print(f"  engine+0x1000000 ({a:#x}): {len(h)} threads, {sum(h.values())} hits")

    print("\n=== C. FINE sweep: 64 probes, 4KB apart, over 256KB ===")
    print("    (6 sites per pass = 11 passes; one pass = one adb round trip)")
    print("    rdmulti is the multi-site probe and reports per site.")
    found = []
    base_off = 0x200000
    for i in range(11):
        chunk = [base_off + i * 6 * 0x1000 + k * 0x1000 for k in range(6)]
        chunk = [o for o in chunk if lo + o < hi]
        if not chunk:
            break
        addrs = [lo + o for o in chunk]
        out = r("timeout 16 /data/local/tmp/rdmulti " + str(ts[0]) + " " +
                str(len(addrs)) + " " + " ".join(f"{a:x}" for a in addrs) +
                " 0x60003 10 1 2>&1")
        # Parse per-site blocks. On the busiest thread only -- rdmulti takes ONE tid --
        # so this says whether the engine runs on the busiest thread, which engine_threads
        # has independently named as MCRenderer.
        for line in out.splitlines():
            if "traps=" in line:
                for tok in line.split():
                    if tok.startswith("traps="):
                        v = int(tok.split("=")[1])
                        if v:
                            found.append(v)
        print(f"    pass {i}: {len(chunk)} sites, cumulative non-zero sites: {len(found)}")
        if found:
            break
    print(f"\n  sites with hits: {len(found)}")

    print("\nVERDICT: " + (
        "the engine runs on the busiest thread (a site fired)" if found else
        "the engine's sampled offsets do not run on the busiest thread"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
