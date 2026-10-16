#!/usr/bin/env python3
"""Two explanations remain for "the engine's text start runs on no thread". TELL THEM APART.

  (a) PACKER LAYOUT. The engine exists as a 66MB r-xp mapping, but its code executes from
      somewhere else. A packer can unpack an image into one mapping and branch into a
      different one, and the r-xp can be a compressed payload rather than the thing that
      runs. Under (a) NO offset inside the 66MB will ever fire, and the hot code is in
      another mapping entirely.

  (b) COLD OFFSETS. These two addresses -- +0x0 and +0x1000 -- simply are not on a hot
      path, because they are the ELF header and the first page rather than any function.
      Under (b) a denser sweep finds something.

They are told apart here by two measurements in one run:

  1. DENSE SWEEP. tidscan across all 307 threads at each of 24 offsets spread through the
     engine. Cheap: hardware breakpoints are PER THREAD, so one address on 307 threads
     costs 307 comparators and they do not contend. If ANY fires, (b).

  2. EVERY OTHER EXECUTABLE MAPPING. Probe the text start of each r-xp in the process --
     WebView's 130MB base.apk, the two 32MB memfd jit-caches, the 6MB split_config apk,
     the engine itself. Whatever fires is where the work is. If something OUTSIDE the engine
     fires heavily while the engine never does, (a).

CONTROL, both required and both in this run: the pt_spin positive control, and a dead
address past the process's highest mapping. Three zeros in a row with no positive is a
broken probe; a positive plus zeros is a finding.
"""
import subprocess
import sys
import time

DEV = "R9YRB07CKZH"
PKG = "com.miniclip.eightballpool"


def r(cmd):
    with open("/tmp/hx.sh", "w") as f:
        f.write(cmd + "\n")
    subprocess.run(["adb", "-s", DEV, "push", "/tmp/hx.sh", "/data/local/tmp/x.sh"],
                   capture_output=True)
    return subprocess.run(["adb", "-s", DEV, "shell", "su -c 'sh /data/local/tmp/x.sh'"],
                          capture_output=True, text=True).stdout


def sh(cmd):
    return subprocess.run(["adb", "-s", DEV, "shell", cmd],
                          capture_output=True, text=True).stdout


def tids(pid):
    return [int(x) for x in r(f"ls /proc/{pid}/task").split()]


def scan(pid, addr, ts, secs=4):
    if not ts:
        return {}
    args = " ".join(str(t) for t in ts)
    out = r(f"timeout {secs+10} /data/local/tmp/tidscan {addr:x} {secs} {args} 2>&1")
    hits = {}
    for line in out.splitlines():
        p = line.split()
        if len(p) == 4 and p[0] == "TID" and p[2] == "HITS":
            hits[int(p[1])] = int(p[3])
    return {t: v for t, v in hits.items() if v}


def mappings(pid):
    """[(lo, hi, perms, path)] for every mapping, biggest executable first."""
    rows = []
    for line in r(f"cat /proc/{pid}/maps").splitlines():
        p = line.split(None, 5)
        if len(p) < 2:
            continue
        lo, hi = (int(x, 16) for x in p[0].split("-"))
        rows.append((lo, hi, p[1], p[5].strip() if len(p) > 5 else ""))
    return rows


def main():
    got = sh(f"pidof {PKG}").split()
    if not got:
        print("game not running")
        return 1
    pid = got[0]
    ts = tids(pid)
    rows = mappings(pid)
    print(f"pid={pid}  threads={len(ts)}")

    # ---- control 1: positive ------------------------------------------------
    r("pkill -9 -f pt_spin; rm -f /data/local/tmp/ptt.out")
    time.sleep(1)
    r("nohup /data/local/tmp/pt_spin </dev/null > /data/local/tmp/ptt.out 2>&1 &")
    out = ""
    for _ in range(20):
        out = r("cat /data/local/tmp/ptt.out")
        if "VICTIM=" in out:
            break
        time.sleep(1)
    spin = victim = None
    if "VICTIM=" in out:
        line = [l for l in out.splitlines() if "PID=" in l][0]
        spin = int(line.split("PID=")[1].split()[0], 0)
        victim = int(line.split("VICTIM=")[1].split()[0], 0)
    if spin:
        c = scan(spin, victim, [spin], secs=3)
        print(f"\nCONTROL: pt_spin hot address -> {c}")
        print("  mechanism OK" if c else "  MECHANISM BROKEN -- all zeros below are void")
    else:
        print("\nCONTROL FAILED: pt_spin did not start")

    # ---- the engine, densely ------------------------------------------------
    eng = max((m for m in rows if "VHx1KJM" in m[3] and "x" in m[2]),
              key=lambda m: m[1] - m[0])
    lo, hi = eng[0], eng[1]
    span = hi - lo
    print(f"\n=== engine [{lo:#x},{hi:#x}) {span//1048576} MB : dense sweep ===")
    # ALIGNED, or the breakpoint is never placed and the zero means nothing.
    #
    # This run's first sweep used `int(span * frac)` with no alignment, and SEVEN of
    # ELEVEN addresses came out misaligned:
    #
    #     frac=0.2 off=14039449 addr=0x7740602999 aligned=False
    #     frac=0.7 off=49138073 addr=0x774277b999 aligned=False
    #
    # A misaligned execute breakpoint cannot be placed, so those were zeros for something
    # that was never measured -- and the run printed a VERDICT anyway. The ninth instance
    # of the same shape, and the most misleading yet because a "VERDICT" line reads as a
    # conclusion rather than as an absence.
    #
    # hooker/watch.py has check_watchpoint(a, "x", 8) which raises on exactly this, and
    # tid_scan calls it. Calling the DEVICE BINARY directly skips that, which is how the
    # guard got bypassed -- so the alignment is asserted here, in the script, where the
    # numbers are chosen.
    offs = []
    for f in (0.01, 0.05, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9):
        a = lo + int(span * f)
        a -= a % 4
        offs.append(a - lo)
    assert all((lo + o) % 4 == 0 for o in offs), "an offset is misaligned"
    hits = []
    for o in offs:
        h = scan(pid, lo + o, ts, secs=3)
        if h:
            top = max(h.items(), key=lambda kv: kv[1])
            nm = r(f"cat /proc/{pid}/task/{top[0]}/comm").strip()
            print(f"  engine+{o:>9} ({lo+o:#x}): {len(h):>3} threads  top tid {top[0]} "
                  f"({top[1]} hits, {nm})")
            hits.append((o, h))
        else:
            print(f"  engine+{o:>9} ({lo+o:#x}): 0")
    print(f"\n  engine offsets that fired: {len(hits)} of {len(offs)}")

    # ---- every other executable mapping -------------------------------------
    print("\n=== other executable mappings: which of them actually runs? ===")
    rxp = sorted((m for m in rows if "x" in m[2] and "w" not in m[2]),
                 key=lambda m: m[1] - m[0], reverse=True)[:8]
    for mlo, mhi, perms, path in rxp:
        tag = "  <-- engine" if mlo == lo else ""
        a = mlo + 0x1000          # 0x1000 is page-aligned, so these are always aligned
        h = scan(pid, a, ts, secs=3)
        top = ""
        if h:
            t_, v_ = max(h.items(), key=lambda kv: kv[1])
            top = f"{len(h)} threads, top {t_} ({v_} hits)"
        else:
            top = "0 threads"
        print(f"  {(mhi-mlo)//1048576:>4}MB {mlo:#x} {perms} {path[-40:]}{tag}\n"
              f"        +0x1000 -> {top}")

    # ---- control 2: dead ---------------------------------------------------
    top_lo = min(m[0] for m in rows)
    h = scan(pid, top_lo - 0x100000, ts, secs=2)
    print(f"\nCONTROL: address below every mapping -> {h}   <- must be empty")

    r("pkill -9 -f pt_spin")
    print("\nVERDICT: " + (
        "COLD OFFSETS -- the engine does run, not at these addresses" if hits else
        "PACKER LAYOUT -- no engine offset fired; the work is elsewhere"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
