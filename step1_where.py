#!/usr/bin/env python3
"""Does MCRenderer execute ENGINE code at all, and are the zeros a sampling artefact?

The anchor works -- memset/malloc/free fired 731/1093/2126 on the render thread, so the
probe can see this process. Then 66 engine offsets across 8MB, all zero. Those are two
different statements and only one of them is "the offsets are cold":

  (a) MCRenderer genuinely does not run engine code. It is a RENDER thread. The physics
      loop, if there is one, may be on a different thread entirely -- and the busiest
      thread by CPU is the one doing the most WORK, which for a mobile game is compositing,
      not simulation. So the anchor succeeded on libc (which every thread calls) while the
      engine sweep failed for a reason that has nothing to do with the offsets.

  (b) The offsets are cold. Which would mean the sweep needs to be denser or aimed.

These are told apart by asking a question the engine can answer directly: WHERE IS THE
ENGINE CODE BEING EXECUTED? /proc/<tid>/stat has no pc, but /proc/<tid>/syscall gives the
pc whenever the thread is in a syscall, and the ratio of samples landing inside the engine
mapping versus elsewhere is the measurement.

The other possibility, and it would produce the same zeros: the engine mapping is not where
the code RUNS from. A packer can unpack into one mapping and execute from another, or the
executable segment can be short and the real code elsewhere in the same file-backed
segment. So this also dumps every r-xp in the process with its size, which is the shape the
review's risk C asked about.

NO ARMED BREAKPOINT IS NEEDED for any of this, which is why it is safe to run repeatedly.
"""
import subprocess
import sys
import time
from collections import Counter

DEV = "R9YRB07CKZH"
PKG = "com.miniclip.eightballpool"


def sh(cmd, root=False):
    if root:
        with open("/tmp/hc2.sh", "w") as f:
            f.write(cmd + "\n")
        subprocess.run(["adb", "-s", DEV, "push", "/tmp/hc2.sh", "/data/local/tmp/hc2.sh"],
                       capture_output=True)
        return subprocess.run(["adb", "-s", DEV, "shell", "su -c 'sh /data/local/tmp/hc2.sh'"],
                              capture_output=True, text=True).stdout
    return subprocess.run(["adb", "-s", DEV, "shell", cmd],
                          capture_output=True, text=True).stdout


def main():
    pid = sh(f"pidof {PKG}").split()
    if not pid:
        print("game not running")
        return 1
    pid = pid[0]

    # The engine range, straight from the kernel.
    maps = sh(f"cat /proc/{pid}/maps", root=True)
    eng = None
    rxp = []
    for line in maps.splitlines():
        p = line.split(None, 5)
        if len(p) < 2:
            continue
        lo, hi = (int(x, 16) for x in p[0].split("-"))
        path = p[5].strip() if len(p) > 5 else ""
        if "x" in p[1] and "w" not in p[1]:
            rxp.append((hi - lo, lo, hi, p[1], path))
            if "VHx1KJM" in path:
                eng = (lo, hi)

    print("=== every executable mapping, biggest first ===")
    for sz, lo, hi, perms, path in sorted(rxp, reverse=True)[:8]:
        tag = "  <-- ENGINE" if eng and lo == eng[0] else ""
        print(f"  {sz//1048576:>4} MB  {lo:#x}-{hi:#x} {perms} {path[-52:]}{tag}")

    if not eng:
        print("\nengine mapping not found")
        return 1
    print(f"\nengine = [{eng[0]:#x},{eng[1]:#x})  {(eng[1]-eng[0])//1048576} MB")

    # Which thread is in ENGINE code when it is in a syscall? Sample /proc/*/syscall,
    # whose first field after the syscall number is pc -- and reading "running" means the
    # thread was not in a syscall at that instant, which is itself worth counting.
    print("\n=== sampling every thread's pc, 20 rounds ===")
    inside = Counter()
    outside = Counter()
    running = 0
    samples = 0
    # ONE device pass per round, not one per thread. The first version looped over 300
    # threads with a separate adb call each, 40 times -- 12,000 round trips, which timed
    # out with an EMPTY output file. An empty file from a timeout and an empty file from
    # "nothing found" are the same bytes, which is the trap again: the run proved nothing
    # either way and would have read as a result.
    for _ in range(20):
        out = sh("for t in /proc/" + pid + "/task/*; do "
                 "echo \"$(basename $t) $(cat $t/syscall 2>/dev/null)\"; done", root=True)
        for line in out.splitlines():
            p = line.split()
            if len(p) < 2:
                continue
            tid, rest = p[0], p[1]
            samples += 1
            # "running" means no syscall -- pc unknown for this sample.
            if rest.startswith("running"):
                running += 1
                continue
            parts = rest.split()
            if len(parts) < 2:
                running += 1
                continue
            pc = parts[1]
            try:
                a = int(pc, 16)
            except ValueError:
                continue
            if eng[0] <= a < eng[1]:
                inside[tid] += 1
            else:
                outside[tid] += 1
        time.sleep(0.1)

    print(f"samples={samples}  running(no pc)={running}  in-engine={sum(inside.values())}"
          f"  outside={sum(outside.values())}")

    print("\n=== threads seen INSIDE the engine mapping ===")
    if not inside:
        print("  NONE -- no thread was in engine code at any sample.")
        print("  That is the answer to the sweep's zeros: the offsets may well be hot,")
        print("  but not to THIS thread, because no thread was in the engine at all.")
    for tid, n in inside.most_common(8):
        nm = sh(f"cat /proc/{pid}/task/{tid}/comm", root=True).strip()
        print(f"  tid={tid} {n:>3} samples  {nm}")

    print("\n=== threads seen most often OUTSIDE (top 6) ===")
    for tid, n in outside.most_common(6):
        nm = sh(f"cat /proc/{pid}/task/{tid}/comm", root=True).strip()
        print(f"  tid={tid} {n:>3} samples  {nm}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
