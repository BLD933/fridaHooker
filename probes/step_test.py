#!/usr/bin/env python3
"""step_test.py — resolve the live game's physics addresses, then trap the step.

The device shell cannot do 64-bit arithmetic, so the addresses are computed here
and passed to run_step.sh. The offsets below were measured against the live build
on the phone; they do NOT match the local libgame_live_4035.so dump (which is a
different build), so never hardcode them from the local file.
"""
import re
import subprocess
import sys
import time

PKG = "com.miniclip.eightballpool"

# Measured against the running binary (file dump is off by 0x14).
D_BL = 0x3A958A8      # the `bl step` call site
D_STEP = 0x3A94DD4    # the step function entry


def sh(cmd):
    return subprocess.run(["adb", "shell", f"su -c '{cmd}'"],
                          capture_output=True, text=True).stdout.strip()


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "watch"

    pid = sh(f"pidof {PKG}")
    if not pid:
        sys.exit("game is not running")
    pid = pid.split()[0]

    maps = sh(f"cat /proc/{pid}/maps | grep VHx1KJM | head -1")
    m = re.match(r"([0-9a-f]+)-", maps)
    if not m:
        sys.exit(f"could not find the engine mapping in:\n{maps}")
    base = int(m.group(1), 16)

    tids = sh(f"for t in $(ls /proc/{pid}/task 2>/dev/null); do "
              f"c=$(cat /proc/{pid}/task/$t/comm 2>/dev/null); "
              f'[ "$c" = MCRenderer ] && echo $t; done').split()
    if not tids:
        sys.exit("no MCRenderer thread found")

    bl, st = base + D_BL, base + D_STEP
    # The last MCRenderer thread owns the frame loop that drives the step.
    tid = tids[-1]
    print(f"pid={pid} base={base:#x} tid={tid} (of {tids})")
    print(f"bl_site={bl:#x} step_entry={st:#x}")

    subprocess.run(["adb", "push", "run_step.sh", "/data/local/tmp/run_step.sh"],
                   capture_output=True)
    r = subprocess.run(["adb", "shell",
                        f"su -c 'sh /data/local/tmp/run_step.sh {mode} "
                        f"{bl:x} {st:x} {pid} {tid}'"],
                       capture_output=True, text=True)
    print(r.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())