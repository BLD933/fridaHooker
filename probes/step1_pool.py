#!/usr/bin/env python3
"""Step 1a: is the debug-slot pool full, and can the probe produce a POSITIVE?

Why this exists. The engine sweep returned traps=0 for four offsets -- and traps=0 for a
dead control, and traps=0 for libc+0x1000 on the game's own render thread. Three zeros
from three different addresses is not a finding about the engine; it is either a probe that
cannot measure the game, or a full breakpoint pool in which every address reads zero.

rdmulti already told us which: its last two sites printed `not armed`, which is what pool
exhaustion looks like. arm64 grants 6 execute breakpoints and something else already holds
them -- most likely the KPM's own rules, since it programs the same debug registers.

So this answers it in order, with a positive control at the end:

  1. what has the module armed?
  2. release it, and re-probe the SAME libc offset that just reported zero
  3. only if (2) now reports hits, re-run the engine sweep and believe it

Every fetch goes through su: /proc/<pid>/maps is Permission denied from the adb shell uid,
which cost this session a committed false finding once already.

NOTE ON QUOTING. Every device command is built as a plain string and handed to one helper.
The earlier shell versions put awk programs with their own single quotes inside r()'s
"..." inside $( ), and did not parse -- and a script that does not parse exits before doing
anything, which is indistinguishable from a script that ran and found nothing.
"""
import subprocess
import os
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
sys.path.insert(0, HERE)

DEV = "R9YRB07CKZH"
PKG = "com.miniclip.eightballpool"
CLI = "/data/local/tmp/kfrida_cli"


def sh(cmd, root=False):
    """Run one command on the device. Root via a script file, never inline quoting."""
    if root:
        with open("/tmp/h_cmd.sh", "w") as f:
            f.write(cmd + "\n")
        subprocess.run(["adb", "-s", DEV, "push", "/tmp/h_cmd.sh",
                        "/data/local/tmp/h_cmd.sh"], capture_output=True)
        subprocess.run(["adb", "-s", DEV, "shell",
                        "su -c 'sh /data/local/tmp/h_cmd.sh'"], capture_output=True)
        return subprocess.run(["adb", "-s", DEV, "shell",
                               "su -c 'sh /data/local/tmp/h_cmd.sh'"],
                              capture_output=True, text=True).stdout
    return subprocess.run(["adb", "-s", DEV, "shell", cmd],
                          capture_output=True, text=True).stdout


def pid_of(pkg):
    return sh(f"pidof {pkg}").split()[0] if sh(f"pidof {pkg}").split() else None


def busiest_tid(pid):
    """The engine thread, by CPU delta. Never hardcoded: it changes every launch."""
    def snap():
        out = sh(f"sh /data/local/tmp/hooks_sampler.sh {pid}", root=True)
        d = {}
        for line in out.splitlines():
            p = line.split()
            if len(p) == 2 and p[0].isdigit():
                d[int(p[1])] = int(p[0])
        return d
    a = snap()
    time.sleep(2)
    b = snap()
    deltas = [(b[t] - a.get(t, 0), t) for t in b]
    return max(deltas)[1] if deltas else None


def engine_range(pid):
    out = sh(f"grep VHx1KJM /proc/{pid}/maps", root=True)
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 2 and p[1] == "r-xp":
            lo, hi = p[0].split("-")
            return int(lo, 16), int(hi, 16)
    return None


def libc_text(pid):
    out = sh(f"grep libc.so /proc/{pid}/maps", root=True)
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 2 and "x" in p[1] and "w" not in p[1]:
            return int(p[0].split("-")[0], 16)
    return None


def probe(tid, addr, secs=5):
    """rdwatch once. Returns (traps, raw) -- traps is None if the answer was not a number."""
    out = sh(f"timeout {secs + 4} /data/local/tmp/rdwatch {tid} {addr:x} "
             f"0x60003 {secs} 4 2>&1", root=True)
    for line in out.splitlines():
        if "traps=" in line:
            for tok in line.split():
                if tok.startswith("traps="):
                    return int(tok.split("=")[1]), out
    return None, out


def main():
    pid = pid_of(PKG)
    if not pid:
        print("game not running")
        return 1
    print(f"pid={pid}")

    tid = busiest_tid(pid)
    name = sh(f"cat /proc/{pid}/task/{tid}/comm", root=True).strip()
    print(f"busiest tid={tid} name={name}")

    # 1. what has the module armed
    sukey = ""
    for line in open(os.path.join(HERE, "predict_shot.py")):
        if line.startswith("SUKEY"):
            sukey = line.split('"')[1]
            break
    print("\n=== what the module has armed ===")
    print(sh(f"KFRIDA_SUPERKEY={sukey} {CLI} -m kfrida raw list_hw").strip()[-400:])

    # 2. release and re-probe the SAME libc offset
    print("\n=== detach, then re-probe libc (the offset that just reported zero) ===")
    print(sh(f"KFRIDA_SUPERKEY={sukey} {CLI} -m kfrida raw detach").strip()[-160:])

    lb = libc_text(pid)
    probe_addr = lb + 0x1000 if lb else None
    t, _ = probe(tid, probe_addr) if probe_addr else (None, "")
    print(f"  libc text base = {lb:#x}" if lb else "  libc not found")
    print(f"  libc+0x1000 traps = {t}   <- was 0 with the module armed")

    # 3. only now, the engine sweep
    er = engine_range(pid)
    if er:
        base, end = er
        print("\n=== engine sweep, pool released ===")
        print(f"  engine [{base:#x},{end:#x})  {(end-base)//1048576} MB")
        for off in (0x1000, 0x2000, 0x3000, 0x4000, 0x10000, 0x100000):
            t, _ = probe(tid, base + off)
            print(f"  engine+{off:#07x} traps = {t}")

    # 4. the dead control, last
    if er:
        t, _ = probe(tid, er[1] + 0x100000)
        print(f"\n=== dead control (past the mapping): traps = {t}  <- must be 0 ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
