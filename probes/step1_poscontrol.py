#!/usr/bin/env python3
"""The POSITIVE CONTROL, at last: can rdwatch produce a hit AT ALL on this device?

Everything so far has been zeros, and a zero is uninterpretable on its own:

  engine+0x1000   0
  libc+0x1000     0     (a hot library the game certainly calls)
  past the mapping 0     (correct -- must be zero)

The libc zero is the one that should not be zero, but "libc+0x1000" is an arbitrary offset
into a 1.5MB text segment. It may simply be a cold function. So this does not guess: it
runs rdwatch against pt_spin, whose call loop has been observed hitting a hardware
breakpoint hundreds of times this very session, and reports what the SAME binary does to a
KNOWN-HOT address.

If that is also zero, rdwatch is not measuring anything on this device right now and every
zero above is meaningless. If it is non-zero, the probe works and the engine's zeros are a
statement about the engine -- which is the first thing that would be true.

The killed-loop nuance is why the target matters: pt_spin spins in userspace, so a
breakpoint there keeps firing. Nothing about the game is touched.
"""
import subprocess
import sys
import time

DEV = "R9YRB07CKZH"


def sh(cmd, root=False):
    if root:
        with open("/tmp/hc.sh", "w") as f:
            f.write(cmd + "\n")
        subprocess.run(["adb", "-s", DEV, "push", "/tmp/hc.sh", "/data/local/tmp/hc.sh"],
                       capture_output=True)
        return subprocess.run(["adb", "-s", DEV, "shell", "su -c 'sh /data/local/tmp/hc.sh'"],
                              capture_output=True, text=True).stdout
    return subprocess.run(["adb", "-s", DEV, "shell", cmd],
                          capture_output=True, text=True).stdout


def probe(tid, addr, secs=4):
    out = sh(f"timeout {secs+4} /data/local/tmp/rdwatch {tid} {addr:x} 0x60003 {secs} 4 2>&1",
             root=True)
    for line in out.splitlines():
        if "traps=" in line:
            for tok in line.split():
                if tok.startswith("traps="):
                    return int(tok.split("=")[1]), out
    return None, out


def main():
    # Start pt_spin and let it announce its own address -- it spins 2M calls with no
    # syscall in the loop, so the breakpoint it names is genuinely hot.
    sh("pkill -9 -f pt_spin", root=True)
    time.sleep(1)
    sh("rm -f /data/local/tmp/ptt.out", root=True)
    sh("nohup /data/local/tmp/pt_spin </dev/null > /data/local/tmp/ptt.out 2>&1 &", root=True)
    out = ""
    for _ in range(25):
        out = sh("cat /data/local/tmp/ptt.out", root=True)
        if "VICTIM=" in out:
            break
        time.sleep(1)
    if "VICTIM=" not in out:
        print("pt_spin never announced itself:\n", out[-400:])
        return 1
    # BOTH fields are printed with %p, so BOTH are 0x-prefixed. Only VICTIM was parsed as
    # hex here and PID as decimal, which is the kind of one-character difference that
    # turns a working script into a traceback -- and a traceback is at least loud.
    line = [l for l in out.splitlines() if "PID=" in l][0]
    pid = int(line.split("PID=")[1].split()[0], 0)
    victim = int(line.split("VICTIM=")[1].split()[0], 0)
    print(f"pt_spin pid={pid} victim(volatile load)={victim:#x}")

    # The hottest address in that binary is the spin loop itself, not victim: it calls
    # victim millions of times per second, so main's loop back-branch is the hottest
    # instruction that exists. But I do not know its address, so use victim's -- it is
    # executed once per call, which is hundreds of thousands per second.
    print("\n=== rdwatch against an address known to execute constantly ===")
    t, raw = probe(pid, victim)
    print(f"  victim traps = {t}")
    for line in raw.splitlines()[:14]:
        print("   ", line)

    print("\n=== a COLD offset in the same hot binary ===")
    # Same binary, same thread, an address that is not hot. If this is ALSO zero while
    # victim is not, the probe discriminates and the engine's zeros mean something. If
    # both are zero, the probe measures nothing.
    t2, _ = probe(pid, victim + 0x400)
    print(f"  victim+0x400 traps = {t2}   (cold -- expect 0, but the SAME binary)")

    print("\n=== dead control: past pt_spin's mapping ===")
    t3, _ = probe(pid, victim + 0x8000000)
    print(f"  traps = {t3}   <- must be 0")

    verdict = "PROBE WORKS" if (t or 0) > 0 else "PROBE PRODUCES NOTHING -- every engine zero is void"
    print(f"\nVERDICT: {verdict}")
    sh("pkill -9 -f pt_spin", root=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
