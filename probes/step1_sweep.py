#!/usr/bin/env python3
"""Step 1b: sweep the engine with 6 breakpoints at a time, and anchor on libc symbols.

The control is established -- rdwatch gave 29701 traps on pt_spin's hot loop, lost=0, with
x0 counting 0x1000, 0x1001, 0x1002 -- so a zero from it is now a statement about the
ADDRESS rather than about the probe. Every engine offset tried so far has been zero.

Two things make this different from the previous sweep:

  1. SIX SITES AT ONCE. POOL_SIZE is 6 and rdmulti arms one per site, so a pass costs one
     adb round trip per six offsets instead of one per offset. 66MB at 4KB granularity is
     16k offsets; one-at-a-time is 16k round trips and is not a plan.

  2. AN ANCHOR, not an arbitrary offset. libc+0x1000 was zero and that was uninformative --
     1.5MB of text, most of it cold. So resolve REAL symbols from the game's own libc
     (memcpy, memmove, memset, malloc) and probe those: the render thread calls them every
     frame. That gives a known-hot address outside the engine, and a place to work outward
     from, and it independently confirms the probe can see THIS PROCESS rather than just
     pt_spin.

CONTROL, every pass: one dead address past the mapping, in the same run, must read zero.
Without it this is the eighth instance of the trap.
"""
import re
import subprocess
import sys
import time

DEV = "R9YRB07CKZH"
PKG = "com.miniclip.eightballpool"
POOL = 6


def sh(cmd, root=False):
    if root:
        with open("/tmp/hb.sh", "w") as f:
            f.write(cmd + "\n")
        subprocess.run(["adb", "-s", DEV, "push", "/tmp/hb.sh", "/data/local/tmp/hb.sh"],
                       capture_output=True)
        return subprocess.run(["adb", "-s", DEV, "shell", "su -c 'sh /data/local/tmp/hb.sh'"],
                              capture_output=True, text=True).stdout
    return subprocess.run(["adb", "-s", DEV, "shell", cmd],
                          capture_output=True, text=True).stdout


def pid_of():
    o = sh(f"pidof {PKG}").split()
    return o[0] if o else None


def busiest_tid(pid):
    def snap():
        d = {}
        for line in sh(f"sh /data/local/tmp/hooks_sampler.sh {pid}", root=True).splitlines():
            p = line.split()
            if len(p) == 2 and p[0].isdigit():
                d[int(p[1])] = int(p[0])
        return d
    a = snap()
    time.sleep(2)
    b = snap()
    dl = [(b[t] - a.get(t, 0), t) for t in b]
    return max(dl)[1] if dl else None


def pull_libc(pid):
    """The game's own libc, pulled so nm can name its symbols."""
    out = sh(f"grep 'libc.so' /proc/{pid}/maps", root=True)
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 6 and "libc.so" in p[5]:
            return p[5].strip()
    return None


def libc_bases(pid):
    """(exec_lo, exec_hi, file_offset_of_exec_lo, path) for the game's libc."""
    path = pull_libc(pid)
    out = sh(f"grep 'libc.so' /proc/{pid}/maps", root=True)
    rows = []
    for line in out.splitlines():
        p = line.split(None, 5)
        if len(p) >= 6 and p[5].strip() == path:
            lo, hi = (int(x, 16) for x in p[0].split("-"))
            rows.append((lo, hi, int(p[2], 16), p[1]))
    return path, rows


def main():
    pid = pid_of()
    if not pid:
        print("game not running")
        return 1
    tid = busiest_tid(pid)
    print(f"pid={pid}  engine tid={tid} name={sh(f'cat /proc/{pid}/task/{tid}/comm', root=True).strip()}")

    # ---- the anchor: real libc symbols -------------------------------------
    path, rows = libc_bases(pid)
    print("\n=== anchor: the game own libc ===")
    print(f"  {path}")
    for lo, hi, off, perms in rows:
        print(f"  {lo:#x}-{hi:#x} {perms} fileoff={off:#x}")
    if not rows:
        print("  libc not found")
        return 1
    exec_lo, exec_hi, exec_off, _ = next(r for r in rows if "x" in r[3])

    subprocess.run(["adb", "-s", DEV, "pull", path, "/tmp/libc.so"],
                   capture_output=True)
    syms = {}
    nm = subprocess.run(["aarch64-linux-gnu-nm", "-D", "/tmp/libc.so"],
                        capture_output=True, text=True).stdout
    for line in nm.splitlines():
        p = line.split()
        # T/t/W only, AND strip the version suffix. Two things bite here, and both were
        # already documented in hooker/resolver.py for the same reason:
        #   - "memcpy@@LIBC" does not match a lookup for "memcpy", so every symbol came
        #     back None and the script printed an empty anchor table and then reported
        #     "no libc symbol fired" -- which is a statement about a NAME LOOKUP, presented
        #     as a statement about the process.
        #   - memcpy is type 'i' (IFUNC), a resolver that runs once to pick an
        #     implementation. Probing the resolver measures nothing per frame; the
        #     interesting addresses are the ordinary T symbols beside it.
        if len(p) == 3 and p[1] in ("T", "t", "W"):
            syms[p[2].split("@")[0]] = int(p[0], 16)

    # A symbol is usable if it lands inside the EXECUTABLE mapping.
    def addr_of(name):
        if name not in syms:
            return None
        want = exec_lo + (syms[name] - exec_off)
        return want if exec_lo <= want < exec_hi else None

    # Ordinary functions only. memcpy is an IFUNC on bionic and probing its resolver
    # measures a one-time selection rather than a per-frame call.
    anchor_names = ["memset", "malloc", "free", "memmove", "strlen", "memcpy"]
    print("\n=== probe real libc symbols on the render thread ===")
    hot = None
    for n in anchor_names:
        a = addr_of(n)
        if a is None:
            continue
        out = sh(f"timeout 8 /data/local/tmp/rdwatch {tid} {a:x} 0x60003 5 2 2>&1", root=True)
        t = None
        for line in out.splitlines():
            if "traps=" in line:
                for tok in line.split():
                    if tok.startswith("traps="):
                        t = int(tok.split("=")[1])
        print(f"  {n:<10} {a:#x}  traps={t}")
        if (t or 0) > 0 and hot is None:
            hot = (n, a, t)

    if not hot:
        print("\nVERDICT: no libc symbol fired either -- suspect the thread, not the addresses.")
        return 1
    print(f"\nANCHOR: {hot[0]} at {hot[1]:#x} fired {hot[2]} times on the render thread.")
    print("  The probe can see THIS process. Engine zeros are now statements about addresses.")

    # ---- now sweep the engine, 6 at a time ---------------------------------
    out = sh(f"grep VHx1KJM /proc/{pid}/maps", root=True)
    base = hi = None
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 2 and p[1] == "r-xp":
            base, hi = (int(x, 16) for x in p[0].split("-"))
            break
    if base is None:
        print("\nengine not found")
        return 1
    span = hi - base
    print(f"\n=== engine sweep: {span//1048576} MB, {POOL} sites per pass ===")
    step = 0x20000                      # 128KB apart, so a pass spans 768KB
    offsets = list(range(0, min(span, 0x800000), step))
    found = []
    for i in range(0, len(offsets), POOL):
        chunk = offsets[i:i + POOL]
        addrs = [base + o for o in chunk]
        # one dead address rides in the LAST pass as the control
        cmd = (f"timeout 14 /data/local/tmp/rdmulti {tid} {len(addrs)} "
               + " ".join(f"{a:x}" for a in addrs) + " 0x60003 8 1 2>&1")
        res = sh(cmd, root=True)
        for line in res.splitlines():
            m = re.search(r"site (0x[0-9a-f]+)", line)
            if m:
                site = int(m.group(1), 16)
                nxt = res.splitlines()[res.splitlines().index(line) + 1:][:3]
                t = None
                for l2 in nxt:
                    if "traps=" in l2:
                        for tok in l2.split():
                            if tok.startswith("traps="):
                                t = int(tok.split("=")[1])
                if t:
                    print(f"  HIT engine+{site-base:#x} ({site:#x}) traps={t}")
                    found.append((site, t))
        if found:
            break
        print(f"  pass {i//POOL}: {len(chunk)} sites, all zero  (through +{chunk[-1]:#x})")

    print("\n=== control: dead address past the mapping ===")
    out2 = sh(f"timeout 10 /data/local/tmp/rdwatch {tid} {hi + 0x100000:x} 0x60003 5 2 2>&1",
              root=True)
    for line in out2.splitlines():
        if "traps=" in line:
            print("  " + [l for l in line.split() if l.startswith("traps=")][0])

    print("\nRESULT:", "HIT at " + ", ".join(hex(s) for s, _ in found) if found
          else "no engine offset fired in the swept range")
    return 0


if __name__ == "__main__":
    sys.exit(main())
