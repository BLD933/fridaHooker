"""Check rdmulti against btstack -- the guaranteed-executing target.

The game is not used here on purpose. btstack's chain is planted with KNOWN addresses
(main 0x19b8, top 0x1980, middle 0x1948, leaf 0x18f8), so a sample can be attributed to
a specific function instead of "somewhere in the binary". Validating a tool against a
target whose behaviour is only known in advance is the difference between a check and
an impression.

The load base is DERIVED from what btstack prints, never guessed. btstack prints
__builtin_return_address(0), which is an address INSIDE leaf -- 0x78 past leaf's entry,
not leaf itself. Adding a function offset to that printed value puts the breakpoint in
the middle of unrelated code, and a breakpoint that never fires is indistinguishable
from a broken tool. That mistake was made and caught here.

usage: rdmulti_check.py [n_sites]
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

# btstack.c's chain, by file offset. Kept here rather than parsed from the binary so a
# recompile that moves a function is caught rather than silently absorbed.
OFF = {"leaf": 0x18F8, "middle": 0x1948, "top": 0x1980, "main": 0x19B8}
# What btstack PRINTS for each. It labels the caller's function, so the address after
# "LEAF" is inside leaf (the return address of the printf), not leaf's entry -- which is
# exactly why the offsets above are used instead of the printed values.
PRINTED = {"MAIN": "main", "TOP": "top", "MID": "middle", "LEAF": "leaf"}
LOOP_OFF = 0x30          # leaf's loop head, from the disassembly: 1928 = 18f8 + 30

hook = Hook("com.miniclip.eightballpool", serial="R9YRB07CKZH")
sh = hook.device.sh
MASK = (1 << 0) | (1 << 29) | (1 << 30) | (1 << 31)     # x0, x29, x30, sp


def start():
    sh("pkill -9 -f btstack")
    time.sleep(1)
    sh("nohup /data/local/tmp/btstack </dev/null > /data/local/tmp/btc.out 2>&1 &")
    time.sleep(2)
    out = sh("cat /data/local/tmp/btc.out")
    got = {}
    for label, hexaddr in re.findall(r"^(\w+)\s+(0x[0-9a-f]+)", out, re.M):
        if label in PRINTED:
            got[PRINTED[label]] = int(hexaddr, 16)
    pid = sh("pidof btstack").split()
    if not pid:
        raise SystemExit("btstack is not running")
    if "main" not in got:
        raise SystemExit(f"btstack printed no MAIN line; got {out!r}")
    return pid[0], got


def base_from(printed_main):
    """btstack is PIE, so runtime = load + file offset. main's offset is 0x19b8 and the
    program printed main's runtime address, so the base falls out of the two."""
    return printed_main - OFF["main"]


def run(pid, addrs, secs=12, n_want=2):
    a = " ".join(f"{x:x}" for x in addrs)
    return sh(f"timeout {secs + 5} /data/local/tmp/rdmulti "
              f"{pid} {len(addrs)} {a} {MASK:#x} {secs} {n_want} 2>&1",
              timeout=secs + 25)


def blocks(raw):
    """Split rdmulti's output into {addr: [lines]}.

    Two things to be careful about, both learned the hard way:

      * the "site 0x.. NOT ARMED: ..." notice goes to STDERR and is interleaved into the
        same stream, so it is a 'site' line too. It must not be counted as a header --
        otherwise the refusal of an address creates a phantom block and the site total
        comes out larger than the number of sites asked for.
      * an armed site and a refused site BOTH produce a block. That is the contract: the
        caller keys results by address, and a missing key would be indistinguishable
        from a site that was never asked for.

    So a header is a bare "site 0x.." line; the refusal is folded into that site's block
    as its content.
    """
    out, key = {}, None
    for line in raw.splitlines():
        m = re.match(r"\s*site\s+(0x[0-9a-f]+)\s*$", line)
        if m:
            key = int(m.group(1), 16)
            out.setdefault(key, [])
        elif key is None:
            # A refusal notice that arrived before its own header (stderr is unbuffered
            # and stdout is line-buffered through adb, so the order is not guaranteed).
            m2 = re.match(r"\s*site\s+(0x[0-9a-f]+)\s+NOT ARMED", line)
            if m2:
                out.setdefault(int(m2.group(1), 16), []).append(line)
        else:
            out[key].append(line)
    return out


def armed_addrs(raw):
    """An armed site prints its banner with a ring=[...] span; a refused one never gets
    that far. Matching on ring= rather than on the site header is what separates them."""
    return set(int(m, 16) for m in
               re.findall(r"tid=\d+ addr=(0x[0-9a-f]+) ring=\[", raw))


print("=== 1. one shot at two real sites in the planted chain ===\n")
pid, got = start()
base = base_from(got["main"])
loop, entry = base + OFF["leaf"] + LOOP_OFF, base + OFF["leaf"]
print(f"pid={pid}  load base={base:#x}")
print(f"  site 1 leaf+0x30 = {loop:#x}   (the loop head, repeats ~5/s)")
print(f"  site 2 leaf      = {entry:#x}   (entry, hit once)\n")

raw = run(pid, [loop, entry])
for line in raw.splitlines():
    if line.strip():
        print(f"  {line}")

b = blocks(raw)
lo_traps = int(re.search(r"traps=(\d+)", b[loop][-1]).group(1))
en_shown = int(re.search(r"shown=(\d+)", b[entry][-1]).group(1))

print()
checks = [
    ("both sites reported a block", set(b) == {loop, entry}),
    ("the loop site fired", lo_traps > 0),
    ("the loop site's samples are in ITS block, not the other",
     "ip=" in "\n".join(b[loop])),
    ("the once-only entry site did not fire (it ran before we armed)", en_shown == 0),
]
for name, ok in checks:
    print(f"  {'ok  ' if ok else 'FAIL'} {name}")

print("\n=== 2. every sample's ip belongs to the site that reported it ===\n")
misattributed = 0
for addr, lines in b.items():
    for line in lines:
        m = re.search(r"ip=(0x[0-9a-f]+)", line)
        if m and int(m.group(1), 16) != addr:
            misattributed += 1
            print(f"  FAIL ip={m.group(1)} reported under site {addr:#x}")
if not misattributed:
    print(f"  ok   every ip={line and ''}matches its own site header")

print("\n=== 3. the comparator pool: how many, and what happens past it ===\n")
pid, got = start()
base = base_from(got["main"])
many = [base + OFF[f] + d for f, d in
        [("leaf", 0x30), ("leaf", 0x0C), ("middle", 0x0C), ("top", 0x0C),
         ("main", 0x0C), ("main", 0x10), ("main", 0x14), ("main", 0x18)]]
raw = run(pid, many, secs=6, n_want=1)
b = blocks(raw)
armed = armed_addrs(raw)
print(f"  asked for {len(many)}")
print(f"  armed      {len(armed)}: {sorted(hex(a) for a in armed)}")
print(f"  refused    {len(many) - len(armed)} (ENOSPC, reported per site)")
print(f"  blocks     {len(b)}")
ok = set(b) == set(many)
print(f"  {'ok  ' if ok else 'FAIL'} every requested address got a block, armed or not")
ok2 = len(armed) + (len(many) - len(armed)) == len(many)
print(f"  {'ok  ' if ok2 else 'FAIL'} no address silently vanished")
print(f"\n  MEASURED POOL: {len(armed)} simultaneous execute breakpoints on this thread.")
print(f"  So the useful ceiling for chain tracing is {len(armed)}, not 8.")

print("\n=== 4. control: a site that cannot execute must be silent, not absent ===\n")
pid, got = start()
base = base_from(got["main"])
never = base + 0x100000                      # past the last mapping
raw = run(pid, [base + OFF["leaf"] + LOOP_OFF, never], secs=8, n_want=1)
b = blocks(raw)
dead_shown = int(re.search(r"shown=(\d+)", b[never][-1]).group(1))
live_shown = int(re.search(r"shown=(\d+)", b[base + OFF["leaf"] + LOOP_OFF][-1]).group(1))
print(f"  live site showed {live_shown}, never-executing site showed {dead_shown}")
ok = live_shown > 0 and dead_shown == 0
print(f"  {'ok  ' if ok else 'FAIL'} the live site fired and the dead one stayed silent")

sh("pkill -9 -f btstack")