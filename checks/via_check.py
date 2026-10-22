"""Chase the SECOND level of a via chain on the device, and check the bytes.

The device prints a chase's first level as

    "    +0x10 f64 136.000000"

-- offset, TYPE, value -- and its second level as

    "      +0x0 0x1234"

-- offset and the RAW BYTES, with NO type token, because the second level prints bytes
rather than a decoded number.  Those are two different shapes, and a parser that
demands a type token at both matches the first and drops the second.

So the whole @via= machinery -- the pointer-following the whole `chase_spec` support
exists for -- produced no usable field, and looked like it worked: the chase entry
was present, the base was retargeted, and the field list was simply empty.

Nothing else could catch this.  btshape's struct has no pointer field, and btgated's
`sink` is a plain `unsigned long` with nothing to point at, so no existing fixture can
reach the second level at all.  btvia has a struct with a pointer in it, which makes the
second level reachable and therefore testable.

The three checks here, all on the live device:

  1. the via level is read at all, and its bytes are hex;
  2. a DECIMAL value -- 200 -- is read as 200 and not as 512.  The device prints u32
     and u8 in decimal, and the offset always carries an "0x" prefix, so a parser that
     takes the value's base from the offset reads 200 as 512;
  3. a function that RETURNS ZERO reads as zero, and not as "the device reported no
     exit sample".  rdbt prints the return with "%#lx", which gives "0" and not
     "0x0" for a zero.

Read-only.
"""
import os
import re
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
from hooker import Hook, RegionMap
from hooker.watch import Chase, ChaseField

MASK = ["x0", "x1", "x8", "x19", "x29", "x30", "sp"]
FIFO = "/data/local/tmp/btg"

hook = Hook("com.miniclip.eightballpool", serial="R9YRB07CKZH")
sh = hook.device.sh

def nm_addr(binary, symbol):
    out = subprocess.run(["aarch64-linux-gnu-nm", binary],
                         capture_output=True, text=True).stdout
    return int(next(l.split()[0] for l in out.splitlines()
                    if l.split()[-1] == symbol), 16)

def loop_and_reg(binary, fn_name):
    """The loop head, the instruction that USES the struct register, and the register.

    Read out of objdump rather than guessed: an address that is real but unreached
    reports zero traps and reads as a broken decode.
    """
    out = subprocess.run(["aarch64-linux-gnu-objdump", "-d", binary],
                         capture_output=True, text=True).stdout
    body, inside = [], False
    for line in out.splitlines():
        if f"<{fn_name}>:" in line:
            inside = True
            continue
        if inside:
            m = re.match(r"\s*([0-9a-f]+):\s", line)
            if not m:
                if body:
                    break
                continue
            body.append((int(m.group(1), 16), line))
    head = None
    for addr, line in body:
        m = re.search(r"\sb\s+([0-9a-f]+)\s*<", line)
        if m and int(m.group(1), 16) < addr:
            head = int(m.group(1), 16)
    reg, arm_at = None, head
    for addr, line in body:
        if addr < head:
            continue
        # The load may be 32-bit ("ldr w9, [x8, #16]") or 64-bit ("ldr x9, [x8, #32]"),
        # depending on the field's type.  Matching only the 64-bit form found nothing
        # here and returned None -- which surfaced as a crash rather than as "the loop
        # was not understood".
        m = re.search(r"\bldr\s+[xw]\d+, \[(x\d+)(?:,|\])", line)
        if m:
            reg = m.group(1)
            arm_at = addr
            break
    if reg is None:
        raise SystemExit("the struct register was not understood in spin()")
    return head, arm_at, reg

def start(mode="spin"):
    sh("pkill -9 -f btvia")
    for _ in range(20):
        if not sh("pidof btvia").split():
            break
        time.sleep(0.5)
    sh(f"rm -f {FIFO}")
    sh(f"mkfifo {FIFO}")
    hook.device.deploy("btvia_arm64", "/data/local/tmp/btvia")
    sh(f"nohup /data/local/tmp/btvia {mode} </dev/null > /data/local/tmp/btv.out 2>&1 &")
    out = ""
    for _ in range(40):
        out = sh("cat /data/local/tmp/btv.out")
        if "GATE" in out:
            break
        time.sleep(0.5)
    p = sh("pidof btvia").split()
    if not p:
        raise SystemExit(f"btvia did not start:\n{out}")
    return p[0], out

def parse_offs(out):
    offs = {}
    for line in re.findall(r"OFFS\s+(.*)", out):
        for name, val in re.findall(r"outer\.(\w+)=(0x[0-9a-f]+|0)", line):
            offs[name] = val
    for line in re.findall(r"INOFFS\s+(.*)", out):
        for name, val in re.findall(r"inner\.(\w+)=(0x[0-9a-f]+|0)", line):
            offs["in_" + name] = val
    return offs

# =========================================================== 1 + 2: the via chain
pid, out = start("spin")
outer = int(re.search(r"VIA\s+(0x[0-9a-f]+)", out).group(1), 16)
inner = int(re.search(r"INNER\s+(0x[0-9a-f]+)", out).group(1), 16)
offs = parse_offs(out)
base = outer - nm_addr("btvia_arm64", "g_outer")
head, arm_off, reg = loop_and_reg("btvia_arm64", "spin")
arm_at = base + arm_off

print(f"pid={pid}  outer={outer:#x}  inner={inner:#x}  base={base:#x}")
print(f"  struct pointer is in {reg} at {arm_at:#x}")
print(f"  offsets as the program printed them: {offs}")
print(f"\nthe program says the outer struct holds: magic=0x56414942 tag=7 weight=200 "
      f"small=200 ratio=0.5")
print(f"and the inner struct holds: magic=0x4e4e4552 value=0x1234 weight=200\n")

VIA_OFF = int(offs["inner"], 16)      # where the POINTER lives in the outer struct
TAG = int(offs["tag"], 16)
WEIGHT = int(offs["weight"], 16)
SMALL = int(offs["small"], 16)
RATIO = int(offs["ratio"], 16)

# TWO SPECS, ONE ARMING.  rdbt takes up to eight chase specs, and they are read at the
# SAME trap -- so the same struct can be chased twice with different types, and the
# difference between the two is the measurement.
#
# Spec A declares the weight a u32, which is what it is: the first level prints it in
# DECIMAL (200), and the via level prints its four raw bytes (0xc8).
#
# Spec B declares the SAME offset a u8, which is what makes the WIDTH the
# discriminator.  The field is one byte (0xc8) and the three bytes after it in the
# struct are 0xaa 0xbb 0xcc -- so a via level that reads four bytes prints
# 0xccbbaac8, and one that reads one byte prints 0xc8.  rdbt's two levels used to
# disagree about this, and the output could not show it, because the levels print
# different shapes.
chase_a = Chase(reg, [ChaseField(0x00, "u32"),      # outer magic
                       ChaseField(VIA_OFF, "u64"),   # the pointer itself
                       ChaseField(TAG, "u32"),
                       ChaseField(WEIGHT, "u32"),     # 200, DECIMAL
                       ChaseField(SMALL, "u8"),       # 200, DECIMAL
                       ChaseField(RATIO, "f64")],
                via=VIA_OFF)
chase_b = Chase(reg, [ChaseField(0x00, "u32"),
                       ChaseField(WEIGHT, "u8"),      # the SAME offset, one byte wide
                       ChaseField(SMALL, "u8")],
                via=VIA_OFF)
print(f"chase spec A: {chase_a.spec()}")
print(f"chase spec B: {chase_b.spec()}")
print("  (B declares the weight a u8, so the via level's bytes are the discriminator)\n")

res = {}
def arm():
    res["r"] = hook.watcher.bt_trap(pid, arm_at, regs=MASK, secs=14, n_want=1,
                                    depth=8, chase=[chase_a, chase_b], n_chase=1)

t = threading.Thread(target=arm)
t.start()
time.sleep(6)
sh(f"sh -c 'echo go > {FIFO}'")
t.join(60)
sh("pkill -9 -f btvia")
sh(f"rm -f {FIFO}")

r = res["r"]
print(f"\ntraps={r.traps}  frames={len(r.frames)}  chase entries={len(r.chase)}")
if r.traps == 0:
    print("  no traps -- a control failure, not a chase failure")
    raise SystemExit(1)

print("\n--- the device's raw output, the chase lines only ---")
for line in r.raw.splitlines():
    s = line.strip()
    # The field lines start with "+", and the offset is printed with "%#llx" -- so a
    # field at offset 0 reads "+0", not "+0x0".  A filter that only matched "+0x"
    # dropped exactly that field, which is the one the validator checks.
    if s.startswith("chase") or s.startswith("via ") or re.match(r"\+[0-9a-f]", s):
        print(f"  {s}")

print("\n--- what the parser made of it ---")
for reg_, ptr, fields in r.chase:
    print(f"  {reg_} = {ptr:#x}")
    for off, typ, val, via in fields:
        if off is None:
            print(f"    refused: {val}")
            continue
        tag = "via " if via else "    "
        print(f"    {tag}+{off:#06x} {typ:4s} {val}")

checks = []
entries = r.chase
if len(entries) < 2:
    checks.append((f"both chase specs produced an entry ({len(entries)})", False))
else:
    _, base_read, fields = entries[0]
    checks.append((f"the base was retargeted to the inner struct "
                   f"({base_read:#x} vs {inner:#x})", base_read == inner))
    via_fields = [f for f in fields if f[3]]
    checks.append((f"the via-level fields SURVIVED the parse "
                   f"({len(via_fields)} of them)", len(via_fields) > 0))
    byoff = {f[0]: f[2] for f in via_fields}
    if via_fields:
        im = int(offs["in_magic"], 16)
        iv = int(offs["in_value"], 16)
        iw = int(offs["in_weight"], 16)
        checks.append((f"the inner magic read 0x4e4e4552 at +{im:#x} "
                       f"(got {byoff.get(im)!r})", byoff.get(im) == 0x4E4E4552))
        checks.append((f"the inner value read 0x1234 at +{iv:#x} "
                       f"(got {byoff.get(iv)!r})", byoff.get(iv) == 0x1234))
        # The via level prints the RAW BYTES in hex: 200 is 0xc8 there.
        checks.append((f"the inner weight read 200 at +{iw:#x}, from the raw bytes "
                       f"0xc8 (got {byoff.get(iw)!r})", byoff.get(iw) == 200))
    else:
        checks.append(("the via-level fields survived the parse", False))

    # The FIRST level's decimal values.  The device prints a u32 and a u8 in DECIMAL,
    # and the offset always carries an "0x" prefix -- so a parser that takes the
    # value's base from the offset reads 200 as 512.
    first = {f[0]: f[2] for f in fields if not f[3]}
    checks.append((f"the outer weight read 200 at +{WEIGHT:#x}, in DECIMAL not hex "
                   f"(got {first.get(WEIGHT)!r})", first.get(WEIGHT) == 200))
    checks.append((f"the outer small read 200 at +{SMALL:#x}, in DECIMAL not hex "
                   f"(got {first.get(SMALL)!r})", first.get(SMALL) == 200))

    # SPEC B: the same offset declared a u8, so the via level must read ONE byte.
    # The field is 0xc8 and the three bytes after it are 0xaa 0xbb 0xcc -- so a via
    # level that read four bytes would print 0xccbbaac8 (2248286152), not 200.
    _, base_b, fields_b = entries[1]
    via_b = {f[0]: f[2] for f in fields_b if f[3]}
    got_b = via_b.get(WEIGHT)
    checks.append((f"a u8 chased through a pointer reads ONE byte at +{WEIGHT:#x} "
                   f"(got {got_b!r}, and 0xccbbaac8 would be "
                   f"{0xccbbaac8})", got_b == 200))
    # And the first level, which always read one byte, agrees.
    first_b = {f[0]: f[2] for f in fields_b if not f[3]}
    checks.append((f"and the first level agrees on the same field "
                   f"(got {first_b.get(WEIGHT)!r})", first_b.get(WEIGHT) == 200))

print()
for name, ok in checks:
    print(f"  {'ok  ' if ok else 'FAIL'} {name}")

# =========================================================== 3: a zero return
print("\n=== a function that RETURNS ZERO ===\n")
pid2, out2 = start("exit")
# A SEPARATE PROCESS, SO A SEPARATE BASE.  The load address moves with ASLR on every
# launch, so the base computed for the first run is stale here -- and a stale address
# is a real address that nothing executes, which reports zero traps and reads as a
# broken probe rather than as wrong arithmetic.
outer2 = int(re.search(r"VIA\s+(0x[0-9a-f]+)", out2).group(1), 16)
base2 = outer2 - nm_addr("btvia_arm64", "g_outer")
zero_entry = base2 + nm_addr("btvia_arm64", "zero_ret")
print(f"pid={pid2}  base={base2:#x}  zero_ret at {zero_entry:#x}")

hook.tid = pid2
captured = {}
def cap():
    captured["r"] = hook.exit_at(zero_entry, regs=MASK, secs=16, depth=8, skip=1,
                                 regions=RegionMap.of(pid2, hook.device))

t = threading.Thread(target=cap)
t.start()
time.sleep(0.5)
sh(f"sh -c 'echo go > {FIFO}'")
t.join(45)
sh("pkill -9 -f btvia")
sh(f"rm -f {FIFO}")

e = captured["r"]
print(f"  enter     : {e['enter']}")
print(f"  exit_addr : {e['exit_addr']:#x}" if e["exit_addr"] else "  exit_addr : 0")
print(f"  ret       : {e['ret']!r}")
print(f"  missed    : {e['missed']}")
if e["why"]:
    print(f"  why       : {e['why'][:110]}")

if e["missed"]:
    checks.append(("the exit was captured", False))
elif e["ret"] is None:
    checks.append(("a ZERO return read as None -- the same as a miss", False))
else:
    checks.append((f"a ZERO return read as 0, not as a miss (got {e['ret']!r})",
                   e["ret"] == 0))
    checks.append((f"it is not reported as missed (missed={e['missed']})",
                   not e["missed"]))

print()
for name, ok in checks:
    print(f"  {'ok  ' if ok else 'FAIL'} {name}")

allok = all(ok for _, ok in checks)
print(f"\n  {'ok  ' if allok else 'FAIL'} the second level of a via chain is read, the "
      f"decimal values are decimal, and a zero return is a zero")
if not allok:
    raise SystemExit(1)
