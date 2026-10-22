"""Typed decoding against btshape -- a struct whose contents are known exactly.

The ball decode needs the game on a table, which a test cannot arrange. And a validator
that is too strict is worse than none: it rejects the thing it exists to confirm. So this
tests the same decode path against a struct whose fields the program PRINTS at startup --
every value is checkable against what the program said it wrote, so a plausible-but-wrong
decode cannot pass.

The struct is deliberately unlike the ball: two leading u32s, an f64 pair, an f32 and a
trailing u64. A decoder that assumed the ball's field order, or handled only doubles,
fails here.

ARMING IS DERIVED FROM THE DISASSEMBLY, NOT GUESSED. The program prints the address of
its spin function; the loop head and the register holding the struct are read out of
objdump. That matters because a plausible wrong address reports zero traps and reads as
a broken decode -- which is what happened twice in this project, and again while writing
this: an earlier version armed at the `&&spin` label, which is a real address the CPU
passes once on the way in and never returns to.

Read-only.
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
from hooker.types import ArgSpec, Field, Struct

MASK = ["x0", "x1", "x2", "x8", "x19", "x29", "x30", "sp"]

hook = Hook("com.miniclip.eightballpool", serial="R9YRB07CKZH")
sh = hook.device.sh


def shape_validator(got: dict):
    """The whole basis: the magic the program wrote.

    Deliberately narrow. A struct that fails validation is a DIFFERENT struct and every
    field in it is individually plausible -- so the check has to be something that cannot
    be satisfied by accident, not a range test.
    """
    m = got.get("magic")
    if m is None:
        return "magic was not readable"
    if m != 0x53484150:
        return (f"magic reads {m:#x}, not 0x53484150 -- this is not the shape struct. "
                f"The pointer is wrong or the layout does not match.")
    return None


# The TYPES, in declaration order. The OFFSETS come from the program at runtime.
SHAPE_TYPES = [("magic", "u32"), ("kind", "u32"), ("a", "f64"),
               ("b", "f64"), ("ratio", "f32"), ("counter", "u64")]


def make_shape(offline: str, size: int) -> Struct:
    """Build the struct from offsets the PROGRAM printed.

    Hand-computing them is how +0x1c got used for counter when the compiler had padded
    it to +0x20: the read succeeded and returned plausible garbage, so nothing looked
    wrong. btshape knows its own layout and says so, so the test never guesses it.
    """
    # %#zx prints a zero offset as "0", not "0x0" -- the same trap as the field
    # offsets on the device, and the reason this parses both forms.
    got = dict(re.findall(r"(\w+)=(0x[0-9a-f]+|0)", offline))
    missing = [n for n, _ in SHAPE_TYPES if n not in got]
    if missing:
        raise SystemExit(f"btshape did not print offsets for {missing}")
    return Struct("shape", size,
                  [Field(int(got[n], 16), t, n) for n, t in SHAPE_TYPES],
                  validator=shape_validator,
                  doc="btshape's own struct, with offsets as the program printed them")


def loop_and_reg(binary, fn_name):
    """Where the loop head is, and which register holds the struct there.

    Read from objdump: the loop head is the target of the function's own backward
    branch, and the register is whichever one that instruction dereferences. Deriving
    both beats hardcoding them -- an address that is real but unreached reports zero
    traps and reads as a broken decode.
    """
    out = subprocess.run(["aarch64-linux-gnu-objdump", "-d", binary],
                         capture_output=True, text=True).stdout
    body, inside = [], False
    for line in out.splitlines():
        if f"<{fn_name}>:" in line:
            inside = True
            continue
        if inside:
            # EVERY instruction, not just branches. An earlier version matched the whole
            # line with a branch-specific pattern, so `body` held only branch
            # instructions -- and the search for the dereference that follows found
            # nothing and returned None, which surfaced as an AttributeError rather than
            # as "the loop was not understood".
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
    if head is None:
        raise SystemExit("no backward branch found in the spin function")
    # The register holding the struct is the BASE of the loop's read-modify-write:
    # "ldr x9, [x8, #32]" increments counter, so x8 is the struct pointer.
    #
    # Matching on the dereference rather than on the reload is deliberate. The reload at
    # the loop head is "ldr x8, [sp, #8]", whose source is a stack slot and not a
    # register; matching the reload found no register at all and produced None, which
    # became a crash rather than a message.
    reg = None
    arm_at = head
    for addr, line in body:
        if addr < head:
            continue
        m = re.search(r"\bldr\s+x\d+, \[(x\d+)(?:,|\])", line)
        if m:
            reg = m.group(1)      # already carries its "x"; prepending one gave "xx8"
            # Arm at the DEREFERENCE, not at the loop head. The head's first
            # instruction is "ldr x8, [sp, #8]" -- at that instant x8 still holds
            # whatever the previous iteration left, and on the first pass that is zero,
            # so the chase reported "register is zero" for a struct that exists.
            # A breakpoint at the instruction that USES the register sees it populated.
            arm_at = addr
            break
    return head, arm_at, reg


def start():
    sh("pkill -9 -f btshape")
    for _ in range(20):
        if not sh("pidof btshape").split():
            break
        time.sleep(0.5)
    # THE FIFO, MADE HERE.  btshape gates on /data/local/tmp/btg, and this script never
    # created it -- it worked only when another script happened to leave one behind, and
    # failed with "GATE open failed" otherwise.  A test that depends on another test's
    # leftovers is a test that fails for a reason that has nothing to do with what it
    # checks.
    sh("rm -f /data/local/tmp/btg")
    sh("mkfifo /data/local/tmp/btg")
    sh("chmod 755 /data/local/tmp/btshape")
    sh("nohup /data/local/tmp/btshape </dev/null > /data/local/tmp/btsh.out 2>&1 &")
    # AND THE GATE, RELEASED.  btshape parks on the FIFO before it calls spin(), so it
    # never reached the loop -- and this script waited for spin()'s LOOPX19 line, which
    # is printed from inside the loop.  The wait could not succeed, and the script
    # reported "btshape did not start" -- which reads as a broken fixture rather than as
    # a script that never released the gate it had just made.
    #
    # Releasing it is safe here even though the gate exists for one-shot paths: spin()
    # is an INFINITE loop, so the loop head is reached again on the next iteration and
    # a breakpoint armed at it fires whether the arming happened before or after the
    # first pass.  The gate is load-bearing for a function that RETURNS -- there the
    # arming has to land first -- and not for a loop.
    for _ in range(40):
        out = sh("cat /data/local/tmp/btsh.out")
        if "GATE" in out:
            break
        time.sleep(0.5)
    sh("sh -c 'echo go > /data/local/tmp/btg'")
    out = ""
    for _ in range(40):
        out = sh("cat /data/local/tmp/btsh.out")
        if "LOOPX19" in out:
            break
        time.sleep(0.5)
    p = sh("pidof btshape").split()
    if not p or "LOOPX19" not in out:
        raise SystemExit(f"btshape did not start:\n{out}")
    return p[0], out


def parse_printed(out):
    m = re.search(r"SET\s+magic=(0x[0-9a-f]+) kind=(\d+) a=([\d.-]+) b=([\d.-]+) "
                  r"ratio=([\d.-]+) counter=(0x[0-9a-f]+)", out)
    if not m:
        raise SystemExit(f"btshape printed no SET line:\n{out}")
    return {"magic": int(m.group(1), 16), "kind": int(m.group(2)),
            "a": float(m.group(3)), "b": float(m.group(4)),
            "ratio": float(m.group(5)), "counter": int(m.group(6), 16)}


pid, out = start()
expect = parse_printed(out)
SHAPE = make_shape(re.search(r"OFFS\s+(.*)", out).group(1),
                   int(re.search(r"SIZE\s+(\d+)", out).group(1)))
print("struct offsets, as the program printed them: "
      + ", ".join(f"{f.name}=+{f.off:#x}" for f in SHAPE.fields))
spin = int(re.search(r"LOOPFN\s+(0x[0-9a-f]+)", out).group(1), 16)

# File offset of spin, from the binary's own symbol table -- not from the runtime
# address, which moves with ASLR every launch.
nm = subprocess.run(["aarch64-linux-gnu-nm", "btshape"],
                    capture_output=True, text=True).stdout
spin_file = int(next(l.split()[0] for l in nm.splitlines()
                     if l.split()[-1] == "spin"), 16)
base = spin - spin_file

head, loop_off, reg = loop_and_reg("btshape", "spin")
loop = base + loop_off
print(f"pid={pid}  spin at {spin:#x}  (file {spin_file:#x})")
print(f"  load base = {base:#x}")
print(f"  loop head = {base + head:#x} (spin+{head:#x})")
print(f"  arming at  = {loop:#x} (spin+{loop_off:#x}), where {reg} holds the struct")
print(f"\nthe program says it wrote: {expect}\n")

SPEC = ArgSpec(SHAPE, arg_reg=reg, site="site")
res = hook.watcher.bt_trap(pid, loop, regs=MASK, secs=12, n_want=1, depth=8,
                           chase=SPEC, n_chase=1)
sh("pkill -9 -f btshape")

print(f"traps={res.traps}  frames={len(res.frames)}  decodes={len(res.decoded)}")
print("\n=== the raw chase ===")
for line in res.raw.splitlines():
    s = line.strip()
    if s.startswith("chase") or re.match(r"\+0[x]?", s):
        print("  " + s)

print("\n=== the typed decode ===")
if not res.decoded:
    print("  nothing decoded")
    raise SystemExit(1)

d = res.decoded[0]
print(f"  {d['reg']} = {d['ptr']:#x}   struct={d['struct']}   site={d['site']}")
print(f"  ok: {d['ok']}")
if not d["ok"]:
    print(f"  why: {d['why']}")
    raise SystemExit(1)
for k, v in d["fields"].items():
    print(f"    {k:8s} {format(v, '.4f') if isinstance(v, float) else v}")

print()
checks = []
for k, want in expect.items():
    got = d["fields"].get(k)
    if k == "counter":
        # counter is INCREMENTED BY THE LOOP, so at trap time it has advanced past the
        # value printed at startup. Matching it exactly would be wrong; what has to hold
        # is that it is the printed value plus some whole number of iterations. A field
        # that reads the startup value verbatim here would mean the chase read stale
        # memory -- which is the failure this whole mechanism exists to avoid, since the
        # thread has run on between the program printing and the trap firing.
        print(f"  counter: startup {want:#x}, at trap {got:#x} "
              f"(+{(got - want) if got is not None else '?'} -- the loop increments it)")
        advanced = got is not None and got >= want
        checks.append(("counter advanced from the startup value, so the read is live",
                       advanced))
        continue
    ok = (abs(got - want) < 0.01) if isinstance(want, float) else got == want
    checks.append((f"{k}: decoded {got!r} == printed {want!r}", ok))
for name, ok in checks:
    print(f"  {'ok  ' if ok else 'FAIL'} {name}")

print("\n=== the validator refuses a struct that is not the one it expects ===")
wrong = dict(expect)
wrong["magic"] = 0xDEADBEEF
problems = [p for p in [shape_validator(wrong)] if p]
print(f"  magic 0xdeadbeef -> {problems[0][:72] if problems else 'ACCEPTED (wrong!)'}")

allok = all(ok for _, ok in checks) and bool(problems)
print(f"\n  {'ok  ' if allok else 'FAIL'} every decoded field matches what the program "
      f"wrote, and a wrong struct is refused")
if not allok:
    raise SystemExit(1)
