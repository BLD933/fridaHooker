"""Does the engine maintain a frame chain at all?

The x29 backtrace walk needs x29 to be a real frame pointer: [x29] = caller's fp,
[x29+8] = return address. That requires each function to emit

    stp x29, x30, [sp, #-N]!

If the engine is built -fomit-frame-pointer (or obfuscated, or JIT-adjacent), x29 is an
ordinary general-purpose register and [x29] is whatever it happened to hold -- which is
how a walk returns a thread name buffer as a "return address".

So: count the prologue over the whole image. A number settles it; one disassembly that
happened to look wrong does not.

TWO INPUT SHAPES, because getting this wrong produces a confident zero.

  - A real ELF: objdump -d works.
  - A RAW MEMORY DUMP: no sections, so objdump -d exits non-zero having printed NOTHING.
    Scanning empty output then reports "0 frame pointers", which reads as a finding
    about the binary when it is really a finding about the parser. This exact mistake
    produced "the engine has no frame pointers" for a 67 MB file it never read.

So: a refusal when the input yields no instructions, and -b binary for dumps.

usage: fp_scan.py <file> [--base 0x...] [--raw]
"""
import subprocess
import sys

BIN = sys.argv[1] if len(sys.argv) > 1 else \
    "/home/bld/.claude/jobs/3d85e4cf/tmp/eng_ghidra.bin"
BASE = 0x7885273000
RAW = "--raw" in sys.argv
if "--base" in sys.argv:
    BASE = int(sys.argv[sys.argv.index("--base") + 1], 0)

cmd = ["aarch64-linux-gnu-objdump", "-D"]
if RAW:
    cmd += ["-b", "binary", "-m", "aarch64", f"--adjust-vma={BASE:#x}"]
else:
    cmd += ["-d"]

out = subprocess.run(cmd + [BIN], capture_output=True, text=True)

if not out.stdout.strip():
    print(f"binary: {BIN}\n")
    print(f"  objdump parsed NOTHING out of this file:")
    print(f"    {out.stderr.strip() or '(no stderr)'}\n")
    print("  Refusing to conclude anything from empty input. If this is a raw memory")
    print("  dump, re-run with --raw --base 0x<load address>.")
    raise SystemExit(1)

fp_prologue = 0        # stp x29, x30, [sp, #-N]!  -- frame pointer maintained
lr_stores = 0          # any store of x30/lr         -- LR saved somewhere at all
sp_lr = 0              # that store into the stack, not into a callee-saved register
insts = 0

for ln in out.stdout.splitlines():
    # objdump lines are TAB separated with a variable field count:
    #     "    18f8:\ta9bf7bfd \tstp\tx29, x30, [sp, #-16]!"
    #     "    17fc:\td280001d \tmov\tx29, #0x0\t// #0"
    # Field 2 is the mnemonic, field 3 the operands, and an OPTIONAL fourth holds the
    # immediate in decimal. So startswith() on the line is wrong (it begins with hex
    # bytes) and rsplit() on the last field is wrong (it lands on that comment). Field 2
    # is the one index that is stable.
    parts = ln.split("\t")
    if len(parts) < 4:
        continue
    mnem, ops = parts[2].strip(), parts[3].strip()
    if mnem in ("stp", "str"):
        insts += 1

    if mnem in ("stp", "str") and ("x30" in ops or "lr" in ops):
        lr_stores += 1
        if "[sp" in ops:
            sp_lr += 1

    if (mnem == "stp" and "x29" in ops and "x30" in ops
            and "[sp, #-" in ops and ops.rstrip().endswith("!")):
        fp_prologue += 1

print(f"binary: {BIN}")
if RAW:
    print(f"  (raw dump, base {BASE:#x})\n")
print(f"  store instructions examined:                  {insts}")
print(f"  stp x29, x30, [sp, #-N]!  (frame pointer):  {fp_prologue}")
print(f"  any store of x30/lr:                        {lr_stores}")
print(f"  ...of those, into the stack:                 {sp_lr}")

if fp_prologue == 0:
    print("\n  VERDICT: no frame-pointer prologue in this image.")
    print("  x29 is not a frame pointer, so [x29]/[x29+8] cannot yield a call")
    print("  chain -- there is no chain to walk. Property of the binary, not")
    print("  of the tool.")
    if sp_lr:
        print(f"\n  But there ARE {sp_lr} LR saves to the stack, so a walk is not")
        print("  hopeless: it would have to SCAN for saved LR values rather than")
        print("  follow a chain. Different, far more error-prone tool -- and it")
        print("  cannot tell you the ORDER the frames were entered in.")
else:
    print(f"\n  VERDICT: {fp_prologue} frame-pointer prologues exist.")
    print("  Walking x29 is legitimate; confirm the probe hit one of them.")