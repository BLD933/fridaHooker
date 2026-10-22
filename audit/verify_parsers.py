#!/usr/bin/env python3
"""Prove the parsers read the device's REAL output, by running the device's REAL code.

    python3 audit/verify_parsers.py

WHY THIS EXISTS.  The parsers in `hooker/watch.py` were wrong four separate times, and
every one of the four was found by a test that fed the parser a HAND-WRITTEN string:

  * `+0xa8 u32 15` was read as 21, because the value's base was taken from the OFFSET's
    "0x" prefix instead of from the value.  Six of sixteen balls then reported the
    wrong index.
  * `+0x0 u64 0x1234` was read as 0, because the decimal alternative matched the leading
    "0" of "0x1234" and stopped there.
  * a field at offset +0 was dropped, because `%#llx` prints a zero offset as "0" and
    the pattern demanded an "0x" prefix.
  * a `via` chain raised TypeError, because the entry was a tuple and the via branch
    assigns into it.
  * every `via`-LEVEL field was dropped, because the device prints that level with NO
    type token -- "      +0x0 0x1234" -- and the one pattern required one.  The whole
    @via= machinery produced no usable field, and the check that was supposed to prove
    the via chain worked never exercised the shape the device actually prints.

A hand-written string is a GUESS about what the device prints.  It can encode the very
bug it is meant to catch, because the guess and the parser were written by the same mind
from the same source.  So this script does not hand-write anything: it takes the format
strings OUT OF `rdbt.c` and `rdmulti.c`, compiles them into a C program, RUNS it, and
feeds the resulting bytes to the parser.  The C compiler enforces the varargs types --
with -Werror=format, so a wrong literal type is a BUILD FAILURE, not a silent
misprint -- which means the output is exactly what the device produces, and the
expectation is the value that went IN rather than a re-typed copy of it.

The formats are located by a literal search for the surrounding source line, so a change
to `rdbt.c` is a change to the test rather than a silent divergence.  If a format cannot
be found, the script says so and fails; it does not fall back to a hard-coded copy.

AND IT PROVES IT HAS TEETH.  At the end, each original bug is RE-INTRODUCED into a copy
of the real source and the same check is required to FAIL on it.  A check that has never
failed proves nothing, and a mutant that is a hand-written stand-in would prove nothing
either -- so the mutants are the real file with one line changed.
"""
import importlib.util
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from hooker.watch import Watch          # noqa: E402

RDBT = os.path.join(ROOT, "src", "rdbt.c")
RDMULTI = os.path.join(ROOT, "src", "rdmulti.c")


# A device with no hardware behind it: every parser here is a STATIC method or a pure
# function of the output text, so the device is never touched.  Passing None would be a
# lie, though -- a missing device reads as "the tool is not installed" if it ever does
# get used, so it gets an object that says so.
class _NoDevice:
    def sh(self, *a, **kw):
        raise AssertionError("the parser verification must not touch a device")


W = Watch(_NoDevice())


# ---------------------------------------------------------------------------
# Pull the format strings out of the C sources.
# ---------------------------------------------------------------------------

def _source(path):
    if not os.path.exists(path):
        sys.exit("missing source: %s" % path)
    with open(path) as f:
        return f.read()


def _fmt(src, marker, group=1):
    """The printf format in the source line that contains `marker`.

    The format is taken from the SOURCE, not from this file, so the test cannot drift
    away from the device's actual output.
    """
    for line in src.splitlines():
        if marker not in line:
            continue
        # Two shapes: printf("fmt", ...) and fprintf(stderr, "fmt", ...).
        m = re.search(r'printf\(\s*"((?:[^"\\]|\\.)*)"', line)
        if not m:
            m = re.search(r'printf\(\s*[^,()]*,\s*"((?:[^"\\]|\\.)*)"', line)
        if not m:
            continue
        return m.group(group)
    sys.exit("could not find a printf format near %r" % marker)


def _fmt_multi(src, marker):
    """A printf format that spans more than one source line.

    The summary line in rdbt.c is wrapped, so it cannot be read with a single-line
    search.  The format is the concatenation of the adjacent string literals, which is
    what the C compiler sees anyway.
    """
    lines = src.splitlines()
    for i, line in enumerate(lines):
        if marker not in line:
            continue
        chunk = []
        j = i
        while j < len(lines) and len(chunk) < 8:
            m = re.search(r'"((?:[^"\\]|\\.)*)"', lines[j])
            if m:
                chunk.append(m.group(1))
            if ");" in lines[j]:
                break
            j += 1
        if chunk:
            return "".join(chunk)
    sys.exit("could not find a wrapped printf format near %r" % marker)


# ---------------------------------------------------------------------------
# Run the format for real.
# ---------------------------------------------------------------------------

def c_printf(fmt, *args):
    """Run `printf(fmt, args...)` and return the bytes it printed.

    The arguments are C literals with their REAL types, and the build uses
    -Werror=format, so the compiler rejects an argument whose type does not match the
    device's own format.  That is the point: a parser tested against a string assembled
    in Python is tested against a guess, and a guess about a varargs format is exactly
    where the four original bugs came from.
    """
    if args:
        call = 'printf("%s", %s)' % (fmt, ", ".join(args))
    else:
        # A format with no conversions -- "slot order: " -- has no argument to pass,
        # and the call must not grow one.
        call = 'printf("%s")' % fmt
    src = ('#include <stdio.h>\n'
           'int main(void){ %s; return 0; }\n' % call)
    fd, path = tempfile.mkstemp(prefix="vfy_", suffix=".c")
    os.close(fd)
    exe = path + ".bin"
    try:
        with open(path, "w") as f:
            f.write(src)
        subprocess.run(["gcc", "-w", "-Werror=format", "-o", exe, path], check=True)
        out = subprocess.run([exe], capture_output=True, text=True).stdout
    finally:
        for p in (path, exe):
            if os.path.exists(p):
                os.unlink(p)
    return out.rstrip("\n")


PASS, FAIL = [], []


def check(name, got, want):
    ok = got == want
    (PASS if ok else FAIL).append(name)
    print("  %s %-52s %r%s" % ("ok  " if ok else "FAIL", name, got,
                               "" if ok else "   want %r" % (want,)))
    return ok


# ---------------------------------------------------------------------------
# The assertions.  Each is a function of the PARSER, so the same one can be run
# against the real parser (must pass) and against a mutant (must fail).
# ---------------------------------------------------------------------------

FIELDS = [
    # (format, arg1, arg2, expected (offset, type), expected value)
    ("U32", "0xa8ULL", "15UL", (0xa8, "u32"), 15),
    ("U32", "0xa8ULL", "10UL", (0xa8, "u32"), 10),
    ("U32", "0xa8ULL", "16UL", (0xa8, "u32"), 16),
    ("U8", "0x48ULL", "200UL", (0x48, "u8"), 200),
    ("U8", "0x48ULL", "15UL", (0x48, "u8"), 15),
    ("U64", "0x0ULL", "0x1234UL", (0x0, "u64"), 0x1234),
    ("U64", "0x18ULL", "0UL", (0x18, "u64"), 0),
    ("F64", "0x10ULL", "136.0", (0x10, "f64"), 136.0),
    ("F64", "0x40ULL", "3.800475", (0x40, "f64"), 3.800475),
]


def assert_fields(parse_chase, fmts):
    """The field lines decode to the values that went in."""
    body = "\n".join(c_printf(fmts[kind], a1, a2) for kind, a1, a2, _, _ in FIELDS)
    got = []
    for reg, ptr, fs in parse_chase("  chase x1 = 0x7f1a2b3c40\n" + body):
        for off, typ, val, via in fs:
            got.append(((off, typ), val))
    if len(got) != len(FIELDS):
        return False, "read %d fields, expected %d: %r" % (len(got), len(FIELDS), got)
    for (gk, gv), f in zip(got, FIELDS):
        if gk != f[3] or gv != f[4]:
            return False, "%s: read %r, expected %r" % (f[3], (gk, gv), (f[3], f[4]))
    return True, ""


def assert_via(parse_chase, fmts):
    """A via chain retargets the base, is marked as a via, and its fields SURVIVE.

    THE VIA LEVEL HAS NO TYPE TOKEN.  rdbt prints the first level as

        "\\n    +%#llx <type> <value>"

    and the second level as

        "\\n      +%#llx %#lx"

    -- offset and the RAW BYTES, with no type at all.  A parser that demands a type
    token at both levels matches the first and drops the second, and the entry then
    looks like a chase that read nothing.  That is exactly what happened: the whole
    @via= machinery produced no usable field, and the verifier never noticed because
    it built the via level out of the FIRST level's format.
    """
    hdr = c_printf(fmts["CHASE"], "1", "0x7f1a2b3c40UL")
    via = c_printf(fmts["VIA"], "0x8U", "0x7f1a2b4d80UL")
    out = hdr + "\n" + via + "\n" + c_printf(fmts["VIA_FIELD"], "0x0ULL", "0x1234UL")
    e = parse_chase(out)
    if not e:
        return False, "no entry"
    if e[0][1] != 0x7f1a2b4d80:
        return False, "base not retargeted: %#x" % e[0][1]
    if not e[0][2]:
        return False, "the via field was DROPPED: %r" % (e[0][2],)
    if not e[0][2][0][3]:
        return False, "the via field is not marked as one"
    if e[0][2][0][2] != 0x1234:
        return False, "via value: %r" % (e[0][2][0][2],)
    # A ZERO via value.  "%#lx" prints zero as "0", NOT "0x0" -- the same trap as the
    # exit return and the field offset, and the one that made a via field at offset +0
    # unreadable.
    out = hdr + "\n" + via + "\n" + c_printf(fmts["VIA_FIELD"], "0x8ULL", "0UL")
    e = parse_chase(out)
    if not e or not e[0][2]:
        return False, "a zero via value was dropped: %r" % (e,)
    if e[0][2][0][0] != 0x8:
        return False, "the via offset read as %r" % (e[0][2][0][0],)
    if e[0][2][0][2] != 0:
        return False, "a zero via value read as %r" % (e[0][2][0][2],)
    return True, ""


def assert_widths(rdbt_src):
    """The two levels of a chase must READ A FIELD THE SAME WIDTH.

    They did not.  The first level said "(f64 || u64) ? 8 : (f32 || u32) ? 4 : 1" and
    the second said "(f64 || u64) ? 8 : 4", so a u8 was ONE byte at the first level and
    FOUR at the second -- and the value at the second level carried three bytes of
    whatever followed it in the struct.

    MEASURED ON THE DEVICE, old rdbt against new, on a field that is the single byte
    0xc8 with 0xaa 0xbb 0xcc after it:

        old:  +0x14 0xccbbaac8
        new:  +0x14 0xc8

    The output cannot show you that the widths differ -- the two levels print different
    shapes -- so the check is on the SOURCE: one width function, used by both levels.
    """
    # Every "int width = " must BE a call to chase_width.  An inline expression there
    # is the bug: the two levels each had their own, and they disagreed.
    inline = [m for m in re.findall(r"int width = ([^;]+);", rdbt_src)
              if not m.strip().startswith("chase_width(")]
    if inline:
        return False, ("rdbt.c has %d inline width expression(s): %s; the two levels "
                        "of a chase must share one"
                        % (len(inline), "; ".join(x.strip() for x in inline)))
    uses = len(re.findall(r"chase_width\(", rdbt_src))
    if uses != 3:      # the definition, plus one call per level
        return False, ("chase_width is used %d times; expected the definition and one "
                        "call per level" % uses)
    return True, ""


def assert_refusals(parse_chase, fmts):
    """A zero register and an unmapped pointer are REFUSALS, and say why."""
    zero = parse_chase(c_printf(fmts["CHASE_ZERO"], "2"))
    if not zero or zero[0][1] != 0 or not zero[0][2]:
        return False, "a zero register is not a refusal: %r" % (zero,)
    if zero[0][2][0][1] != "refused" or "zero" not in zero[0][2][0][2]:
        return False, "a zero register does not say why: %r" % (zero[0][2],)
    nm = parse_chase(c_printf(fmts["CHASE_NM"], "3", "0xdeadbeefUL"))
    if not nm or nm[0][1] != 0xdeadbeef or not nm[0][2]:
        return False, "an unmapped pointer is not a refusal: %r" % (nm,)
    if nm[0][2][0][1] != "refused" or "not mapped" not in nm[0][2][0][2]:
        return False, "an unmapped pointer does not say why: %r" % (nm[0][2],)
    return True, ""


def assert_exit_zero(parse_exit, fmts):
    """A function that RETURNED ZERO reads as zero, not as a miss."""
    r = parse_exit(c_printf(fmts["EXIT"], "0UL", "3", "0x7f1a2b3c40UL"))
    if r["ret"] != 0:
        return False, "a zero return read as %r" % (r["ret"],)
    if r["missed"]:
        return False, "a zero return read as a miss"
    if r["frame"] != 3 or r["addr"] != 0x7f1a2b3c40:
        return False, "frame/addr: %r" % (r,)
    return True, ""


def assert_exit_miss(parse_exit, fmts):
    """A MISS is a miss, and has no value."""
    r = parse_exit(c_printf(fmts["EXIT_MISS"], "0x7f1a2b3c40UL"))
    if not r["missed"] or r["ret"] is not None:
        return False, "a miss read as %r" % (r,)
    if "did not fire" not in r["why"]:
        return False, "a miss does not explain itself"
    r = parse_exit(c_printf(fmts["EXIT_NORET"], "0x1234UL", "4"))
    if r["ret"] is not None or "no return address" not in r["why"]:
        return False, "no-return-address read as %r" % (r,)
    return True, ""


# ---------------------------------------------------------------------------
# The negative controls: mutate the real source, and require the check to fail.
# ---------------------------------------------------------------------------

MUTANTS = [
    ("the value's base came from the offset, not the value",
     """                        val = int(raw, 10)                  # u8/u32 print in decimal""",
     """                        val = int(raw, 16)                  # MUTANT: hex, as the original bug was""",
     assert_fields),

    ("a hex value was read as its leading decimal zero",
     '''r"(0x[0-9a-f]+|-?[\\d.]+)", s)''',
     '''r"([0-9a-f]+|-?[\\d.]+)", s)''',
     assert_fields),

    ("a field at offset +0 was dropped",
     r'''            m = re.match(r"\+?(0[xX])?([0-9a-f]+)\s+(u8|u32|u64|f32|f64)\s+"''',
     r'''            m = re.match(r"\+?(0[xX])([0-9a-f]+)\s+(u8|u32|u64|f32|f64)\s+"''',
     assert_fields),

    ("a via chain raised TypeError",
     """                    cur = [m.group(1), int(m.group(2), 16), []]
                    entries.append(cur)
                    via = False
                    continue""",
     """                    cur = (m.group(1), int(m.group(2), 16), [])
                    entries.append(cur)
                    via = False
                    continue""",
     assert_via),

    ("an unmapped pointer parsed as an empty chase",
     '''                m = re.match(r"chase (x\\d+) = (0x[0-9a-f]+) -- (.+)$", s)''',
     '''                m = re.match(r"chase (x\\d+) = (0x[0-9a-f]+) -- NEVER$", s)''',
     assert_refusals),

    ("a zero return read as a miss",
     '''            m = re.search(r"x0=(0x[0-9a-fA-F]+|\\d+)", line)''',
     '''            m = re.search(r"x0=(0x[0-9a-fA-F]+)", line)''',
     assert_exit_zero),

    # THE VIA-LEVEL FIELD WAS DROPPED.  The device prints the second level of a chase
    # with NO type token -- "      +0x0 0x1234" -- so the one pattern that requires
    # a type matched the first level and not the second, and every via-level field
    # was silently dropped.  The chase entry then read as a chase that found nothing,
    # which is the exact shape of "the chase never ran".
    #
    # This mutant puts that back: the via branch is removed, so the via-level line
    # falls through to the first-level pattern, which does not match it.
    ("a via-level field was dropped",
     '''            if via:
                m = re.match(r"\\+?(0[xX])?([0-9a-f]+)\\s+(0x[0-9a-f]+|0)$", s)
                if m:
                    digits, raw = m.group(2), m.group(3)
                    try:
                        val = int(raw, 16) if raw[:2].lower() == "0x" else int(raw, 10)
                    except ValueError:
                        val = None
                    # The type is not on the wire, so it is not invented: the field is
                    # recorded as "raw", which says the value is the bytes and not a
                    # decoded number of any particular type.
                    cur[2].append((int(digits, 16), "raw", val, via))
                continue''',
     '''            if via:
                pass''',
     assert_via),
]


def _mutate_and_run(old, new, assertion, fmts):
    """Copy hooker/watch.py with one change, import it, run the assertion on it.

    The copy lives INSIDE the package so its relative imports (`from .device import
    Device`) still resolve -- the same module, with one line changed.
    """
    path = os.path.join(ROOT, "hooker", "_vfy_mutant.py")
    with open(os.path.join(ROOT, "hooker", "watch.py")) as f:
        src = f.read()
    if src.count(old) != 1:
        return None, "the anchor appears %d times, not once" % src.count(old)
    with open(path, "w") as f:
        f.write(src.replace(old, new))
    try:
        spec = importlib.util.spec_from_file_location("hooker._vfy_mutant", path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules["hooker._vfy_mutant"] = mod
        spec.loader.exec_module(mod)
        w = mod.Watch(_NoDevice())
        parse_chase = (w._parse_chase if assertion in
                       (assert_fields, assert_via, assert_refusals)
                       else w._parse_exit)
        try:
            return assertion(parse_chase, fmts)
        except Exception as e:
            return False, "%s: %s" % (type(e).__name__, e)
    finally:
        if os.path.exists(path):
            os.unlink(path)
        sys.modules.pop("hooker._vfy_mutant", None)


def negative_controls(fmts):
    """Re-introduce each original bug and require the check to catch it."""
    print()
    print("negative controls (each re-introduces one original bug)")
    ok = True
    for name, old, new, assertion in MUTANTS:
        good, detail = _mutate_and_run(old, new, assertion, fmts)
        if good is None:
            print("  FAIL %-52s could not build the mutant: %s" % (name, detail))
            FAIL.append("negative control: " + name)
            ok = False
            continue
        if good:
            print("  FAIL %-52s the check PASSED on the bug" % name)
            FAIL.append("negative control: " + name)
            ok = False
            continue
        print("  ok   %-52s caught: %s" % (name, detail[:44]))
        PASS.append("negative control: " + name)
    return ok


# The width check is on the C source, not the Python, so it gets its own mutant:
# the DEVICE-side bug, put back into the real rdbt.c.
WIDTH_MUTANTS = [
    ("the two levels read a field at different widths",
     "				int width = chase_width(c->f[i].type);\n"
     "				if (spent + width > MAXBYTES) break;",
     "				int width = (c->f[i].type == T_F64 ||\n"
     "					     c->f[i].type == T_U64) ? 8 : 4;\n"
     "				if (spent + width > MAXBYTES) break;"),
]


def c_negative_controls(rdbt_src):
    """Put the device-side width bug back into the real rdbt.c, and require the check
    to catch it."""
    print()
    print("negative controls (the device-side source, rdbt.c)")
    ok = True
    for name, old, new in WIDTH_MUTANTS:
        if rdbt_src.count(old) != 1:
            print("  FAIL %-52s could not build the mutant: the anchor appears %d "
                  "times, not once" % (name, rdbt_src.count(old)))
            FAIL.append("negative control: " + name)
            ok = False
            continue
        good, detail = assert_widths(rdbt_src.replace(old, new))
        if good:
            print("  FAIL %-52s the check PASSED on the bug" % name)
            FAIL.append("negative control: " + name)
            ok = False
            continue
        print("  ok   %-52s caught: %s" % (name, detail[:44]))
        PASS.append("negative control: " + name)
    return ok


def main():
    rdbt = _source(RDBT)
    rdmulti = _source(RDMULTI)

    # ---- the formats, taken from the device's own source ------------------
    fmts = {
        "U32": _fmt(rdbt, '+%#llx u32'),
        "U8": _fmt(rdbt, '+%#llx u8'),
        "U64": _fmt(rdbt, '+%#llx u64'),
        "F64": _fmt(rdbt, '+%#llx f64'),
        "CHASE": _fmt(rdbt, '"\\n  chase x%d = %#lx"'),
        "CHASE_ZERO": _fmt(rdbt, 'register is zero'),
        "CHASE_NM": _fmt(rdbt, 'not mapped, not followed'),
        "VIA": _fmt(rdbt, '"\\n    via +%#x -> %#lx"'),
        # The SECOND LEVEL of a chase.  It has no type token, and it is a different
        # shape from the first level -- which is the whole reason it needs its own
        # entry here.  The first level's format is "    +%#llx <type> <value>"; this
        # one is "      +%#llx %#lx" -- the RAW BYTES, always hex.
        "VIA_FIELD": _fmt(rdbt, '"\\n      +%#llx %#lx"'),
        "EXIT": _fmt(rdbt, '"\\n  exit: x0=%#lx'),
        "EXIT_MISS": _fmt(rdbt, 'armed at %#lx but did not fire'),
        "EXIT_NORET": _fmt(rdbt, 'no return address'),
        "TRAPS": _fmt_multi(rdbt, '"\\ntraps=%llu shown=%d'),
        "SITE": _fmt(rdmulti, '"site %#lx\\n"'),
        "NOT_ARMED": _fmt(rdmulti, 'NOT ARMED: perf_event_open'),
        "BANNER": _fmt(rdmulti, '"tid=%d addr=%#lx'),
    }

    print("formats read from the device's own source:")
    for n in sorted(fmts):
        print("   %-11s %r" % (n, fmts[n]))
    print()

    # ---- 1. the field lines -----------------------------------------------
    print("field lines")
    body = "\n".join(c_printf(fmts[f[0]], f[1], f[2]) for f in FIELDS)
    got = []
    for reg, ptr, fs in Watch._parse_chase("  chase x1 = 0x7f1a2b3c40\n" + body):
        for off, typ, val, via in fs:
            got.append(((off, typ), val))
    for (gk, gv), f in zip(got, FIELDS):
        check("field %s %s" % (f[3][1], hex(f[3][0])), gv, f[4])
    check("field count", len(got), len(FIELDS))

    # ---- 2. the chase header shapes ---------------------------------------
    print()
    print("chase header shapes")
    hdr = c_printf(fmts["CHASE"], "1", "0x7f1a2b3c40UL")
    e = Watch._parse_chase(hdr)
    check("chase header parses", (e[0][0], e[0][1]), ("x1", 0x7f1a2b3c40))
    check("chase header has no fields", e[0][2], [])

    zero = c_printf(fmts["CHASE_ZERO"], "2")
    e = Watch._parse_chase(zero)
    check("zero register is a refusal", (e[0][1], e[0][2][0][1]), (0, "refused"))
    check("zero register keeps its reason", "zero" in e[0][2][0][2], True)

    nm = c_printf(fmts["CHASE_NM"], "3", "0xdeadbeefUL")
    e = Watch._parse_chase(nm)
    check("unmapped pointer is a refusal", (e[0][1], e[0][2][0][1]),
          (0xdeadbeef, "refused"))
    check("unmapped pointer keeps its reason", "not mapped" in e[0][2][0][2], True)

    # ---- 3. the via chain (the TypeError) --------------------------------
    print()
    print("via chain")
    via = c_printf(fmts["VIA"], "0x8U", "0x7f1a2b4d80UL")
    out = hdr + "\n" + via + "\n" + c_printf(fmts["VIA_FIELD"], "0x0ULL", "0x1234UL")
    e = Watch._parse_chase(out)
    check("via retargets the base", e[0][1], 0x7f1a2b4d80)
    check("via field is marked via", e[0][2][0][3], True)
    check("via field value", e[0][2][0][2], 0x1234)
    check("via field survives the parse", len(e[0][2]), 1)

    # ---- 4. the exit line -------------------------------------------------
    print()
    print("exit line")
    for args, wret, wframe, waddr in (
            (["0UL", "3", "0x7f1a2b3c40UL"], 0, 3, 0x7f1a2b3c40),
            (["0x1234UL", "3", "0x7f1a2b3c40UL"], 0x1234, 3, 0x7f1a2b3c40),
            (["0xdeadbeefUL", "12", "0x402e00UL"], 0xdeadbeef, 12, 0x402e00)):
        line = c_printf(fmts["EXIT"], *args)
        r = Watch._parse_exit(line)
        check("exit ret", r["ret"], wret)
        check("exit frame", r["frame"], wframe)
        check("exit addr", r["addr"], waddr)
        check("exit is not a miss", r["missed"], False)

    miss = c_printf(fmts["EXIT_MISS"], "0x7f1a2b3c40UL")
    r = Watch._parse_exit(miss)
    check("a miss is a miss, not a zero", r["missed"], True)
    check("a miss has no ret", r["ret"], None)
    check("a miss explains itself", "did not fire" in r["why"], True)

    noret = c_printf(fmts["EXIT_NORET"], "0x1234UL", "4")
    r = Watch._parse_exit(noret)
    check("no return address has no ret", r["ret"], None)
    check("no return address explains itself", "no return address" in r["why"], True)

    # ---- 5. the multi-site shapes ----------------------------------------
    # The block layout is the device's own, from rdmulti.c's print loop:
    #   site <addr>                     the header
    #   tid=... addr=... ring=...       the banner
    #   slot order: x0 x1 ...           the slot order
    #     ip=... x0=... x1=...          the samples
    #   traps=<n> shown=<n> ...         the per-site totals
    # and for a site that never armed, just "  not armed" and no totals.
    print()
    print("multi-site blocks")
    site = c_printf(fmts["SITE"], "0x4000UL")
    check("site header", site.strip(), "site 0x4000")
    banner = c_printf(fmts["BANNER"], "1234", "0x4000UL", "0x1000UL", "0x3000UL",
                      "64ULL", "0x60003ULL")
    slots = "slot order: x0 x1 \n"
    sample = "  ip=0x4000 x0=0x7f1a2b3c40 x1=0x7f1a2b3c48 "
    traps7 = c_printf(fmts["TRAPS"], "7ULL", "1", "0ULL", "0ULL", "0ULL", "0ULL")

    # A refused site: the notice goes to STDERR, and adb interleaves it with stdout.
    refused = c_printf(fmts["NOT_ARMED"], "0x4000UL", '"No space left on device"')
    check("refusal names the site", "site 0x4000 NOT ARMED" in refused, True)
    out = site + "\n  not armed\n" + refused + "\n"
    res = W._parse_multi(out, "1234", [0x4000])
    check("a refused site is not armed", res[0x4000].armed, False)
    check("a refused site has no trap count", res[0x4000].traps, -1)

    # A truncated site: a header, a banner, a sample, and NO totals.  The count is
    # unknown, and 0 would read as "armed, and the code did not run".
    out = site + "\n" + banner + "\n" + slots + "\n" + sample + "\n"
    res = W._parse_multi(out, "1234", [0x4000])
    check("a truncated site has no trap count", res[0x4000].traps, -1)
    check("a truncated site is not armed", res[0x4000].armed, False)

    # A site that was never mentioned at all.
    res = W._parse_multi("nothing here\n", "1234", [0x4000])
    check("a missing site has no trap count", res[0x4000].traps, -1)
    check("a missing site is not armed", res[0x4000].armed, False)

    # A real site: header, banner, slots, sample, totals.
    out = site + "\n" + banner + "\n" + slots + "\n" + sample + "\n" + traps7 + "\n"
    res = W._parse_multi(out, "1234", [0x4000])
    check("a real site keeps its count", res[0x4000].traps, 7)
    check("a real site is armed", res[0x4000].armed, True)
    check("a real site keeps its sample", res[0x4000].ip, 0x4000)

    # Two sites in one run, one of them refused: the refusal must not become a
    # phantom block, so the result must have exactly the two requested addresses.
    site2 = c_printf(fmts["SITE"], "0x5000UL")
    out = site + "\n  not armed\n" + refused + "\n" + \
        site2 + "\n" + banner + "\n" + slots + "\n" + sample + "\n" + traps7 + "\n"
    res = W._parse_multi(out, "1234", [0x4000, 0x5000])
    check("two sites give two results", sorted(res), [0x4000, 0x5000])
    check("the refused site of the pair is unarmed", res[0x4000].armed, False)
    check("the real site of the pair keeps its count", res[0x5000].traps, 7)

    # ---- 6. the terminal summary, required -------------------------------
    print()
    print("terminal summary")
    out = sample + "\n" + c_printf(fmts["TRAPS"], "0ULL", "0", "0ULL", "0ULL",
                                   "0ULL", "0ULL")
    res = W._parse(out, "1234", 0x4000)
    check("a clean run with no hits reports 0, not a failure", res.traps, 0)
    check("a clean run is armed", res.armed, True)

    # ---- 7. the two levels read a field at the SAME WIDTH -----------------
    print()
    print("chase widths")
    good, detail = assert_widths(rdbt)
    check("the two levels of a chase share one width function", good, True)

    print()
    print("%d passed, %d failed" % (len(PASS), len(FAIL)))
    if FAIL:
        for f in FAIL:
            print("  FAILED: %s" % f)
        return 1

    if not negative_controls(fmts):
        print()
        print("the negative controls did not all fail, so the check proves nothing")
        return 1

    if not c_negative_controls(rdbt):
        print()
        print("the negative controls did not all fail, so the check proves nothing")
        return 1

    print()
    print("%d passed, %d failed" % (len(PASS), len(FAIL)))
    print("OK: the parsers read the device's own output, compiled from the device's "
          "own source -- and the check catches each of the eight original bugs when "
          "it is put back.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
