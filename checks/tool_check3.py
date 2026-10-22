"""Part three: PtraceLeave, the .text-free write path, on the phone.

It is in its own file because it is the ONLY write path that works while the kfrida
module is unloaded, and because it has to be judged by the target's own comparison
rather than by anything the tool reports.

`ptrace_leave_check.py` already covers this mechanism end to end. What is added here is
that it runs through the hooker PACKAGE -- `hooker.PtraceLeave`, the class a caller would
actually import -- rather than through the onleave2 binary by hand, so the API is under
test and not just the mechanism underneath it.

THE CONTROL, unchanged and required: `landed()` must be True, which is the target
comparing its own return value against the sentinel, AND the target must still be alive
afterwards. A hook that lands and wedges the process is not a success, and nothing in the
tool reports that, so it is checked here.
"""
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
import hooker
from hooker import devexec

DEV = "R9YRB07CKZH"
SPIN = os.path.join(HERE, "bin", "pt_spin")
SENTINEL = 0xFEED0000CAFE

fails = []
npass = 0


def check(*args, **kw):
    """Accept BOTH the 3-arg and 4-arg forms.

    The shared devexec.probe_control() calls check(feature, label, ok, detail) -- four
    positional args -- while every check in this file was written as check(label, ok,
    detail) -- three. That mismatch raised TypeError the first time the control ran here,
    on the device, which is exactly the failure the control exists to prevent.

    So both shapes are accepted rather than nine call sites being rewritten: the control
    passes its feature through, and this driver's own calls keep the label they have
    always shown. A real arity error still raises, because anything outside these two
    shapes is a mistake rather than a variant.
    """
    global npass
    if len(args) == 4:
        feature, label, ok, detail = args
    elif len(args) == 3:
        feature, label, ok, detail = "PtraceLeave", args[0], args[1], args[2]
    elif len(args) == 2:
        feature, label, ok, detail = "PtraceLeave", args[0], args[1], ""
    else:
        raise TypeError(
            f"check() takes (label, ok, detail) or (feature, label, ok, detail); got "
            f"{len(args)} positional args")
    if ok:
        npass += 1
    else:
        fails.append(f"{feature}: {label}  {detail}")
    print(f"  {'ok  ' if ok else 'FAIL'} [{feature}] {label}"
          f"{('  ' + detail) if detail else ''}", flush=True)


def main():
    for b, r in (("pt_spin", "/data/local/tmp/pt_spin"),
                 ("onleave2", "/data/local/tmp/onleave2"),
                 ("pt_text", "/data/local/tmp/pt_text")):
        p = os.path.join(HERE, b)
        if os.path.exists(p):
            subprocess.run(["adb", "-s", DEV, "push", p, r],
                           capture_output=True, check=True)
            devexec.sh(f"chmod 755 {r}")
    devexec._kill_group()

    dev = hooker.Device(serial=DEV)
    print("=== PtraceLeave -- the .text-free write, through the package API ===",
          flush=True)

    # THE INSTRUMENT, PROVEN FIRST. For this driver the instrument is the tracer, and
    # its failure mode is quieter than perf's: a SEIZE that is refused, or a single-step
    # that cannot leave a blocked thread, produces NO REPORT AT ALL -- and "no report" is
    # exactly what a failed hook looks like from below. So the control is a perf probe on
    # the SAME tid and the SAME hot address the hook will walk to: if the target is not
    # running that code, the hook was never going to land and every check below would be
    # reading a void.
    #
    # PtraceLeave starts its own target, so this runs one here and stops it, rather than
    # reaching into a class this file does not have.
    devexec.sh("pkill -9 -f pt_spin")
    devexec.sh("rm -f /data/local/tmp/ptt.out")
    devexec.run("/data/local/tmp/pt_spin </dev/null > /data/local/tmp/ptt.out 2>&1 &")
    _pid = _entry = None
    for _ in range(25):
        _o = devexec.run("cat /data/local/tmp/ptt.out")
        for _l in _o.splitlines():
            if "VICTIM=" in _l:
                _pid = int(_l.split("PID=")[1].split()[0], 0)
                _entry = int(_l.split("VICTIM=")[1].split()[0], 0)
        if _pid:
            break
        time.sleep(1)
    if not _pid:
        print("  pt_spin never started; every check below would be void")
        return 1
    if not devexec.run_control(check, dev, _pid, _entry):
        print("\nABORT: the probe did not prove it reads hot and cold, so no result "
              "below would be evidence of anything.")
        devexec.sh("pkill -9 -f pt_spin")
        return 1
    devexec.sh("pkill -9 -f pt_spin")

    with hooker.PtraceLeave(device=dev, remote="/data/local/tmp/onleave2") as h:
        h.start_target(SPIN, "/data/local/tmp/pt_spin")
        print(f"  pid={h.pid} entry={h.entry:#x} base={h.base:#x}", flush=True)
        check("start_target() reads the target's own address", h.entry is not None)
        check("the walk bound was parsed from /proc maps",
              isinstance(h.hi, int) and h.hi > h.base, f"[{h.base:#x},{h.hi:#x})")

        before, _ = h.text_unchanged()
        print(f"  mapped r-xp BEFORE: {before}", flush=True)

        report = h.arm(return_value=SENTINEL, on_enter=SENTINEL)
        check("arm() returns the probe's report", bool(report), f"{len(report)} chars")
        check("the probe reached the RETURN POINT", "RETURN POINT" in report)
        check("the probe performed the onEnter write", "ON-ENTER" in report)
        check("the probe performed the onLeave write", "ON-LEAVE" in report)
        check("the probe exited clean", "[onleave] rc=0" in report,
              next((l for l in report.splitlines() if "rc=" in l), "")[:60])

        # THE CLAIM: the target's own comparison.
        tail = h._tail("/data/local/tmp/ptt.out")
        landed = "ONLEAVE_LANDED" in tail
        # Show the LANDED line specifically. pt_spin prints BOTH -- a MISSED while the
        # tracer was still walking in, then the LANDED once it caught a call -- and this
        # printed the first ONLEAVE it found, so a run where the hook worked showed
        #
        #     ok   the CALLER received the written return value  ONLEAVE_MISSED at call 65535
        #
        # which is a label and a detail contradicting each other, and reads as a broken
        # hook in the one line a reader looks at.
        detail = next((l.strip() for l in tail.splitlines() if "ONLEAVE_LANDED" in l),
                      "(the target reported no landing)")[:74]
        check("the CALLER received the written return value", landed, detail)

        after, _ = h.text_unchanged()
        print(f"  mapped r-xp AFTER:  {after}", flush=True)
        check("the .text read was a FULL read before",
              (before or "").startswith("bytes=4096/4096"), before or "(nothing)")
        check("the .text read was a FULL read after",
              (after or "").startswith("bytes=4096/4096"), after or "(nothing)")
        check("mapped .text is byte-identical -- nothing was written", before == after)

    # The target must have survived the hook -- checked INSIDE the context, because
    # __exit__ calls stop(), which kills pt_spin on purpose. The first version checked
    # after the with-block and reported "gone", which is the tool working as designed.
    # A hook that lands and wedges its target is not a success, and nothing in the tool
    # reports that, so it has to be asked here.
    with hooker.PtraceLeave(device=dev, remote="/data/local/tmp/onleave2") as h2:
        h2.start_target(SPIN, "/data/local/tmp/pt_spin")
        h2.arm(return_value=SENTINEL, on_enter=SENTINEL)
        time.sleep(1)
        alive = devexec.sh("pidof pt_spin").strip()
        check("the target is still alive after the hook", bool(alive),
              f"pid={alive or 'GONE -- the hook wedged it'}")
    devexec._kill_group()

    print(f"\n{'ALL PASS' if not fails else str(len(fails)) + ' FAILED'}")
    for f in fails:
        print("   ", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
