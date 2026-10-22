"""The .text-free onLeave, through the Python API, on the device.

    python3 ptrace_leave_check.py [serial]

What makes this a test rather than a demonstration: it asserts on the TARGET's own report
of what its caller received, and it hashes the tracee's mapped .text before and after.
Both of those have been got wrong in this project, and both wrongnesses looked like
success.

  - "did it land" answered by asking the probe. A probe grading itself is not evidence;
    `ONLEAVE_LANDED` is printed by the target comparing its return value against the
    sentinel, which is the caller's observation of what it got.
  - "was .text untouched" answered by hashing the FILE. Wrong object: a hook patches a
    running process. The first version of this read the mapped r-xp with
    `dd ... skip=$(printf '%d' 0x...)`, and `printf '%d' 0x62d0771a38` is not valid in
    toybox -- so dd never ran, md5sum hashed nothing, and two hashes of the empty string
    compared equal and printed TEXT UNCHANGED. `PtraceLeave.text_unchanged()` reports the
    byte count for exactly that reason, and this asserts on it.

Two runs, because a hook that lands once by accident is not a mechanism.
"""
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
from hooker import Device, PtraceLeave

TARGET = os.path.join(HERE, "bin", "pt_spin")
HOOK = os.path.join(HERE, "bin", "onleave2")

fails = 0


def check(label, ok, detail=""):
    global fails
    fails += 0 if ok else 1
    print(f"  {'ok  ' if ok else 'FAIL'} {label}{('  ' + detail) if detail else ''}")


def one_run(serial, n):
    print(f"=== run {n} ===")
    dev = Device(serial=serial)
    with PtraceLeave(device=dev, remote="/data/local/tmp/onleave2") as h:
        # Hash the mapped text BEFORE the hook. pt_text reports how many bytes it read,
        # so a short read is visible instead of being two empty hashes agreeing.
        h.start_target(TARGET, "/data/local/tmp/pt_spin")
        print(f"  pid={h.pid} entry={h.entry:#x} base={h.base:#x} hi={h.hi:#x}")
        before, _ = h.text_unchanged()
        print(f"  mapped r-xp BEFORE: {before}")

        report = h.arm(return_value=0xFEED0000CAFE, on_enter=0xFEED0000CAFE)

        check("the probe reported the return point", "RETURN POINT" in report)
        check("the probe reported the onEnter write", "ON-ENTER" in report)
        check("the probe reported the onLeave write", "ON-LEAVE" in report)
        check("the probe exited clean", "[onleave] rc=0" in report,
              next((l for l in report.splitlines() if "rc=" in l), ""))

        # THE CLAIM, by the target's own count. And the detail line must be the LANDED one
        # specifically, because the target prints BOTH and they can both be true:
        #
        #     ONLEAVE_MISSED at call 65535 (still spinning)     <- the tracer was too late
        #     ONLEAVE_LANDED at call 43504459: the CALLER received 0xfeed0000cafe
        #
        # An earlier version of this check showed the FIRST "ONLEAVE" line it found, so it
        # printed "ok ... the CALLER received the written return value  ONLEAVE_MISSED" --
        # a label and a detail that contradict each other, which is worse than either being
        # wrong alone. It now shows the LANDED line, and says when there is none.
        tail = h._tail("/data/local/tmp/ptt.out")
        detail = next((l.strip() for l in tail.splitlines()
                       if "ONLEAVE_LANDED" in l), "")
        landed = "ONLEAVE_LANDED" in tail
        if not landed:
            miss = next((l.strip() for l in tail.splitlines()
                         if "ONLEAVE_MISSED" in l), "(nothing)")
            detail = f"NO -- {miss}"
        check("the CALLER received the written return value", landed,
              detail or "(the target said neither)")

        after, _ = h.text_unchanged()
        print(f"  mapped r-xp AFTER:  {after}")
        check("the .text read was a FULL read before",
              (before or "").startswith("bytes=4096/4096"), before or "(nothing)")
        check("the .text read was a FULL read after",
              (after or "").startswith("bytes=4096/4096"), after or "(nothing)")
        check("mapped .text is byte-identical", before == after)


def main():
    serial = sys.argv[1] if len(sys.argv) > 1 else None
    runs = int(sys.argv[2]) if len(sys.argv) > 2 else 2
    for n in range(1, runs + 1):
        one_run(serial, n)
    print(f"\n{'all pass' if not fails else str(fails) + ' FAILED'}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
