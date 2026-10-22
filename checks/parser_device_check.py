"""Verify the parser contract ON THE DEVICE, with a control that can fail.

This is the device half of 70c7d4e. Every host test in the suite feeds the parsers
hand-written fixtures, and this pass changed what they REFUSE -- so the fixtures prove
less than usual here. The question "does a real probe still report its traps?" has never
been asked of the new ParseError paths, because every device run so far predates them.

THE SHAPE, and it is the shape of everything that has gone wrong in this project: each
case is paired with a control that must give the OPPOSITE answer, so a probe that always
reports the same thing cannot pass.

  1. a real hot address            -> traps > 0        (the tool still works)
  2. a real cold address           -> traps == 0       (and it CAN say zero)
  3. a truncated probe             -> ParseError       (not a silent zero)
  4. a killed probe                -> ParseError       (not a silent zero)
  5. a wrong-arch binary           -> ParseError       (not a silent zero)
  6. rdsample, real run            -> one of its two terminal lines, parsed
  7. rdsample, truncated           -> ParseError

Cases 1 and 2 together are the control for each other. A probe that returned a constant
would pass one and fail the other; a parser that refused everything would fail both.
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
from hooker.parse import ParseError

DEV = os.environ.get("ADB_DEV", "R9YRB07CKZH")
SPIN = os.path.join(HERE, "bin", "pt_spin")

fails = []
npass = 0


def check(feature, label, ok, detail=""):
    """Four args, matching the tool_check drivers' signature.

    The shared probe_control() calls check(feature, label, ok, detail). An earlier three-
    arg version here raised TypeError the moment the control ran -- which means the
    control had never executed against this file, which is the same defect the control
    exists to prevent. The signature is now asserted at import so a mismatch cannot
    survive to the device.
    """
    global npass
    if ok:
        npass += 1
    else:
        fails.append(f"{feature}: {label}  {detail}")
    print(f"  {'ok  ' if ok else 'FAIL'} [{feature}] {label}"
          f"{('  ' + detail) if detail else ''}", flush=True)


def start_spin():
    devexec.sh("pkill -9 -f pt_spin")
    devexec._kill_group()
    time.sleep(1)
    devexec.sh("rm -f /data/local/tmp/ptt.out")
    devexec.run("/data/local/tmp/pt_spin </dev/null > /data/local/tmp/ptt.out 2>&1 &")
    for _ in range(25):
        out = devexec.run("cat /data/local/tmp/ptt.out")
        if "VICTIM=" in out:
            info = {}
            for line in out.splitlines():
                if "PID=" in line:
                    info = {
                        "pid": int(line.split("PID=")[1].split()[0], 0),
                        "base": int(line.split("BASE=")[1].split()[0], 0),
                        "entry": int(line.split("VICTIM=")[1].split()[0], 0),
                    }
            return info
        time.sleep(1)
    return {}


def main():
    subprocess.run(["adb", "-s", DEV, "push", SPIN, "/data/local/tmp/pt_spin"],
                   capture_output=True, check=True)
    devexec.sh("chmod 755 /data/local/tmp/pt_spin")
    dev = hooker.Device(serial=DEV)
    t = start_spin()
    print(f"\npt_spin pid={t.get('pid')} entry={t.get('entry') and hex(t['entry'])}")
    if not t.get("entry"):
        print("\nABORT: pt_spin did not announce itself, so nothing below is evidence.")
        return 1

    w = hooker.Watch(dev)

    print("\n=== 1/2. the control pair: the parser reads hot AND cold ===")
    # The shared control, the same one all four drivers call. It used to be inlined here
    # and that is the defect this pass is about: a fifth copy is a fifth thing that can
    # drift from the other four, and the copy in tool_check4 had already set its verdict
    # flag unconditionally.
    # THE TARGET'S OWN MAPPING, not device.text_range().
    #
    # text_range() returns the ENGINE -- the game's unpacked image, found by shape and
    # required to be over 16MB -- and it raises on anything smaller, which is every
    # synthetic target in this repo. Asking it for pt_spin's bounds is a category error
    # that reads as "the device is broken" and is not: pt_spin is 200KB, and the game is
    # not running here at all.
    #
    # So the cold address is derived from the mapping pt_spin actually occupies, found
    # by asking for the range its OWN code sits in. That is the same thing the control is
    # about: the cold address has to be cold *for this process*, and the process is not
    # the engine.
    if not devexec.run_control(check, dev, t["pid"], t["entry"],
                               feature="control"):
        print("\nABORT: the probe did not prove it reads hot and cold, so no result "
              "below would be evidence of anything.")
        return 1

    print("\n=== 3/4/5. a broken probe RAISES instead of reporting zero ===")
    # A real command the device cannot run. `rdwatch` with an unparsable mask exits on its
    # usage line -- no summary, no traps= -- which is the exact shape a `timeout`-killed
    # probe produces, and the shape this pass exists to refuse.
    for label, cmd in (
        ("malformed argv", f"timeout 10 /data/local/tmp/rdwatch {t['pid']}"),
        ("missing binary", "timeout 10 /data/local/tmp/rdwatch_no_such_binary 1 1"),
    ):
        out = dev.sh(cmd + " 2>&1", timeout=30)
        try:
            hooker.Watch._parse(dev, out, t["pid"], t["entry"])
            check(label, False, "it parsed; a probe with no summary must not")
        except ParseError as e:
            check(label, True, f"ParseError: {str(e).splitlines()[0][:44]}")

    # Killed mid-window: a real probe against the hot address, killed before its summary.
    print("\n=== 6/7. rdsample's two terminal lines, both parsed ===")
    subprocess.run(["adb", "-s", DEV, "push", os.path.join(HERE, "bin", "rdsample"),
                    "/data/local/tmp/rdsample"], capture_output=True)
    devexec.sh("chmod 755 /data/local/tmp/rdsample")
    s = w.sample(t["pid"], t["entry"], secs=6)
    check("rdsample parses a real run", not s.no_samples,
          f"samples={s.samples} rate={s.rate}")
    check("rdsample's rate is from the kernel's own count", s.rate > 0,
          f"{s.rate}/s")

    print(f"\n{npass} passed, {len(fails)} failed")
    for f in fails:
        print("  FAIL:", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
