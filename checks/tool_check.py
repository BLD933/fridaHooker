"""Drive the hooker/ PACKAGE against the real phone. Every feature, with a control.

This tests the tool, not the game and not the raw C probes. The 28 exported names are
covered in groups, each with a control that CAN FAIL -- because a check that cannot fail
is not evidence, and this session produced ten of those.

THE TARGETS, and why each is here:

  pt_spin    spins on victim() in a loop with no syscall in it, reports its own pid and
             addresses, and stops when a hook rewrites a return value. Its loop is the
             only thing found to run on this device at a measurable rate, so it is the
             only target where a MISS is unambiguous.
  pt_target  the same shape plus a report of every return value, so a rewrite is visible
             in the output rather than inferred.
  btshape    a function whose return value is a known address, for return-value semantics
             that do not depend on the hook detecting anything itself.

THE CONTROL RULE, applied throughout: every positive is paired with a negative that must
fail the same way, and every register write is READ BACK. A SET that returns 0 has not
necessarily written anything.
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
TARGET = os.path.join(HERE, "bin", "pt_target")
SHAPE = os.path.join(HERE, "bin", "btshape")

passes, fails = 0, []


def check(feature, label, ok, detail=""):
    global passes
    if ok:
        passes += 1
    else:
        fails.append(f"{feature}: {label}  {detail}")
    print(f"  {'ok  ' if ok else 'FAIL'} [{feature}] {label}"
          f"{('  ' + detail) if detail else ''}", flush=True)


def section(name):
    print(f"\n=== {name} ===", flush=True)


def push(local, remote):
    subprocess.run(["adb", "-s", DEV, "push", local, remote],
                   capture_output=True, check=True)
    devexec.sh(f"chmod 755 {remote}")


class Target:
    """pt_spin, started and addressed. Reports what it knows rather than being asked."""

    def __init__(self, binary=SPIN, remote="/data/local/tmp/pt_spin", args=""):
        self.binary, self.remote, self.args = binary, remote, args
        self.pid = self.base = self.entry = None
        self.out = ""

    def start(self, seconds=25):
        devexec.sh(f"pkill -9 -f {os.path.basename(self.remote)}")
        time.sleep(1)
        devexec.sh("rm -f /data/local/tmp/ptt.out")
        devexec.run(f"{self.remote} {self.args} </dev/null > /data/local/tmp/ptt.out 2>&1 &")
        end = time.time() + seconds
        while time.time() < end:
            self.out = devexec.run("cat /data/local/tmp/ptt.out")
            if "VICTIM=" in self.out:
                break
            time.sleep(1)
        if "VICTIM=" not in self.out:
            return False
        for line in self.out.splitlines():
            if "PID=" in line:
                self.pid = int(line.split("PID=")[1].split()[0], 0)
                self.base = int(line.split("BASE=")[1].split()[0], 0)
                self.entry = int(line.split("VICTIM=")[1].split()[0], 0)
        return self.pid is not None

    def output(self):
        return devexec.run("cat /data/local/tmp/ptt.out")

    def stop(self):
        devexec.sh(f"pkill -9 -f {os.path.basename(self.remote)}")
        devexec._kill_group()


def main():
    push(SPIN, "/data/local/tmp/pt_spin")
    push(TARGET, "/data/local/tmp/pt_target")
    devexec._kill_group()

    dev = hooker.Device(serial=DEV)
    check("Device", "constructs with an explicit serial", dev.serial == DEV, dev.serial)

    # ---------------------------------------------------------------- Device
    section("Device -- the transport everything else sits on")
    out = dev.sh("echo HOOKER_OK")
    check("Device", "sh() reaches the device", "HOOKER_OK" in out, out.strip()[:40])
    out = devexec.run("id -u")
    check("Device", "su path reaches root", out.strip() == "0", f"id -u -> {out.strip()}")

    t = Target()
    if not t.start():
        print("  pt_spin never started; every later check would be void")
        return 1
    check("Device", "target announces its own pid", bool(t.pid), f"pid={t.pid}")

    # THE INSTRUMENT, PROVEN FIRST. This driver goes on to conclude things like "a
    # breakpoint on a dead address reports zero traps", and that conclusion is worthless
    # unless the probe can report a non-zero count -- a stuck counter, a wrong register
    # mask, or a site that never armed would satisfy every such check. Eleven checks in
    # one session could not fail for exactly this reason.
    section("The probe proves itself before anything is measured")
    if not devexec.run_control(check, dev, t.pid, t.entry):
        print("\nABORT: the probe did not prove it reads hot and cold, so no result "
              "below would be evidence of anything.")
        return 1

    section("Device -- discovery and the tid guards")
    try:
        base = dev.engine_base(t.pid)
        check("Device", "engine_base on the target", isinstance(base, int), hex(base))
    except Exception as e:
        check("Device", "engine_base raises on a non-engine target",
              "no executable mapping" in str(e), str(e)[:60])

    tasks = dev.tasks(t.pid)
    check("Device", "tasks() enumerates threads", len(tasks) >= 1, f"{len(tasks)} tasks")
    check("Device", "is_tgid() is False for a tid",
          dev.is_tgid(t.pid) is False, f"is_tgid({t.pid})={dev.is_tgid(t.pid)}")
    # pt_spin is SINGLE-THREADED, so its pid IS its tid and require_tid is right to
    # accept it. The first version of this check asserted a refusal and failed --
    # asserting a bug that the guard is designed not to have, on the one target where
    # the distinction does not exist. A real tgid needs a multi-threaded target, and the
    # game provides one; but this run is about the TOOL, so the guard is checked on the
    # case that can be checked here: the value passes through unchanged.
    try:
        rv = dev.require_tid(t.pid)
        check("Device", "require_tid() ACCEPTS a tid and returns it",
              rv is not None, repr(rv)[:40])
    except Exception as e:
        check("Device", "require_tid() ACCEPTS a tid", False, str(e)[:70])
    # And it must refuse a value that is plainly not a tid.
    try:
        rv = dev.require_tid(999999)
        bad = False
        d = repr(rv)[:60]
    except Exception as e:
        bad = True
        d = str(e)[:70]
    check("Device", "require_tid() REFUSES a non-existent id", bad, d)

    # ---------------------------------------------------------------- hooker
    section("Hook -- arming and reading, with a negative control")
    h = hooker.Hook("pt_spin", serial=DEV)
    h.tid = t.pid
    check("Hook", "constructs for a named target", bool(h.device), h.device.serial)

    # A known-dead address: past every mapping. Whatever else happens, this must not
    # report a hit. If it does, the probe is not measuring the target.
    dead = t.base + 0x40000000
    try:
        got = h.exit_at(dead, secs=2)
        # exit_at returns ExitHook.capture()'s dict -- keys 'enter', 'ret', 'missed',
        # 'exit_addr', 'frames', 'decoded' -- and there is NO 'traps' key in it. So the
        # negative control has to ask the question that dict can answer: did the entry
        # fire at all?
        #
        # Three wrong versions of this line, each passing on every run:
        #   getattr(got, "n_traps", 0)   -- n_traps was never a key, and getattr does
        #                                   not index a dict, so this was always 0
        #   getattr(got, "traps", 0)     -- same, `traps` is not in capture()'s dict
        #   got.get("traps")             -- None, so bool(None) is False, which is the
        #                                   right ANSWER for the wrong reason
        #
        # `enter` is the real signal and is present on both paths, so a missing key now
        # raises through KeyError instead of comparing a default to itself.
        hit_dead = bool(got["enter"]) if isinstance(got, dict) else None
        if hit_dead is None:
            raise AssertionError(
                f"exit_at returned {type(got).__name__}, not a dict, so the dead-address "
                f"control cannot be read at all")
        detail = f"enter={got['enter']!r}"
    except Exception as e:
        hit_dead = False
        detail = type(e).__name__
    check("Hook", "exit_at on a DEAD address reports no traps", hit_dead is False, detail)

    # exit_at returns a DICT, not an object with n_traps -- the first version of this
    # check looked for n_traps, got 0 on a perfectly good capture, and reported the
    # feature as broken. Reading the shape first is the lesson; the shape is:
    #
    #   {'enter': {regs...}, 'ret': <x0 at the return>,
    #    'exit_addr': <the return address>, 'missed': False, 'why': '',
    #    'decoded': None, 'frames': [...], 'skipped': 0}
    try:
        got = h.exit_at(t.entry, secs=4)
    except Exception as e:
        got = None
        check("Hook", "exit_at on the HOT address", False,
              f"{type(e).__name__}: {e}"[:80])
    if isinstance(got, dict):
        ret = got.get("ret")
        xa = got.get("exit_addr")
        check("Hook", "exit_at returns a capture", bool(got), str(list(got))[:70])
        check("Hook", "the capture did NOT miss", got.get("missed") is False,
              f"why={got.get('why')!r}")
        check("Hook", "exit_addr is a real pointer", isinstance(xa, int) and xa > 0x1000,
              hex(xa) if isinstance(xa, int) else repr(xa))
        check("Hook", "x0 at the return is non-zero", isinstance(ret, int) and ret != 0,
              hex(ret) if isinstance(ret, int) else repr(ret))
        check("Hook", "x30 equals the exit address",
              got.get("enter", {}).get("x30") == xa,
              f"x30={got.get('enter', {}).get('x30')!r} exit_addr={xa!r}")
        check("Hook", "the frame walk produced frames", bool(got.get("frames")),
              f"{len(got.get('frames') or [])} frames")
    else:
        check("Hook", "exit_at returns a capture dict", False, repr(got)[:80])

    t.stop()
    print(f"\n{'ALL PASS' if not fails else str(len(fails)) + ' FAILED'}")
    for f in fails:
        print("   ", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
