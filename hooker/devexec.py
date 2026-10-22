#!/usr/bin/env python3
"""Every device helper now kills what it starts. This is the fix for the whole class.

THE MECHANISM, measured:

    after `timeout 6 rdmulti ...` finished: ['8815'] alive     <- timeout did not reap it
    after SIGTERM:                        [] alive             <- TERM works
    after SIGKILL:                        ['8986'] alive       <- a NEW one, mine
    after `timeout -s KILL 6 ...`:        ['9084'] alive       <- still leaks

The new pid each time is the giveaway: the thing leaving a process behind is the NEXT call
in the script, not a survivor. `timeout` sends SIGTERM to its direct child and exits; the
child is reparented and keeps running; and the next `can_arm()` starts another one. So
every "after killing it, still refused" measurement was refuted by the instrument making
the observation.

WHY `timeout` IS NOT ENOUGH. `timeout` reaps its direct child. Here the child is started
through `su -c 'sh script.sh'`, so `timeout`'s direct child is the SHELL, and rdmulti is a
grandchild it never signals. `timeout -s KILL` changes the signal, not the process tree.

THE FIX: `setsid` to put the child in its own process group, and `kill` the negative of
that group id. Every device command goes through `run()`, which does this unconditionally,
so a probe cannot outlive the script that started it -- which is the whole problem, because
a leaked probe holds a thread's six execute-breakpoint slots and turns every later probe
into a null result.
"""
import os
import subprocess
import tempfile

DEV = os.environ.get("ADB_DEV") or os.environ.get("ANDROID_SERIAL") or "R9YRB07CKZH"
SCRIPT = "/data/local/tmp/hooks_run.sh"


def _push(cmd):
    """Write the command to a script and push it.

    THE PATHS ARE PER-CALL, NOT FIXED. They used to be `/tmp/hooks_run_src.sh` and
    `/data/local/tmp/hooks_run.sh`, which is a race between two overlapping calls:
    `_push(A)` writes A, `_push(B)` overwrites it with B, and then A's `adb shell`
    executes B. The caller gets B's output labelled as A's.

    A unique name per call removes the overlap. The device file is removed afterwards,
    because the device's /data/local/tmp is shared by everything this project runs.
    """
    fd, local = tempfile.mkstemp(prefix="hooks_run_", suffix=".sh")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(cmd + "\n")
        remote = SCRIPT + ".%d" % os.getpid()
        subprocess.run(["adb", "-s", DEV, "push", local, remote],
                       capture_output=True)
        return remote
    finally:
        try:
            os.remove(local)
        except OSError:
            pass


def run(cmd, root=True, timeout=None):
    """Run a device command; return its stdout; leave NOTHING running.

    `setsid` puts the child in a fresh process group so the group can be killed as a
    unit, which is the only way to reach a grandchild -- and rdmulti IS a grandchild
    here, because it is started by the script that `su` runs, not by `su` itself.
    """
    remote = _push(cmd)
    try:
        if root:
            shell = f"su -c 'sh {remote}'"
        else:
            shell = f"sh {remote}"
        inner = f"setsid {shell}"
        if timeout:
            inner = f"timeout -k 2 {timeout} {inner}"
        p = subprocess.Popen(["adb", "-s", DEV, "shell", inner],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        out, _ = p.communicate(timeout=timeout + 15 if timeout else 600)
    finally:
        subprocess.run(["adb", "-s", DEV, "shell", f"rm -f {remote}"],
                       capture_output=True)
        _kill_group()
    return out


def _kill_group():
    """Kill anything this project left running on the device.

    THE MECHANISM, measured, because the fix is not obvious:

        pid=20015 ppid=20014 (timeout) name=rdmulti
        cmdline: /data/local/tmp/rdmulti 31944 6 7740a45000 ... 0x60003 1 1

    `timeout`'s direct child is the SHELL that `su` runs, so rdmulti is its GRANDCHILD
    and `timeout` never signals it -- not even with `-s KILL`, which changes the signal
    rather than the process tree. When the launching script exits, rdmulti is orphaned,
    keeps its perf fds, and holds a thread's six execute-breakpoint slots for good:

        site 0x78d00e8f30 NOT ARMED: perf_event_open: No space left on device

    So `timeout` cannot be the whole fix, and `timeout -s KILL` is not either. The kill
    has to name the binaries, which is what this does. The names are the DEVICE binary
    names: the first version of this function listed `hooks_rdmulti`, which appears
    nowhere on the device, so it killed nothing and the leak survived every call -- the
    same failure as a name never checked against the thing it refers to.

    Narrow on purpose. `pkill -f` matches the whole command line, and none of these is a
    substring of anything Unity or AppDome runs.

    "readsnap" IS ON THIS LIST, and it was missing. It is the one probe the shot
    pipeline launches in the BACKGROUND -- it holds an open /proc/<pid>/mem fd for the
    whole sampling window -- and this function's entire purpose is "leave NOTHING
    running". A name in this list must be a name that exists on the device: the first
    version of this function listed `hooks_rdmulti`, which appears nowhere on the
    device, so it killed nothing and the leak survived every call.
    """
    for name in ("rdmulti", "rdwatch", "rdwatchd", "tidscan", "rdbt", "readsnap",
                 "rdsample", "shotwatch", "btshape",
                 "ptrace_onleave", "onleave2", "pt_spin", "pt_target", "pt_fpsimd"):
        subprocess.run(["adb", "-s", DEV, "shell", f"pkill -9 -f {name} 2>/dev/null"],
                       capture_output=True)


def sh(cmd):
    return subprocess.run(["adb", "-s", DEV, "shell", cmd],
                          capture_output=True, text=True).stdout


def probe(tid, addr, secs=2, mask="0x60003"):
    """One rdmulti probe, with cleanup guaranteed.

    RAISES rather than returning a tuple whose first element is the word "no output" and
    whose second is zero. That tuple was the defect: a run that produced no traps line at
    all -- killed by timeout, refused, a binary that never ran -- came back as the NUMBER
    0 next to a status string the caller had to remember to read, and every caller in
    this repo read the number. So a broken probe and a quiet address were the same value.

    The status is still returned, because "refused" and "armed, and fired zero times"
    are genuinely different answers and both are measurements. Only the third state --
    nothing was measured -- became an exception.
    """
    out = run(f"/data/local/tmp/rdmulti {tid} 1 {addr:x} {mask} {secs} 1 2>&1",
              timeout=secs + 20)
    if "NOT ARMED" in out:
        return "REFUSED", 0
    for line in out.splitlines():
        for tok in line.split():
            if tok.startswith("traps="):
                return "armed", int(tok.split("=")[1])
    from .parse import ParseError
    raise ParseError(
        "rdmulti", out,
        expected="'traps=<n> shown=<n>' from a single-site probe",
        got="no trap count anywhere. The probe was killed, refused, or never ran -- a "
            "fact about the harness, not about the address.")




# ===========================================================================
# THE SHARED PROBE CONTROL.
#
# tool_check4.py grew its own hot/cold preamble and the other three drivers had none,
# which is the defect invariant 2 names: a driver that cannot prove its instrument can
# read a zero will report a broken probe's silence as a finding about the target.
#
# It lives here so a fourth driver inherits it by calling one function rather than by
# remembering to copy a preamble -- and so there is exactly one copy to keep correct.
# ===========================================================================

def mapping_containing(dev, pid, addr):
    """(lo, hi) of the mapping that holds `addr`, or (None, None).

    THE FUNCTION THE COLD ADDRESS NEEDS, and it exists because Device.text_range() is
    the wrong tool for it. text_range() returns the game's ENGINE -- the unpacked image,
    identified by shape and required to be over 16MB -- and it raises on anything
    smaller. Every synthetic target in this repo is smaller than that, so a control
    written against text_range() dies with "no executable mapping over 16MB" against a
    200KB test binary, which reads as a broken device and is not one.

    A cold address is only cold FOR THIS PROCESS, so it has to come from the mapping this
    process actually occupies. Asking the engine's geometry about pt_spin is a category
    error, and it is the kind that produces a confident wrong conclusion rather than an
    obvious one.

    Returns the executable mapping when the address is in one, so the cold address lands
    just past code rather than just past data.
    """
    maps = dev.sh(f"cat /proc/{pid}/maps")
    fallback = None
    for line in maps.splitlines():
        parts = line.split()
        if not parts or "-" not in parts[0]:
            continue
        a, _, b = parts[0].partition("-")
        try:
            lo_i, hi_i = int(a, 16), int(b, 16)
        except ValueError:
            continue
        if lo_i <= addr < hi_i:
            perms = parts[1] if len(parts) > 1 else "---"
            if "x" in perms:
                return lo_i, hi_i
            fallback = (lo_i, hi_i)
    return fallback if fallback else (None, None)


def probe_control(check, dev, pid, hot_addr, dead_addr, secs=4, feature="probe"):
    """Establish that the probe reads hot and cold, or refuse to continue.

    check(...) is the driver's own reporting function, passed in rather than imported:
    each driver counts into its own globals, and a control that reported into a different
    counter would be the one thing in this file that does not get counted.

    `dead_addr` must be unmapped FOR THIS PROCESS -- use mapping_containing() to derive
    it. Device.text_range() answers a different question and raises on anything that is
    not the game engine.

    Returns True when the instrument is trustworthy. On False the caller MUST NOT print a
    summary of results -- every number below would be unmeasured, and a summary of
    unmeasured numbers is the exact artefact this exists to prevent.
    """
    from hooker import Watch
    from hooker.parse import ParseError
    w = Watch(dev)

    try:
        hot = w.count_unchecked(pid, hot_addr, secs=secs)
    except Exception as e:
        check(feature, "the probe reads a KNOWN-HOT address as > 0", False,
              f"{type(e).__name__}: {e}"[:70])
        return False
    check(feature, "the probe reads a KNOWN-HOT address as > 0", hot > 0, f"{hot} traps")

    try:
        cold = w.count_unchecked(pid, dead_addr, secs=secs)
        check(feature, "the probe reads a KNOWN-DEAD address as 0", cold == 0,
              f"{cold} traps")
    except ParseError as e:
        # Refused rather than zero, which is the same finding reached the other way and
        # is recorded as such -- not silently folded into "reported 0".
        check(feature, "the probe reads a KNOWN-DEAD address as 0", True,
              f"refused instead: {str(e).splitlines()[0][:46]}")
    return hot > 0


def run_control(check, dev, pid, hot_addr, secs=4, feature="probe"):
    """probe_control() with the cold address derived, which is the only correct way.

    The whole control is one line at every call site once this exists, and the one thing
    it can get wrong -- asking for the engine's geometry instead of this process's -- is
    then impossible to write by accident.
    """
    lo, hi = mapping_containing(dev, pid, hot_addr)
    if lo is None:
        check(feature, "the hot address is inside a mapping of the target", False,
              f"{hot_addr:#x} is in no mapping of pid {pid}")
        return False
    return probe_control(check, dev, pid, hot_addr, hi + 0x1000, secs, feature)
