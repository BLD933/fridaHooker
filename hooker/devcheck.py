"""Start a device-side test binary and report WHY if it cannot.

Both write_x1_check.py and exit_oneshot.py ended at

    pid = sh("pidof btshape").split()[0]
    IndexError: list index out of range

which is true and useless. Three unrelated causes produce it:

  1. The phone those scripts were written against is not attached.
  2. A phone IS attached, but not rooted -- every sh() is empty because `su` is
     missing, and no amount of reconnecting the right phone fixes that.
  3. The phone is fine and the binary did not start.

Those need different actions from the user, and the one that bit was (2): a phone
swap, not a code fault. So the reason is named rather than left as a subscript
failure.

Deliberately a plain function, not a fixture: these are runnable scripts, not tests.
"""
import os
import re
import subprocess
import time

GATE_LINE = "GATE"
DONE_LINE = "RETADDR"


class DeviceNotReady(RuntimeError):
    """The target could not be started, and the reason is in the message."""


def attached_serials() -> list:
    """Serials adb currently sees. adb knows this; the device shell does not."""
    try:
        p = subprocess.run(["adb", "devices"], capture_output=True, text=True,
                           timeout=30)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return []
    out = []
    for line in p.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            out.append(parts[0])
    return out


def diagnose(sh, serials=None) -> str or None:
    """Why can this device not run the check? None means it can.

    Checked in the order that discriminates best, because each step rules out the
    more specific explanation and leaves a more general one.

    `serials` is injectable so the branches are TESTABLE. Left implicit it asks adb,
    which means the answer depends on whether a phone happens to be plugged in -- and a
    test that passes or fails on that is not testing the diagnosis, it is testing the
    desk.
    """
    if serials is None:
        serials = attached_serials()
    if not serials:
        return ("no device is attached. adb devices lists nothing.\n"
                "    The checks need the KernelPatch phone (the one with su).")

    # `id -u` is the question that separates rooted from not, and unlike anything
    # about the target it needs no /proc entry or a running process to answer.
    #
    # AN EMPTY ANSWER IS NOT "NOT ROOTED". It is the transport: `Device.sh` raises when
    # the su shell never ran, so an empty result here means the shell ran and `id -u`
    # printed nothing -- which on a working device it never does. Saying "this device
    # is not rooted" and telling the user the phone needs root, when the truth is that
    # the connection dropped, is a confident wrong answer about the hardware.
    uid = sh("id -u")
    if not uid:
        return (f"the shell ran but `id -u` printed nothing, so the device's state is\n"
                f"    UNKNOWN -- not 'not rooted'. Either the su shell is refusing, or\n"
                f"    the connection dropped. Attached: {', '.join(serials)}.")
    if uid != "0":
        return (f"the attached device is not rooted: `id -u` returned {uid!r}, not '0'.\n"
                f"    Attached: {', '.join(serials)}.\n"
                f"    Every shell command returns empty for this reason, which looks like\n"
                f"    'the target is not running' and is not. Reconnecting the old phone\n"
                f"    would not help; this one needs root.")

    out = sh("ls -la /system/bin/linker64 2>&1")
    if "No such file" in out:
        return ("the device has no /system/bin/linker64, so no dynamically linked\n"
                "    binary can start. That is a different phone from the one these\n"
                "    checks were written against.")
    return None


def start_target(sh, remote, argv, fifo, outfile, wait_lines=(GATE_LINE,),
                 present_absent=(), secs=25, env=""):
    """Launch `remote`, wait for its first output, return (pid, output).

    Raises DeviceNotReady with a NAMED reason. It never raises IndexError: an
    empty `pidof` is a fact about the machine to be reported, not an assertion
    failure to be debugged from a traceback.
    """
    why = diagnose(sh)
    if why:
        raise DeviceNotReady(why)

    sh("pkill -9 -f " + os.path.basename(remote))
    time.sleep(1)
    sh(f"rm -f {fifo}")
    sh(f"mkfifo {fifo}")
    sh(f"{env}nohup {remote} {' '.join(argv)} </dev/null > {outfile} 2>&1 &")

    out = ""
    for _ in range(40):
        out = sh(f"cat {outfile}")
        if out and all(line in out for line in wait_lines) and \
                not any(a in out for a in present_absent):
            break
        time.sleep(0.5)

    pid = sh(f"pidof {os.path.basename(remote)}").split()
    if not pid:
        raise DeviceNotReady(
            f"{remote} did not start.\n"
            f"    Its output was:\n"
            + "\n".join("      " + l for l in (out or "(empty)").splitlines()[:8])
            + f"\n    Expected to see {list(wait_lines)} in that output. An empty file "
              f"usually means the binary could not exec at all (wrong architecture, "
              f"or no dynamic linker).")
    if not out:
        raise DeviceNotReady(
            f"{remote} is running as pid {pid[0]} but produced no output. It is "
            f"probably blocked before its first print.")
    return pid[0], out


def shape_from(out: str) -> int:
    """&g_shape, from the target's own startup line. Its own answer, not ours."""
    m = re.search(r"SHAPE\s+(0x[0-9a-fA-F]+)", out)
    if not m:
        raise DeviceNotReady(
            "the target printed no SHAPE line, so its base cannot be derived.\n"
            "    Output was:\n"
            + "\n".join("      " + l for l in out.splitlines()[:8]))
    return int(m.group(1), 16)
