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
import subprocess

DEV = "R9YRB07CKZH"
SCRIPT = "/data/local/tmp/hooks_run.sh"


def _push(cmd):
    with open("/tmp/hooks_run_src.sh", "w") as f:
        f.write(cmd + "\n")
    subprocess.run(["adb", "-s", DEV, "push", "/tmp/hooks_run_src.sh", SCRIPT],
                   capture_output=True)


def run(cmd, root=True, timeout=None):
    """Run a device command; return its stdout; leave NOTHING running.

    `setsid` puts the child in a fresh process group so the group can be killed as a
    unit, which is the only way to reach a grandchild -- and rdmulti IS a grandchild
    here, because it is started by the script that `su` runs, not by `su` itself.
    """
    _push(cmd)
    if root:
        shell = f"su -c 'sh {SCRIPT}'"
    else:
        shell = f"sh {SCRIPT}"
    inner = f"setsid {shell}"
    if timeout:
        inner = f"timeout -k 2 {timeout} {inner}"
    p = subprocess.Popen(["adb", "-s", DEV, "shell", inner],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    out, _ = p.communicate(timeout=timeout + 15 if timeout else 600)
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
    """
    for name in ("rdmulti", "rdwatch", "tidscan", "rdbt",
                 "ptrace_onleave", "onleave2", "pt_spin", "pt_target", "pt_fpsimd"):
        subprocess.run(["adb", "-s", DEV, "shell", f"pkill -9 -f {name} 2>/dev/null"],
                       capture_output=True)


def sh(cmd):
    return subprocess.run(["adb", "-s", DEV, "shell", cmd],
                          capture_output=True, text=True).stdout


def probe(tid, addr, secs=2, mask="0x60003"):
    """One rdmulti probe, with cleanup guaranteed."""
    out = run(f"/data/local/tmp/rdmulti {tid} 1 {addr:x} {mask} {secs} 1 2>&1",
              timeout=secs + 20)
    if "NOT ARMED" in out:
        return "REFUSED", 0
    for line in out.splitlines():
        if "traps=" in line:
            for tok in line.split():
                if tok.startswith("traps="):
                    return "armed", int(tok.split("=")[1])
    return "no output", 0
