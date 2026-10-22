"""Device.sh() must not multiply a command that legitimately prints nothing.

    python3 test_sh_retry.py

Device-free: the subprocess call is mocked, so nothing touches a device.

The bug this covers was in the RETRY, not in the command: the retry was keyed on
an empty stdout, and `procread` prints to stderr, so every read of the game ran
procread three times. `hold_byte` in background mode printed nothing at all, so
it started three holders.

A command that FAILS is not an error here either -- `pidof` on a dead package
exits 1 and prints nothing, and the caller is entitled to see that. Only a
shell that never ran is an error.
"""
import sys, types
import os
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
from unittest import mock
from hooker.device import Device

def make(stdout, stderr, rc):
    return mock.Mock(stdout=stdout, stderr=stderr, returncode=rc)

def run_sh(cmd, results):
    """Drive Device.sh over a list of canned subprocess results."""
    d = Device(serial="TESTDEV")
    calls = []
    def fake_run(argv, **kw):
        calls.append(argv)
        return results.pop(0)
    with mock.patch("hooker.device.subprocess.run", fake_run):
        try:
            out = d.sh(cmd)
        except RuntimeError as e:
            out = "RAISED: %s" % e
    return out, len(calls)

# 1. procread: stdout empty, stderr has the password line + "wrote N bytes"
p = make("", "sh: <stdin>[1]: bouloud2006: inaccessible or not found\nwrote 384 bytes to /x\n", 0)
out, n = run_sh("/data/local/tmp/procread 1 2 0x180 /x", [p])
print("procread (empty stdout) -> out=%r calls=%d" % (out, n))
assert n == 1, "the read ran %d times" % n

# 2. pidof on a dead package: stdout empty, stderr has ONLY the password line
p = make("", "sh: <stdin>[1]: bouloud2006: inaccessible or not found\n", 1)
out, n = run_sh("pidof com.example", [p])
print("pidof (not running)      -> out=%r calls=%d" % (out, n))
assert out == "", out
assert n == 1, "retried a command that legitimately failed"

# 3. holdbyte background: stdout empty, stderr has only the password line
p = make("", "sh: <stdin>[1]: bouloud2006: inaccessible or not found\n", 0)
out, n = run_sh("nohup /data/local/tmp/holdbyte 1 A 01 900 >/dev/null 2>&1 &", [p])
print("holdbyte (background)    -> out=%r calls=%d" % (out, n))
assert n == 1, "started %d holders" % n

# 4. the shell never ran: stderr has NO password line -> that IS the transport failure
p = make("", "error: device 'X' not found\n", 1)
out, n = run_sh("echo hi", [p, p, p])
print("shell never ran          -> out=%r calls=%d" % (out, n))
assert "RAISED" in out, out
assert n == 3, "did not retry the transport failure: %d" % n

print("\nsh() retry semantics: ok")
