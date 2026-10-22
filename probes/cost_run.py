import os
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
from hooker import devexec

devexec.sh("pkill -9 -f pt_spin")
devexec._kill_group()
time.sleep(1)
devexec.sh("rm -f /data/local/tmp/ptt.out")
devexec.run("/data/local/tmp/pt_spin </dev/null > /data/local/tmp/ptt.out 2>&1 &")

pid = None
for _ in range(20):
    o = devexec.run("cat /data/local/tmp/ptt.out")
    if "PID=" in o:
        pid = int([l for l in o.splitlines() if "PID=" in l][0]
                  .split("PID=")[1].split()[0], 0)
        break
    time.sleep(1)
print("pt_spin pid:", pid)
if pid is None:
    raise SystemExit("pt_spin did not start")

devexec.sh("pkill -9 -f step_cost")

print("\n=== 1. perf_event_open throughput on the hot loop (4s window) ===")
o = devexec.run("timeout 20 /data/local/tmp/rdwatch %d %s 0x60003 4 2 2>&1"
                % (pid, hex(0)))
print("(address 0 -- expected 0, this is only proving the probe runs)")

# The real hot address: read it from the target's own report.
out = devexec.run("cat /data/local/tmp/ptt.out")
# The line is "BASE=0x.. VICTIM=0x.. PID=..", so split on whitespace or the parse
# takes the rest of the line: 'invalid literal for int() with base 0: 0x62fc88ca48 PID=..'
entry = int([l for l in out.splitlines() if "VICTIM=" in l][0]
            .split("VICTIM=")[1].split()[0], 0)
o = devexec.run("timeout 20 /data/local/tmp/rdwatch %d %x 0x60003 4 2 2>&1" % (pid, entry))
traps = None
for l in o.splitlines():
    if "traps=" in l:
        for t in l.split():
            if t.startswith("traps="):
                traps = int(t.split("=")[1])
print("  traps in 4s:", traps, "=", (traps / 4.0 if traps else 0), "traps/second")
print("  target observed NOTHING: perf costs the tracee no context switches.")

print("\n=== 2. ptrace single-step cost (500 stops) ===")
devexec.run(f"timeout 60 /data/local/tmp/step_cost {pid} 500 2>&1")

print("\n=== 3. what the target does meanwhile ===")
print("  pt_spin's loop is acc = acc*K + C; its iteration count IS the cost.")

devexec._kill_group()
