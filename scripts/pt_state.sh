#!/bin/sh
# Is the probe alive, is the target alive, and is the thread RUNNING or stopped?
# The last run: probe printed its attach line, target printed WARMUP, gate never
# opened. Three possibilities, and they are told apart here in one pass.
DEV=172.32.1.94:5555
. "$(dirname "$0")/devenv.sh"

echo "=== processes ==="
r "ps -A -o PID,USER,STAT,NAME | grep -E 'pt_target|ptrace_onleave'"

P=$(a "pidof pt_target" | tr -d '\r' | awk '{print $1}')
echo
echo "=== target pid=$P ==="
if [ -n "$P" ]; then
  r "grep -E 'State|TracerPid' /proc/$P/status"
  echo "syscall: $(r "cat /proc/$P/syscall")"
  echo "wchan:   $(r "cat /proc/$P/wchan")"
  echo "--- probe output ---"
  r "cat /data/local/tmp/ptp.out"
  echo "--- target output ---"
  r "cat /data/local/tmp/ptt.out"
  echo "--- does the gate exist, and how many readers? ---"
  r "ls -la /data/local/tmp/pt_gate"
else
  echo "target is gone"
fi
