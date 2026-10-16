#!/bin/sh
# Live state of a run in progress: is the probe stepping, and how far?
DEV=172.32.1.94:5555
. ./devenv.sh

echo "=== processes ==="
r "ps -A -o PID,USER,STAT,NAME | grep -E 'pt_target|ptrace_onleave'"

P=$(a "pidof pt_target" | tr -d '\r' | awk '{print $1}')
echo "target pid=${P:-none}"
if [ -n "$P" ]; then
  r "grep -E 'State|TracerPid' /proc/$P/status"
  echo "syscall: $(r "cat /proc/$P/syscall")"
fi

echo
echo "=== probe progress (last 5 lines) ==="
r "tail -5 /data/local/tmp/ptp.out"
echo "=== probe line count ==="
r "wc -l /data/local/tmp/ptp.out"

echo
echo "=== target ==="
r "cat /data/local/tmp/ptt.out"
