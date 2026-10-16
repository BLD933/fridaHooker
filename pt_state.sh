#!/bin/sh
# What is the probe actually doing, and where is it stuck?
DEV=172.32.1.94:5555
. ./devenv.sh

echo "=== processes ==="
r "ps -A -o PID,USER,STAT,NAME | grep -E 'pt_target|ptrace_onleave'"

echo
echo "=== probe output: first lines ==="
r "head -20 /data/local/tmp/ptp.out"
echo "--- last lines ---"
r "tail -6 /data/local/tmp/ptp.out"
echo "--- line count ---"
r "wc -l /data/local/tmp/ptp.out"

echo
echo "=== target output ==="
r "cat /data/local/tmp/ptt.out"

echo
echo "=== where is entry, and is it in pt_target's mapping? ==="
P=$(a "pidof pt_target" | tr -d '\r' | awk '{print $1}')
echo "pid=$P"
if [ -n "$P" ]; then
  r "grep -E 'pt_target' /proc/$P/maps"
  echo "stuck pc was in /data/local/tmp/ptp.out above"
fi
