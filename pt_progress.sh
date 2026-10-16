#!/bin/sh
# What is the probe doing right now, and did the target even start?
DEV=172.32.1.94:5555
. ./devenv.sh

echo "=== processes ==="
r "ps -A -o PID,USER,STAT,NAME | grep -E 'pt_target|onleave2'"
P=$(a "pidof pt_target" | tr -d '\r' | awk '{print $1}')
echo "target pid=${P:-none}"
[ -n "$P" ] && { r "grep -E 'State|TracerPid' /proc/$P/status"; echo "syscall: $(r "cat /proc/$P/syscall")"; }

echo
echo "=== probe: first 6 lines ==="
r "head -6 /data/local/tmp/pt2.out"
echo "=== probe: last 4 ==="
r "tail -4 /data/local/tmp/pt2.out"

echo
echo "=== target output ==="
r "head -8 /data/local/tmp/ptt.out"
echo "=== target lines: $(r "wc -l < /data/local/tmp/ptt.out") ==="

echo
echo "=== the script that ran, as the device saw it ==="
r "cat /data/local/tmp/pt_script.sh"
