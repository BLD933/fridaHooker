#!/bin/sh
# What is a() actually returning for /proc/PID/maps? "total mappings: 1" is impossible
# for a 195 MB process, so the fetch is being truncated rather than the process being
# odd -- and a truncated fetch reads exactly like an absent one.
DEV=R9YRB07CKZH
. "$(dirname "$0")/devenv.sh"
PID=$(a "pidof com.miniclip.eightballpool" | tr -d '\r' | awk '{print $1}')
echo "pid=$PID"
echo
echo "=== via a() ==="
a "wc -l /proc/$PID/maps"
echo "=== via adb shell, no r(), no heredoc ==="
adb -s "$DEV" shell "wc -l /proc/$PID/maps" 2>&1
echo "=== first 3 lines ==="
adb -s "$DEV" shell "head -3 /proc/$PID/maps" 2>&1
echo "=== line count over several calls ==="
for i in 1 2 3; do adb -s "$DEV" shell "wc -l < /proc/$PID/maps" 2>&1; done
