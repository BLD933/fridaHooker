#!/bin/sh
# Is FP/SIMD reachable over ptrace on this device?
#
# A review claimed it is, via NT_PRFPREG, and that my own "unreachable through ANY
# mechanism" note is false now that a ptrace backend exists. It is checkable in one run,
# so it gets checked rather than argued.
DEV=R9YRB07CKZH
. "$(dirname "$0")/devenv.sh"
BIN=/data/local/tmp/pt_spin
PROBE=/data/local/tmp/pt_fpsimd

adb -s "$DEV" push bin/pt_fpsimd "$PROBE" >/dev/null
adb -s "$DEV" push bin/pt_spin "$BIN" >/dev/null
a "chmod 755 $PROBE $BIN"

# pt_spin parks in a nanosleep before its call loop, so the pid is readable while it is
# still alive. A target whose loop finishes first cannot be addressed at all -- see
# ONLEAVE-PTRACE.md -- and this one does not spin until it is told to.
r "
pkill -9 -f pt_spin 2>/dev/null
sleep 1
rm -f /data/local/tmp/ptt.out
nohup $BIN </dev/null > /data/local/tmp/ptt.out 2>&1 &
i=0
while [ \$i -lt 20 ]; do grep -q VICTIM= /data/local/tmp/ptt.out 2>/dev/null && break; sleep 1; i=\$((i+1)); done
PID=\$(grep -o 'PID=[0-9]*' /data/local/tmp/ptt.out | head -1 | cut -d= -f2)
echo \"pid=\$PID\"
$PROBE \$PID
"
r "pkill -9 -f pt_spin; true" >/dev/null
