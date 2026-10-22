#!/bin/sh
# Is the walk advancing, or is pc stuck? Run while the probe is mid-walk.
DEV=172.32.1.94:5555
. "$(dirname "$0")/devenv.sh"
BIN=/data/local/tmp/pt_target
PROBE=/data/local/tmp/pt_live
GATE=/data/local/tmp/pt_gate

adb -s "$DEV" push bin/pt_live "$PROBE" >/dev/null
adb -s "$DEV" push bin/pt_target "$BIN" >/dev/null
a "chmod 755 $PROBE $BIN"

r "pkill -9 -f pt_target; pkill -9 -f ptrace_onleave; true" >/dev/null
sleep 1
r "rm -f $GATE /data/local/tmp/ptt.out; mkfifo $GATE"
r "nohup $BIN 5 </dev/null > /data/local/tmp/ptt.out 2>&1 &" >/dev/null
for i in $(seq 1 20); do a "cat /data/local/tmp/ptt.out" | grep -q WARMUP && break; sleep 1; done
PID=$(a "pidof pt_target" | tr -d '\r' | awk '{print $1}')
echo "pid=$PID (parked on the gate, untraced)"

echo
echo "=== attach to the parked thread and step 400 times ==="
r "timeout 60 $PROBE $PID 400"

echo
echo "=== target state ==="
a "cat /data/local/tmp/ptt.out"
r "pkill -9 -f pt_target; true" >/dev/null
