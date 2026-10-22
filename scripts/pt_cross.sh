#!/bin/sh
# Can single-stepping cross a blocking syscall here? The gate is released 6s in,
# from the background, so the answer does not depend on when it is asked.
DEV=172.32.1.94:5555
. "$(dirname "$0")/devenv.sh"
BIN=/data/local/tmp/pt_target
GATE=/data/local/tmp/pt_gate

adb -s "$DEV" push bin/pt_cross /data/local/tmp/pt_cross >/dev/null
adb -s "$DEV" push bin/pt_target "$BIN" >/dev/null
a "chmod 755 /data/local/tmp/pt_cross $BIN"

r "pkill -9 -f pt_target; pkill -9 -f pt_cross; true" >/dev/null
sleep 1
r "rm -f $GATE /data/local/tmp/ptt.out; mkfifo $GATE"
r "nohup $BIN 3 </dev/null > /data/local/tmp/ptt.out 2>&1 &" >/dev/null
for i in $(seq 1 20); do a "cat /data/local/tmp/ptt.out" | grep -q READY && break; sleep 1; done
PID=$(a "pidof pt_target" | tr -d '\r' | awk '{print $1}')
echo "pid=$PID (parked on the gate)"

echo
echo "=== single-step toward svc; gate released after 6s ==="
( sleep 6; adb -s "$DEV" shell su -c "'echo go > $GATE'" >/dev/null 2>&1 ) &
r "timeout 40 /data/local/tmp/pt_cross $PID; echo CROSS_EXIT=\$?"
wait
echo "--- target ---"
a "cat /data/local/tmp/ptt.out"
r "pkill -9 -f pt_target; true" >/dev/null
