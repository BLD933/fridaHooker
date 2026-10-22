#!/bin/sh
# Does ptrace let this device program the arm64 debug registers?
DEV=172.32.1.94:5555
. "$(dirname "$0")/devenv.sh"
BIN=/data/local/tmp/pt_target
PROBE=/data/local/tmp/pt_hwbreak
GATE=/data/local/tmp/pt_gate

adb -s "$DEV" push bin/pt_hwbreak "$PROBE" >/dev/null
adb -s "$DEV" push bin/pt_target "$BIN" >/dev/null
a "chmod 755 $PROBE $BIN"

r "pkill -9 -f pt_target; pkill -9 -f pt_hwbreak; true" >/dev/null
sleep 1
r "rm -f $GATE /data/local/tmp/ptt.out; mkfifo $GATE"
r "nohup $BIN 3 </dev/null > /data/local/tmp/ptt.out 2>&1 &" >/dev/null
for i in $(seq 1 20); do a "cat /data/local/tmp/ptt.out" | grep -q READY && break; sleep 1; done
PID=$(a "pidof pt_target" | tr -d '\r' | awk '{print $1}')
VS=$(aarch64-linux-gnu-nm pt_target | awk '$3=="victim"{print $1}')
BASE=$(r "grep -m1 pt_target /proc/$PID/maps | cut -d- -f1")
ENTRY=$(printf '%x\n' $((0x$BASE + 0x$VS)))
echo "pid=$PID entry=$ENTRY (parked)"

echo
echo "=== try a hardware breakpoint at the entry; gate released after 8s ==="
( sleep 8; adb -s "$DEV" shell su -c "'echo go > $GATE'" >/dev/null 2>&1 ) &
r "timeout 45 $PROBE $PID $ENTRY; echo HW_EXIT=\$?"
wait
echo "--- target ---"
a "cat /data/local/tmp/ptt.out"
r "pkill -9 -f pt_target; true" >/dev/null
