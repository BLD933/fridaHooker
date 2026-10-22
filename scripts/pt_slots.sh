#!/bin/sh
# Which debug slots does this device grant, and does the KPM hold them?
#
# The KPM owns the engine's BRK+XOL rules and programs the SAME arm64 debug
# registers. If a full detach does not change the answer, they are the competitor and
# the two mechanisms cannot both be resident.
DEV=172.32.1.94:5555
. "$(dirname "$0")/devenv.sh"
BIN=/data/local/tmp/pt_target
PROBE=/data/local/tmp/pt_slots
GATE=/data/local/tmp/pt_gate

adb -s "$DEV" push bin/pt_slots "$PROBE" >/dev/null
adb -s "$DEV" push bin/pt_target "$BIN" >/dev/null
a "chmod 755 $PROBE $BIN"

start() {
  r "pkill -9 -f pt_target; true" >/dev/null
  sleep 1
  r "rm -f $GATE /data/local/tmp/ptt.out; mkfifo $GATE"
  r "nohup $BIN 3 </dev/null > /data/local/tmp/ptt.out 2>&1 &" >/dev/null
  for i in $(seq 1 20); do a "cat /data/local/tmp/ptt.out" | grep -q READY && break; sleep 1; done
  P=$(a "pidof pt_target" | tr -d '\r' | awk '{print $1}')
  V=$(aarch64-linux-gnu-nm pt_target | awk '$3=="victim"{print $1}')
  B=$(r "grep -m1 pt_target /proc/$P/maps | cut -d- -f1")
  E=$(printf '%x\n' $((0x$B + 0x$V)))
}

echo "=== A. with whatever the KPM has armed right now ==="
start
echo "pid=$P"
r "timeout 20 $PROBE $P $E"

echo
echo "=== B. after a full kfrida detach (rules released) ==="
r "KFRIDA_SUPERKEY=su /data/local/tmp/kfrida_cli -m kfrida raw detach" 2>&1 | tail -2
start
echo "pid=$P"
r "timeout 20 $PROBE $P $E"

echo
echo "=== C. what the module thinks it has armed ==="
r "KFRIDA_SUPERKEY=su /data/local/tmp/kfrida_cli -m kfrida raw list_hw" 2>&1 | tail -6

r "pkill -9 -f pt_target; true" >/dev/null
