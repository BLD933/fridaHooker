#!/bin/sh
# Which resume mode gets a tracer its hands back on a thread parked in a blocking read()?
#
# The gate is released from the BACKGROUND after 4s, so a mode that resumes the thread
# and waits for a stop gets its stop -- and a mode that cannot gets none, which is the
# measurement.
DEV=172.32.1.94:5555
. "$(dirname "$0")/devenv.sh"
BIN=/data/local/tmp/pt_target
PROBE=/data/local/tmp/pt_resume
GATE=/data/local/tmp/pt_gate

adb -s "$DEV" push bin/pt_resume "$PROBE" >/dev/null
adb -s "$DEV" push bin/pt_target "$BIN" >/dev/null
a "chmod 755 $PROBE $BIN"

r "pkill -9 -f pt_target; pkill -9 -f pt_resume; true" >/dev/null
sleep 1
r "rm -f $GATE /data/local/tmp/ptt.out; mkfifo $GATE"
r "nohup $BIN 4000 </dev/null > /data/local/tmp/ptt.out 2>&1 &" >/dev/null
for i in $(seq 1 20); do a "cat /data/local/tmp/ptt.out" | grep -q WARMUP && break; sleep 1; done
PID=$(a "pidof pt_target" | tr -d '\r' | awk '{print $1}')
echo "pid=$PID (parked on the gate)"

# Release the gate in the background: the first mode tried needs the read() to return,
# and it must return while that mode is the one being tested.
( sleep 4
  adb -s "$DEV" shell su -c "'echo go > $GATE'" >/dev/null 2>&1
  echo "    (gate released)" >&2 ) &

r "timeout 120 $PROBE $PID 3000"
wait

echo
echo "--- target ---"
a "head -5 /data/local/tmp/ptt.out"
r "pkill -9 -f pt_target; true" >/dev/null
