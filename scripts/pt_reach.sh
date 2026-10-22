#!/bin/sh
# Does single-stepping ever get back to the target's own code?
# Decides whether the hook is reachable by stepping at all on this device.
DEV=172.32.1.94:5555
. "$(dirname "$0")/devenv.sh"
BIN=/data/local/tmp/pt_target
PROBE=/data/local/tmp/pt_reach
GATE=/data/local/tmp/pt_gate

adb -s "$DEV" push bin/pt_reach "$PROBE" >/dev/null
adb -s "$DEV" push bin/pt_target "$BIN" >/dev/null
a "chmod 755 $PROBE $BIN"

r "pkill -9 -f pt_target; pkill -9 -f pt_reach; true" >/dev/null
sleep 1
r "rm -f $GATE /data/local/tmp/ptt.out; mkfifo $GATE"
r "nohup $BIN 2000 </dev/null > /data/local/tmp/ptt.out 2>&1 &" >/dev/null
for i in $(seq 1 20); do a "cat /data/local/tmp/ptt.out" | grep -q WARMUP && break; sleep 1; done
RANGE=$(r "grep 'pt_target' /proc/$(a "pidof pt_target" | tr -d '\r' | awk '{print $1}')/maps")
LO=$(echo "$RANGE" | head -1 | cut -d- -f1)
HI=$(echo "$RANGE" | tail -1 | cut -d- -f2)
PID=$(a "pidof pt_target" | tr -d '\r' | awk '{print $1}')
echo "pid=$PID target=[0x$LO,0x$HI)"

# The budget is an argument. It was left off once and the probe reported "single-stepping
# up to 0 times" -- a zero budget, which produced a confident "never reached the target"
# and read as a device limitation rather than a missing argument.
r "nohup $PROBE $PID 0x$LO 0x$HI 20000 > /data/local/tmp/ptr.out 2>&1 &
   ( sleep 1; echo go > $GATE ) &
   wait"

echo
a "cat /data/local/tmp/ptr.out"
r "pkill -9 -f pt_target; true" >/dev/null
