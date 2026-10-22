#!/bin/sh
# Run the whole thing FOREGROUND so nothing is killed by the end of the parent script,
# and print what each step reports as it happens.
#
# The last three runs all showed the probe at "attached" and the target at "WARMUP",
# and by the time pt_state.sh looked, both processes were gone -- so the parent script
# was killing them at exit. That is the third self-inflicted ordering problem, and this
# run removes the class of it rather than adjusting another sleep.
DEV=172.32.1.94:5555
. "$(dirname "$0")/devenv.sh"
BIN=/data/local/tmp/pt_target
PROBE=/data/local/tmp/ptrace_onleave
GATE=/data/local/tmp/pt_gate

adb -s "$DEV" push bin/ptrace_onleave "$PROBE" >/dev/null
adb -s "$DEV" push bin/pt_target "$BIN" >/dev/null
a "chmod 755 $PROBE $BIN"

r "pkill -9 -f pt_target; pkill -9 -f ptrace_onleave; true" >/dev/null
sleep 1
r "rm -f $GATE /data/local/tmp/ptt.out /data/local/tmp/ptp.out"
r "mkfifo $GATE"

echo "=== .text BEFORE ==="
a "md5sum $BIN"

r "nohup $BIN 4000 </dev/null > /data/local/tmp/ptt.out 2>&1 &" >/dev/null
for i in $(seq 1 30); do
  a "cat /data/local/tmp/ptt.out" | grep -q WARMUP && break
  sleep 1
done

VS=$(aarch64-linux-gnu-nm pt_target | awk '$3=="victim"{print $1}')
PID=$(a "pidof pt_target" | tr -d '\r' | awk '{print $1}')
BASE=$(r "grep -m1 pt_target /proc/$PID/maps | cut -d- -f1")
ENTRY=$(printf '%x\n' $((0x$BASE + 0x$VS)))
echo "pid=$PID entry=$ENTRY"

# Tracer and gate together, both in the device shell, so the interval between them is
# a shell job control boundary rather than an adb round trip.
r "nohup $PROBE $PID $ENTRY 0xfeed0000cafe --enter > /data/local/tmp/ptp.out 2>&1 &
   ( sleep 1; echo go > $GATE ) &
   wait"

echo
echo "=== probe ==="
a "cat /data/local/tmp/ptp.out" | grep -vE '^  \.\.\.[0-9]+ stops' | tail -30
echo
echo "=== returns rewritten ==="
a "grep -c ONLEAVE_LANDED /data/local/tmp/ptt.out"
a "grep -n CALLS /data/local/tmp/ptt.out"
echo
echo "=== .text AFTER ==="
a "md5sum $BIN"
r "pkill -9 -f pt_target; pkill -9 -f ptrace_onleave; true" >/dev/null
