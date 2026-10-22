#!/bin/sh
# .text-free onLeave: reach the call site by stepping, never leave the target.
#
# AND THE HARNESS BUG THAT WAS MASQUERADING AS A DEVICE LIMITATION. Every probe in this
# investigation read the target's mapped range out of /proc/<pid>/maps with
#
#     cut -d- -f2
#
# which keeps the permissions column. /proc/PID/maps lines end in `rw-p`, so the upper
# bound arrived as `5ea7938000 rw`, strtoull parsed `0x5ea7938000` and stopped, and the
# budget argument shifted into the slot the step count occupies:
#
#     argc-bits: 1=[0x5ea7934000] 2=[0x5ea7938000] 3=[rw]
#     single-stepping up to 0 times
#     => never reached the target in 0 steps
#
# A zero step budget reports "never reached the target", which is indistinguishable from
# "cannot be reached". Two earlier probes were taken at face value on the strength of the
# same kind of argument -- a bound or a budget too small to reach anything -- and both
# produced confident wrong conclusions. With the suffix stripped the walk is FOURTEEN
# steps:
#
#     *** REACHED THE TARGET at stop 14: pc=0x5ea7935b9c
#
# Fourteen, not the 16.89 million an unstripped bound had suggested.
DEV=172.32.1.94:5555
. "$(dirname "$0")/devenv.sh"
BIN=/data/local/tmp/pt_target
PROBE=/data/local/tmp/onleave2
GATE=/data/local/tmp/pt_gate

adb -s "$DEV" push bin/onleave2 "$PROBE" >/dev/null
adb -s "$DEV" push bin/pt_target "$BIN" >/dev/null
a "chmod 755 $PROBE $BIN"

r "pkill -9 -f pt_target; pkill -9 -f onleave2; true" >/dev/null
sleep 1
r "rm -f $GATE /data/local/tmp/ptt.out /data/local/tmp/pt2.out"

echo "=== .text BEFORE ==="
a "md5sum $BIN"

# Started parked, because 2000 unhooked calls finish in under a second and `pidof`
# cannot answer in time -- which presented as an empty pid and `SEIZE: No such process`.
r "mkfifo $GATE"
r "nohup $BIN 2000 </dev/null > /data/local/tmp/ptt.out 2>&1 &" >/dev/null
for i in $(seq 1 20); do
  a "cat /data/local/tmp/ptt.out" | grep -q WARMUP && break
  sleep 1
done

VS=$(aarch64-linux-gnu-nm pt_target | awk '$3=="victim"{print $1}')
PID=$(a "pidof pt_target" | tr -d '\r' | awk '{print $1}')
RANGE=$(r "grep 'pt_target' /proc/$PID/maps")
# awk '{print $1}' on the LAST line, not cut -d- -f2: that keeps the `rw-p` column, and
# it is the bug this whole file is commented about.
LO=$(echo "$RANGE" | head -1 | cut -d' ' -f1 | cut -d- -f1)
HI=$(echo "$RANGE" | tail -1 | awk '{print $1}' | cut -d- -f2)
ENTRY=$(printf '%x\n' $((0x$LO + 0x$VS)))
echo "pid=$PID entry=$ENTRY victim_off=$VS target=[0x$LO,0x$HI)"

echo
echo "=== probe + gate together ==="
r "nohup $PROBE $PID $ENTRY 0xfeed0000cafe 0x$LO 0x$HI --enter > /data/local/tmp/pt2.out 2>&1 &
   ( sleep 1; echo go > $GATE ) &
   wait"

echo
echo "=== probe ==="
a "cat /data/local/tmp/pt2.out"

echo
echo "=== returns rewritten ==="
a "grep -c ONLEAVE_LANDED /data/local/tmp/ptt.out"
a "grep -n CALLS /data/local/tmp/ptt.out"
a "head -6 /data/local/tmp/ptt.out"

echo
echo "=== .text AFTER ==="
a "md5sum $BIN"
r "pkill -9 -f pt_target; pkill -9 -f onleave2; true" >/dev/null
