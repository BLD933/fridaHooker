#!/bin/sh
# .text-free onLeave: start the tracer from a marker, not a timer.
#
# md5 the executable before and after, so "nothing was written to .text" is a
# measurement rather than a claim.
#
# THE TIMER IS WHAT KEEPS LOSING. The target's loop is 2,000,000 calls of a few
# instructions and is over in under a second, so every adb round trip -- pidof,
# /proc/PID/maps, anything -- comes back after the process has gone:
#
#     PID=[]
#     grep: /proc//maps: No such file or directory
#
# and an empty entry address once left the probe being handed its own retval as the
# address to hook (`entry=0xfeed0000cafe`). An unbounded loop has the mirror problem: it
# is running, but the tracer's own setup is what has to happen first, and nothing
# sequences those two.
#
# So the target's loop runs UNTIL THE HOOK LANDS, and the tracer is started from the
# marker the target prints when it enters that loop. The wait for the marker is a grep,
# which is a round trip -- but a round trip that returns WHENEVER the loop starts, rather
# than one that races a 400ms window.
#
# The target reports its own pid and addresses (fact 2 means it cannot be asked), and the
# arithmetic is done HERE because the device shell cannot: toybox $(( )) rejected
# `0x5f0853f000 + 0000000000001a70`, `printf "%d" 0x5716bca000` truncated to 32 bits, and
# bash on the host rejects `0x5dc750b000 + 0000000000001980` without the 0x.
DEV=R9YRB07CKZH
. "$(dirname "$0")/devenv.sh"
BIN=/data/local/tmp/pt_spin
PROBE=/data/local/tmp/onleave2
OUT=/data/local/tmp/pt2.out
TGT=/data/local/tmp/ptt.out

adb -s "$DEV" push bin/onleave2 "$PROBE" >/dev/null
adb -s "$DEV" push bin/pt_spin "$BIN" >/dev/null
a "chmod 755 $PROBE $BIN"

echo "=== .text BEFORE ==="
a "md5sum $BIN"

# One device-side script for the whole run: start, read its self-reported address, wait
# for CALLING, start the tracer, wait for it.
START=$(r '
pkill -9 -f pt_spin 2>/dev/null
pkill -9 -f onleave2 2>/dev/null
rm -f /data/local/tmp/pt_stop '"$OUT"' '"$TGT"'
sleep 1
nohup '"$BIN"' </dev/null > '"$TGT"' 2>&1 &

# The target prints its own pid and addresses; nothing can ask it for them in time.
i=0
while [ $i -lt 30 ]; do
  grep -q VICTIM= '"$TGT"' 2>/dev/null && break
  sleep 1; i=$((i+1))
done
grep -o "BASE=0x[0-9a-f]*" '"$TGT"' | head -1
grep -o "VICTIM=0x[0-9a-f]*" '"$TGT"' | head -1
grep -o "PID=[0-9]*" '"$TGT"' | head -1

# Wait for the loop to actually start. THEN start the tracer, so the tracer is attaching
# to a running thread -- the only condition this device allows (pt_reach.c: fourteen
# single-steps from a running thread; endless stops at one libc address from a blocked one).
i=0
while [ $i -lt 30 ]; do
  grep -q "^CALLING" '"$TGT"' 2>/dev/null && break
  sleep 1; i=$((i+1))
done
echo "LOOP_STARTED"
')

PID=$(echo "$START" | sed -n 's/^PID=\([0-9]*\).*/\1/p')
LO=$(echo "$START" | sed -n 's/^BASE=\(0x[0-9a-f]*\).*/\1/p')
ENTRY=$(echo "$START" | sed -n 's/^VICTIM=\(0x[0-9a-f]*\).*/\1/p')
echo "pid=$PID entry=$ENTRY base=$LO  loop_started=$(echo "$START" | grep -c LOOP_STARTED)"
[ -n "$ENTRY" ] || { echo "no entry address"; a "cat $TGT"; exit 1; }

# The walk bound: the binary's own mappings, taken now while the process is alive.
RANGE=$(r "grep pt_spin /proc/$PID/maps 2>/dev/null")
HI=$(echo "$RANGE" | tail -1 | awk '{print $1}' | cut -d- -f2)
[ -n "$HI" ] || HI=$(printf '%x\n' $((LO + 0x10000)))
echo "range=[$LO,0x$HI)"

r "nohup '"$PROBE"' $PID $ENTRY 0xfeed0000cafe $LO 0x$HI --enter > '"$OUT"' 2>&1 &"

# The loop ends when the hook lands; if it has not after 40s, stop it so the run ends.
sleep 40
r "touch /data/local/tmp/pt_stop" >/dev/null 2>&1
sleep 3

echo
echo "=== probe ==="
a "cat $OUT"

echo
echo "=== target ==="
a "cat $TGT"

echo
echo "=== .text AFTER ==="
a "md5sum $BIN"
r "pkill -9 -f pt_spin; pkill -9 -f onleave2; true" >/dev/null
