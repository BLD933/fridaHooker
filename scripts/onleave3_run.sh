#!/bin/sh
# .text-free onLeave, whole run on the device.
#
# Three things had to be arranged before any of it worked, and each one is a comment
# where it is used:
#
#   - the target must be RUNNING when the tracer attaches (pt_reach.c: the walk out of
#     libc is fourteen steps when the thread is stepping, and 8.3 million when it is
#     parked in a blocking read)
#   - the whole run must be ONE device-side script, because a host round trip between
#     addressing the target and attaching loses to 2000 unhooked calls
#   - the address arithmetic must NOT happen in the device shell: toybox $(( )) rejected
#     `$((0x5f0853f000 + 0000000000001a70))` with `bad number '0000000000001a70'`, so
#     the base is converted here and only the addition is asked of it, in decimal
#
# md5 the executable before and after, so "nothing was written to .text" is a
# measurement rather than a claim.
DEV=172.32.1.94:5555
. "$(dirname "$0")/devenv.sh"
BIN=/data/local/tmp/pt_target
PROBE=/data/local/tmp/onleave2
OUT=/data/local/tmp/pt2.out
TGT=/data/local/tmp/ptt.out

adb -s "$DEV" push bin/onleave2 "$PROBE" >/dev/null
adb -s "$DEV" push bin/pt_target "$BIN" >/dev/null
a "chmod 755 $PROBE $BIN"

echo "=== .text BEFORE ==="
a "md5sum $BIN"

VS=$(aarch64-linux-gnu-nm pt_target | awk '$3=="victim"{print $1}')


# NO GATE. The target runs straight into its call loop, so it is never parked -- and
# parking is what broke the hook: a thread blocked in read() cannot be single-stepped out
# on this device (1.3M and 8.3M stops, all at one bionic address, never reaching the
# target), while a running thread reaches it in fourteen (pt_reach.c). The loop's per-call
# usleep gives the tracer a moment to attach while the thread is stepping.
#
# The pid and maps are still read ON-DEVICE, because the host round trip for them loses to
# the loop. THE ADDRESS IS NOT COMPUTED THERE, though, twice over:
#
#   toybox $(( )) rejected `$((0x5f0853f000 + 0000000000001a70))` with
#     bad number '0000000000001a70'
#   and `printf "%d" 0x5716bca000` overflowed to a truncated base, so the entry came out
#     entry=16bcb980          (instead of 0x5716bbca000 + 6528)
#
# so the device sends its base back and the host does the addition in a language with
# 64-bit arithmetic. One extra round trip for the base is affordable; a wrong address is
# not.
START=$(r '
pkill -9 -f pt_target 2>/dev/null
pkill -9 -f onleave2 2>/dev/null
sleep 1
rm -f '"$OUT"' '"$TGT"'
nohup '"$BIN"' 3000 </dev/null > '"$TGT"' 2>&1 &
sleep 1
PID=$(pidof pt_target | awk "{print \$1}")
M=$(grep pt_target /proc/$PID/maps)
LO=$(echo "$M" | head -1 | cut -d" " -f1 | cut -d- -f1)
HI=$(echo "$M" | tail -1 | awk "{print \$1}" | cut -d- -f2)
echo "PID=$PID LO=0x$LO HI=0x$HI"
')

PID=$(echo "$START" | sed -n 's/.*PID=\([0-9]*\).*/\1/p')
LO=$(echo "$START" | sed -n 's/.*LO=\(0x[0-9a-f]*\).*/\1/p')
HI=$(echo "$START" | sed -n 's/.*HI=\(0x[0-9a-f]*\).*/\1/p')
# Both operands carry the 0x. bash's $(( )) will not add `0x5b13829000` to nm's bare
# `0000000000001980`:
#
#     0000000000001980: value too great for base
#
# which then left ENTRY empty and the probe was handed its own retval as the address:
#
#     entry=0xfeed0000cafe target=[0x5b1382d000,0)
ENTRY=$(printf '%x\n' $((LO + 0x$VS)))
echo "pid=$PID entry=$ENTRY range=[$LO,$HI) victim_off=$VS"
[ -n "$PID" ] || { echo "no pid"; exit 1; }

r "nohup '"$PROBE"' $PID $ENTRY 0xfeed0000cafe $LO $HI --enter > '"$OUT"' 2>&1 &"
sleep 60

echo
echo "=== probe ==="
a "cat $OUT"

echo
echo "=== returns rewritten ==="
a "grep -c ONLEAVE_LANDED $TGT"
a "grep -n CALLS $TGT"
a "head -6 $TGT"

echo
echo "=== .text AFTER ==="
a "md5sum $BIN"
