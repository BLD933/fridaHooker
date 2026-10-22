#!/bin/sh
# Step 1a: THE POSITIVE CONTROL. Does the probe work against the game at all?
#
# The first sweep of the engine returned traps=0 for all four candidate offsets -- and
# traps=0 for the dead control too. Four zeros and a fifth zero is a probe that reports
# nothing, not a code region that executes nothing, and the two are indistinguishable from
# the output alone.
#
# So before believing ANY negative from this probe, it has to produce a positive against
# something known to run. /proc/PID/task/<tid>/stat is not code. But rdmulti can arm
# several addresses at once, so this does two things in one device pass:
#
#   1. probes a spread of engine offsets and reports which fire, and
#   2. separately, confirms the probe's plumbing by arming MANY addresses at once -- if the
#      device accepts and counts them, the mechanism works and the zeros above are about
#      the addresses, not the mechanism.
#
# The second is the control that makes the first interpretable. Without it, "no hits" is
# what a broken probe looks like, and that is the trap this plan exists to avoid.
DEV=R9YRB07CKZH
. "$(dirname "$0")/devenv.sh"
PKG=com.miniclip.eightballpool

PID=$(a "pidof $PKG" | tr -d '\r' | awk '{print $1}')
echo "pid=$PID"
[ -n "$PID" ] || { echo "(game not running)"; exit 1; }

r "sh /data/local/tmp/hooks_sampler.sh $PID" > /tmp/h_t1.txt 2>/dev/null
sleep 2
r "sh /data/local/tmp/hooks_sampler.sh $PID" > /tmp/h_t2.txt 2>/dev/null
TID=$(awk 'NR==FNR{a[$2]=$1;next}{d=$1-a[$2]; if(d>m){m=d;t=$2}}END{print t}' \
        /tmp/h_t1.txt /tmp/h_t2.txt)
echo "engine tid=$TID name=$(r "cat /proc/$PID/task/$TID/comm")"

LO=$(r "grep VHx1KJM /proc/$PID/maps | awk '\$2==\"r-xp\" {print \$1}' | head -1 | cut -d- -f1")
HI=$(r "grep VHx1KJM /proc/$PID/maps | awk '\$2==\"r-xp\" {print \$1}' | head -1 | cut -d- -f2")
LO_DEC=$(printf '%d' "0x$LO")
echo "engine [0x$LO,0x$HI)"

echo
echo "=== control 1: 8 addresses at once, spread across the mapping ==="
echo "    (if the device arms and counts these, the probe's plumbing works)"
ADDRS=""
for o in 0x1000 0x2000 0x100000 0x300000 0x1000000 0x2000000 0x3000000 0x4000000; do
    ADDRS="$ADDRS $(printf '%x' $((LO_DEC + o)))"
done
echo "    addrs:$ADDRS"
r "timeout 12 /data/local/tmp/rdmulti $TID 8 $ADDRS 0x60003 6 2 2>&1" | tail -15

echo
echo "=== control 2: a KNOWN-GOOD address -- an exported libc function the game calls ==="
echo "    (if even this is zero, the probe is not measuring the game at all)"
# Any address in the game's own libc TEXT will be executed by malloc/printf during a frame.
LIBC=$(r "grep 'libc.so' /proc/$PID/maps | awk '\$2 ~ /r-xp/ {print \$1}' | head -1")
echo "    libc r-xp: $LIBC"
if [ -n "$LIBC" ]; then
    LB=$(printf '%d' "0x${LIBC%%-*}")
    r "timeout 10 /data/local/tmp/rdwatch $TID $(printf '%x' $((LB+0x1000))) 0x60003 6 4 2>&1" | tail -5
fi
