#!/bin/sh
# Step 1: find a verified engine address. READ ONLY.
#
# The engine is 66MB of packed code with no symbols, so an address has to be FOUND rather
# than computed. Sweeping offsets and watching which ones report hits is the only honest
# route, and the sweep has to be coarse-to-fine: a physics loop is a few hundred bytes, so
# hitting it by a 4KB-stepped sweep is luck, and stepping the whole 66MB one breakpoint at
# a time would be 16,000 runs.
#
# THEREFORE: this does not guess offsets. It samples a spread of them in one device pass
# and reports which ones fire, using the CONTROL below to prove the probe can report zero.
#
# THE CONTROL IS THE POINT. A dead address past the mapping must report zero. If it reports
# hits, the probe is broken and every positive here is meaningless -- which is the seventh
# instance of the "looked and saw nothing, concluded nothing can happen" trap if it is
# skipped.
DEV=R9YRB07CKZH
. ./devenv.sh
PKG=com.miniclip.eightballpool

PID=$(a "pidof $PKG" | tr -d '\r' | awk '{print $1}')
echo "pid=$PID"
[ -n "$PID" ] || { echo "(game not running)"; exit 0; }

# The engine thread, by CPU delta -- never hardcoded, it changes every launch.
r "sh /data/local/tmp/hooks_sampler.sh $PID" > /tmp/h_t1.txt 2>/dev/null
sleep 2
r "sh /data/local/tmp/hooks_sampler.sh $PID" > /tmp/h_t2.txt 2>/dev/null
TID=$(awk 'NR==FNR{a[$2]=$1;next}{d=$1-a[$2]; if(d>m){m=d;t=$2}}END{print t}' \
        /tmp/h_t1.txt /tmp/h_t2.txt)
echo "busiest tid=$TID  name=$(r "cat /proc/$PID/task/$TID/comm 2>/dev/null")"

# Engine range, straight from the kernel.
r "cat /proc/$PID/maps" | grep -F "$(r "grep -c VHx1KJM /proc/$PID/maps" >/dev/null; echo VHx1KJM)" \
  | awk '$2=="r-xp" {print $1}' | head -1 | tr -d '-' > /dev/null
LO=$(r "grep VHx1KJM /proc/$PID/maps | awk '\$2==\"r-xp\" {print \$1}' | head -1 | cut -d- -f1")
HI=$(r "grep VHx1KJM /proc/$PID/maps | awk '\$2==\"r-xp\" {print \$1}' | head -1 | cut -d- -f2")
LO_DEC=$(printf '%d' "0x$LO"); HI_DEC=$(printf '%d' "0x$HI")
SIZE=$((HI_DEC-LO_DEC))
echo "engine [0x$LO,0x$HI)  $((SIZE/1048576)) MB"

adb -s "$DEV" push rdwatch_arm64 /data/local/tmp/rdwatch >/dev/null
a "chmod 755 /data/local/tmp/rdwatch"

# Candidates: 4KB-aligned offsets spread across the mapping. Four per run, because each
# rdwatch run occupies the breakpoint for its whole window.
OFFS="0x1000 0x100000 0x1000000 0x2000000"

echo
echo "=== candidates ==="
for o in $OFFS; do
    A=$(printf '%x' $((LO_DEC + o)))
    printf '  offset %-10s addr %s ... ' "$o" "$A"
    r "timeout 6 /data/local/tmp/rdwatch $TID $A 0x60003 4 4 2>&1" | \
        grep -E 'HITS|traps|no |ERR|error' | head -2 | tr '\n' ' '
    echo
done

echo
echo "=== CONTROL: an address PAST the mapping (must be zero) ==="
DEAD=$(printf '%x' $((HI_DEC + 0x100000)))
echo "  dead addr $DEAD  (+1MB past the end of the engine)"
r "timeout 6 /data/local/tmp/rdwatch $TID $DEAD 0x60003 4 4 2>&1" | head -6
