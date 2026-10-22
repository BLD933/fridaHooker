#!/bin/sh
# .text-free onLeave, verified.
#
# Two checks, because either alone is satisfiable by accident:
#
#   1. THE MAPPED TEXT, not the file. `md5sum` of the binary on disk is the wrong object:
#      a hook patches a RUNNING process, and a mapped page can differ from the file while
#      both are "correct" for different moments. So the r-xp range is read out of
#      /proc/<pid>/mem before and after. That is the claim "nothing was written to .text"
#      actually rests on, and the file's md5 cannot stand in for it.
#
#   2. REPRODUCIBILITY. A hook that lands once, by accident, is not a mechanism. Two runs,
#      both landing.
#
# THE ONE SYSCALL IN THE TARGET IS BEFORE ITS LOOP, not in it, and the loop has none: a
# thread blocked in a syscall cannot be single-stepped out on this device (1.08M, 1.23M
# and 8.3M stops at one bionic address, in separate runs), while a running thread reaches
# the target in fourteen single-steps (pt_reach.c). So the target reports its own pid and
# addresses, sleeps briefly, and then spins on calls until the hook lands.
DEV=R9YRB07CKZH
. "$(dirname "$0")/devenv.sh"
BIN=/data/local/tmp/pt_spin
PROBE=/data/local/tmp/onleave2
OUT=/data/local/tmp/pt2.out
TGT=/data/local/tmp/ptt.out

adb -s "$DEV" push bin/onleave2 "$PROBE" >/dev/null
adb -s "$DEV" push bin/pt_spin "$BIN" >/dev/null
adb -s "$DEV" push bin/pt_text /data/local/tmp/pt_text >/dev/null
a "chmod 755 $PROBE $BIN /data/local/tmp/pt_text"

# The r-xp page of the target, hashed through /proc/<pid>/mem by pt_text -- which reports
# HOW MANY BYTES it read, so a short read is visible rather than being two hashes of
# nothing comparing equal. The earlier `dd | md5sum` version hashed 0 bytes on both sides
# and printed TEXT UNCHANGED, because `printf '%d' 0x62d0771a38` is not valid in toybox:
#
#     mapped r-xp md5 BEFORE: printf:
#     d41d8cd98f00b204e9800998ecf8427e      <- md5 of the empty string
#     TEXT UNCHANGED
textmd5() {
    r "/data/local/tmp/pt_text $1 $2 4096 2>&1"
}

one_run() {
    r "
pkill -9 -f pt_spin 2>/dev/null
pkill -9 -f onleave2 2>/dev/null
rm -f /data/local/tmp/pt_stop $OUT $TGT
sleep 1
nohup $BIN </dev/null > $TGT 2>&1 &
i=0
while [ \$i -lt 30 ]; do grep -q VICTIM= $TGT 2>/dev/null && break; sleep 1; i=\$((i+1)); done
grep -o 'PID=[0-9]*' $TGT | head -1
i=0
while [ \$i -lt 30 ]; do grep -q '^CALLING' $TGT 2>/dev/null && break; sleep 1; i=\$((i+1)); done
echo LOOP_STARTED
"
}

run_n=${1:-2}

n=1
while [ $n -le $run_n ]; do
    echo "############ RUN $n ############"
    START=$(one_run)
    PID=$(echo "$START" | sed -n 's/^PID=\([0-9]*\).*/\1/p')
    ENTRY=$(r "grep -o 'VICTIM=0x[0-9a-f]*' $TGT | head -1" | sed 's/.*\(0x[0-9a-f]*\).*/\1/')
    LO=$(r "grep -o 'BASE=0x[0-9a-f]*' $TGT | head -1" | sed 's/.*\(0x[0-9a-f]*\).*/\1/')
    HI=$(r "grep pt_spin /proc/$PID/maps 2>/dev/null | tail -1 | awk '{print \$1}' | cut -d- -f2")
    [ -n "$HI" ] || HI=$(printf '%x\n' $((LO + 0x10000)))
    echo "pid=$PID entry=$ENTRY range=[$LO,0x$HI) loop=$(echo "$START" | grep -c LOOP_STARTED)"

    BEFORE=$(textmd5 "$PID" "${LO}")
    echo "mapped r-xp BEFORE: $BEFORE"

    r "nohup $PROBE $PID $ENTRY 0xfeed0000cafe $LO 0x$HI --enter > $OUT 2>&1 &"
    sleep 35

    echo "--- probe ---"
    a "grep -E 'RETURN POINT|CALL SITE|ON-ENTER|captured lr|callee returned|ON-LEAVE|OK:|rc=' $OUT"
    echo "--- target ---"
    a "grep -E 'ONLEAVE_LANDED|ONLEAVE_MISSED|STOP_FILE' $TGT"

    AFTER=$(textmd5 "$PID" "${LO}")
    echo "mapped r-xp AFTER:  $AFTER"
    # Both sides must be full reads: `bytes=4096/4096`. A short read on either means the
    # check did not run, and two hashes of nothing comparing equal proves nothing.
    case "$BEFORE" in bytes=4096/4096*) ;; *) echo "!!! BEFORE was a short read";; esac
    case "$AFTER"  in bytes=4096/4096*) ;; *) echo "!!! AFTER was a short read";; esac
    if [ "$BEFORE" = "$AFTER" ]; then
        echo "TEXT UNCHANGED (4096 bytes of the mapped r-xp, hashed on both sides)"
    else
        echo "!!! TEXT CHANGED !!!"
    fi
    r "pkill -9 -f pt_spin; pkill -9 -f onleave2; true" >/dev/null
    n=$((n+1))
done
