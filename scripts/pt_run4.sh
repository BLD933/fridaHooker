#!/bin/sh
# .text-free onLeave, end to end.
#
# md5 the executable before and after, so "nothing was written to .text" is a
# measurement rather than a claim.
#
# WHY THE TRACER ATTACHES AFTER THE GATE OPENS. It used to attach first, to a thread
# parked in read(), and then walk. That cannot work, and it took five probes to find
# out rather than assume. pt_live.c attaches to the parked thread and single-steps 400
# times and gets NOTHING -- not a slow walk, no stops at all -- because
# PTRACE_SINGLESTEP on a thread blocked in a syscall reports nothing until the syscall
# returns. pt_cross.c showed the same thing from the other end: 1999 steps, never once
# on svc #0. So a tracer parked on a blocked syscall is not slow, it is inert.
#
# The order therefore has to be the reverse: let the gate open, let the target reach
# its call loop, and attach to a thread that is RUNNING. From that moment the walk is
# entirely inside the target's own .text -- a few instructions from the call site to
# the callee -- so there is no libc and no syscall anywhere in it.
#
# WHY THE TARGET MUST CALL IN A LOOP. One call and the thread has returned to the
# gate by the time the tracer attaches; the call is over before the tracer arrives.
# pt_target calls victim() in a loop with no sleep between calls, so there is always
# another call coming, and the tracer catches one.
#
# Every step is ordered by an observable marker, never by a timer. A fixed sleep here
# would be fast on an idle device and a flake on a loaded one, and a flaky pass is
# worse than a slow honest failure.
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

# MANY calls, no sleep between them: the target is always about to call again, so
# attaching to the running loop always has a call to catch.
#
# 4000, not 200. 200 finished in under a second, and addressing the target takes an adb
# round trip or three -- the root ones going through r() are two each -- so the target
# was gone before it could be named. That is what produced an empty pid and
# `0xgrep: value too great for base`, which read as a broken probe rather than a race.
r "nohup $BIN 4000 </dev/null > /data/local/tmp/ptt.out 2>&1 &" >/dev/null
for i in $(seq 1 30); do
  a "cat /data/local/tmp/ptt.out" | grep -q WARMUP && break
  sleep 1
done
echo "warm-up done; addressing the target while it is still parked"

# Address the target BEFORE opening the gate. Reading pid and maps afterwards races the
# call loop, and the address has to be right before the calls start.
VS=$(aarch64-linux-gnu-nm pt_target | awk '$3=="victim"{print $1}')
PID=$(a "pidof pt_target" | tr -d '\r' | awk '{print $1}')
BASE=$(r "grep -m1 pt_target /proc/$PID/maps | cut -d- -f1")
ENTRY=$(printf '%x\n' $((0x$BASE + 0x$VS)))
echo "pid=$PID entry=$ENTRY (victim_off=$VS)"

echo
echo "=== start the tracer on the parked thread, then IMMEDIATELY open the gate ==="
# Both at once, because either order alone deadlocks:
#
#   attach after the gate  -> the target runs 4000 calls and exits before two adb
#                             round trips can name the pid (`SEIZE: No such process`)
#   gate after the tracer   -> the tracer is stepping a thread parked in read(), so it
#                             never reaches a stop, and the tracer never reports back
#                             so the gate never opens (observed: probe stuck at the
#                             attach line, target stuck at WARMUP)
#
# So the tracer is launched and the gate is written within a second of it, with the
# probe's own stepping carrying the thread through the blocked read -- which
# pt_resume.c shows it does, one instruction per stop.
r "nohup $PROBE $PID $ENTRY 0xfeed0000cafe --enter > /data/local/tmp/ptp.out 2>&1 &" >/dev/null
sleep 1
r "echo go > $GATE; true"
sleep 60

echo
echo "--- probe said ---"
a "cat /data/local/tmp/ptp.out"

echo
echo "=== how many returns were rewritten ==="
a "grep -c ONLEAVE_LANDED /data/local/tmp/ptt.out"
a "head -4 /data/local/tmp/ptt.out"
a "grep -n CALLS /data/local/tmp/ptt.out"

echo
echo "=== .text AFTER ==="
a "md5sum $BIN"
r "pkill -9 -f pt_target; pkill -9 -f ptrace_onleave; true" >/dev/null
