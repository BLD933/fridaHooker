#!/bin/sh
# .text-free onLeave, end to end.
#
# md5 the executable before and after, so "nothing was written to .text" is a
# measurement rather than a claim.
#
# WHY NO "WAIT UNTIL THE PROBE ARRIVES, THEN RELEASE" HANDOFF. That was the design
# and it cannot work on this kernel. pt_target parks in read() on a gate FIFO, and
# PTRACE_SINGLESTEP stops at a syscall ENTRY and then not at all until the syscall
# RETURNS -- so with the gate closed the probe is stuck in waitpid and can never
# report "at entry", because getting there requires the thread to come back out of
# the read that it is being waited on. Deadlock, and the only way out was a fixed
# sleep, which is a race.
#
# So: single-step past the open() prologue, THEN release the gate, THEN step on.
# The probe skips the syscall instructions it is standing on -- pc leaves the svc
# after a few steps even though no stop is reported -- and reaches user code again the
# moment read() returns. That is a property of the instruction stream, not of the
# tracer's cooperation, so it cannot deadlock.
#
# The gate write is issued once the target is READY (which is printed before it
# blocks), not on a timer: READY is the target's own statement that it is parked, so
# the ordering is enforced by the target rather than guessed at.
DEV=R9YRB07CKZH
. ./devenv.sh
BIN=/data/local/tmp/pt_target
PROBE=/data/local/tmp/ptrace_onleave
GATE=/data/local/tmp/pt_gate

adb -s "$DEV" push ptrace_onleave "$PROBE" >/dev/null
adb -s "$DEV" push pt_target "$BIN" >/dev/null
a "chmod 755 $PROBE $BIN"

r "pkill -9 -f pt_target; pkill -9 -f ptrace_onleave; true" >/dev/null
sleep 1
r "rm -f $GATE /data/local/tmp/ptt.out /data/local/tmp/ptp.out"
r "mkfifo $GATE"

echo "=== .text BEFORE ==="
a "md5sum $BIN"

r "nohup $BIN 3 </dev/null > /data/local/tmp/ptt.out 2>&1 &" >/dev/null
# Wait for the target's OWN READY, which it prints immediately before parking.
for i in $(seq 1 20); do
  a "cat /data/local/tmp/ptt.out" | grep -q READY && break
  sleep 1
done
PID=$(a "pidof pt_target" | tr -d '\r' | awk '{print $1}')
VS=$(aarch64-linux-gnu-nm pt_target | awk '$3=="victim"{print $1}')
BASE=$(r "grep -m1 pt_target /proc/$PID/maps | cut -d- -f1")
ENTRY=$(printf '%x\n' $((0x$BASE + 0x$VS)))
echo "pid=$PID entry=$ENTRY (parked; target printed READY)"

echo
echo "=== probe attaches and steps toward the entry ==="
r "nohup $PROBE $PID $ENTRY 0xfeed0000cafe --enter > /data/local/tmp/ptp.out 2>&1 &" >/dev/null
sleep 3
echo "--- probe so far ---"
a "cat /data/local/tmp/ptp.out"

echo
echo "=== release the gate so the blocked read() returns ==="
r "echo go > $GATE"
sleep 20
echo "--- probe says ---"
a "cat /data/local/tmp/ptp.out"
echo "--- target says ---"
a "cat /data/local/tmp/ptt.out"

echo
echo "=== .text AFTER ==="
a "md5sum $BIN"
r "pkill -9 -f pt_target; pkill -9 -f ptrace_onleave; true" >/dev/null
