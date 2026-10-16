#!/bin/sh
# Is a ptrace attach visible in /proc/<pid>/status, while it is held?
#
# The review's risk A. AppDome's integrity thread watches TracerPid, and the whole ptrace
# route rests on that number staying where the game expects it. A DETACHED tracer leaves
# no trace, so the only window that matters is the one while a tracer holds the thread --
# which is also the window in which the .text-free hook is doing its work.
#
# pt_spin is used rather than the game so this runs without anything else, and so the
# answer is about ptrace on this kernel rather than about one process's behaviour.
DEV=R9YRB07CKZH
. ./devenv.sh

r "
pkill -9 -f pt_spin 2>/dev/null
pkill -9 -f pt_fpsimd 2>/dev/null
sleep 1
rm -f /data/local/tmp/ptt.out /data/local/tmp/fp.out
nohup /data/local/tmp/pt_spin </dev/null > /data/local/tmp/ptt.out 2>&1 &
i=0
while [ \$i -lt 20 ]; do grep -q VICTIM= /data/local/tmp/ptt.out 2>/dev/null && break; sleep 1; i=\$((i+1)); done
SP=\$(grep -o 'PID=[0-9]*' /data/local/tmp/ptt.out | head -1 | cut -d= -f2)
echo \"pt_spin pid=\$SP\"
echo
echo '--- BEFORE any tracer ---'
grep -E 'State|TracerPid' /proc/\$SP/status
echo
echo '--- WHILE a tracer holds the thread (pt_fpsimd seizes, reads, writes, detaches) ---'
nohup /data/local/tmp/pt_fpsimd \$SP > /data/local/tmp/fp.out 2>&1 &
sleep 1
grep -E 'State|TracerPid' /proc/\$SP/status
echo
echo '--- the tracer own report ---'
wait
cat /data/local/tmp/fp.out
echo
echo '--- AFTER detach ---'
grep -E 'State|TracerPid' /proc/\$SP/status
pkill -9 -f pt_spin
"
