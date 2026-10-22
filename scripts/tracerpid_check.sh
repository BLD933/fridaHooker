#!/bin/sh
# Is a ptrace attach VISIBLE, read while the stop is actually held?
#
# THE FIRST VERSION OF THIS CONCLUDED "INVISIBLE", AND IT WAS SAMPLING TOO LATE.
#
# pt_fpsimd seizes, reads, writes and detaches in milliseconds. The check did
#
#     nohup pt_fpsimd $PID & ; sleep 1 ; grep TracerPid /proc/$PID/status
#
# and got `TracerPid: 0`, which was reported as "a ptrace attach is invisible on this
# device". By the time the grep ran the tracer had already detached, so the thread was
# genuinely running and the number was genuinely zero -- and the conclusion drew the right
# answer from a check that could not have detected the opposite. That is the whole class
# of error this project keeps paying for: looked-and-saw-nothing reported as found-nothing.
#
# Two things are now fixed, both of them about WHERE the reading happens:
#
#   1. `--hold 8` keeps the stop open for eight seconds, so the reader is guaranteed to be
#      looking while the tracer is attached. A hold placed after the detach would prove
#      nothing at all.
#
#   2. BOTH /proc/<pid>/status AND /proc/<pid>/task/<tid>/status are read, per the review's
#      point that procfs reports the THREAD GROUP LEADER's state and tracer from
#      /proc/<tgid>/status. A single-threaded target makes those the same file, which is
#      precisely why reading only one of them cannot distinguish "hidden" from "looked at
#      the wrong thread". pt_spin is single-threaded so this run cannot separate those two
#      cases -- it can only answer whether the attach is visible AT ALL, and that is what
#      it reports.
DEV=R9YRB07CKZH
. "$(dirname "$0")/devenv.sh"

# PUSH FIRST. This script's first version rebuilt nothing and pushed nothing, so it ran
# whatever pt_fpsimd happened to be on the device -- which is how a freshly-added
# `--hold` flag and a freshly-added self-check line both went missing from the output
# while the source plainly contained both. An out-of-tree binary is not a small problem:
# it is a script reporting on a version of the code that no longer exists, and the report
# is entirely fluent. The Makefile carries the same note about the other probes.
adb -s "$DEV" push bin/pt_fpsimd /data/local/tmp/pt_fpsimd >/dev/null
adb -s "$DEV" push bin/pt_spin /data/local/tmp/pt_spin >/dev/null
a "chmod 755 /data/local/tmp/pt_fpsimd /data/local/tmp/pt_spin"

r "
pkill -9 -f pt_spin 2>/dev/null
pkill -9 -f pt_fpsimd 2>/dev/null
sleep 1
rm -f /data/local/tmp/ptt.out /data/local/tmp/fp.out
nohup /data/local/tmp/pt_spin </dev/null > /data/local/tmp/ptt.out 2>&1 &
i=0
while [ \$i -lt 20 ]; do grep -q VICTIM= /data/local/tmp/ptt.out 2>/dev/null && break; sleep 1; i=\$((i+1)); done
SP=\$(grep -o 'PID=[0-9]*' /data/local/tmp/ptt.out | head -1 | cut -d= -f2)
echo \"pt_spin pid=\$SP  threads=\$(ls /proc/\$SP/task | wc -l)\"
echo
echo '=== BEFORE any tracer ==='
echo \"  /proc/\$SP/status:            \$(grep -E 'State|TracerPid' /proc/\$SP/status | tr -s ' ' | tr '\n' ' ')\"
echo \"  /proc/\$SP/task/\$SP/status:  \$(grep -E 'State|TracerPid' /proc/\$SP/task/\$SP/status | tr -s ' ' | tr '\n' ' ')\"

echo
echo '=== ATTACHED, stop held for 8s, read-only ==='
nohup /data/local/tmp/pt_fpsimd \$SP --hold 8 --read-only > /data/local/tmp/fp.out 2>&1 &
sleep 2
echo '  --- the tracer says it is holding ---'
head -2 /data/local/tmp/fp.out
echo
echo '  --- DURING the hold ---'
echo \"  /proc/\$SP/status:            \$(grep -E 'State|TracerPid' /proc/\$SP/status | tr -s ' ' | tr '\n' ' ')\"
echo \"  /proc/\$SP/task/\$SP/status:  \$(grep -E 'State|TracerPid' /proc/\$SP/task/\$SP/status | tr -s ' ' | tr '\n' ' ')\"
echo \"  /proc/\$SP/wchan:             \$(cat /proc/\$SP/wchan 2>/dev/null)\"
echo
echo '  --- and from a NON-root shell, which is where AppDome would look ---'
grep -E 'State|TracerPid' /proc/\$SP/status
echo
wait
echo '  --- AFTER detach ---'
echo \"  /proc/\$SP/status:            \$(grep -E 'State|TracerPid' /proc/\$SP/status | tr -s ' ' | tr '\n' ' ')\"
pkill -9 -f pt_spin
"
