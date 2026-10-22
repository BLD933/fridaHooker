#!/bin/sh
# Risk B, honestly: which thread runs the engine?
#
# THE FIRST TWO VERSIONS PRODUCED NOTHING, for two different reasons that both looked
# like "no thread is busy":
#
#   1. Field numbering. /proc/<pid>/task/<tid>/stat's utime/stime are fields 14/15 of the
#      WHOLE line, but the comm field can contain spaces and parens ("AdWorker(NG) #1"),
#      so `cut -d' ' -f12` reads the wrong field for most threads and every one of them
#      came out as 0. The fix is to split after the LAST ')' -- not the first, and not a
#      greedy sed, which is right for a closing paren and wrong for one inside a name.
#
#   2. r() cannot carry a multi-line loop. The helper writes the command to a file with
#      a heredoc, and a `for ... do ... done` spanning lines came back as
#      `syntax error: unexpected 'done'` from the DEVICE shell. So the loop is written to
#      a device file first and then run, and the arithmetic stays on the host.
#
# Both failures are silence. Silence and "nothing is running" are the same absence, which
# is the trap this whole investigation keeps falling into.
DEV=R9YRB07CKZH
. "$(dirname "$0")/devenv.sh"
PKG=com.miniclip.eightballpool
PID=$(a "pidof $PKG" | tr -d '\r' | awk '{print $1}')
echo "pid=$PID  threads=$(r "ls /proc/$PID/task | wc -l")"

# Write the sampler to the device as its own file, then run it.
cat > /tmp/hooks_sampler.sh <<'EOS'
PID=$1
for t in /proc/$PID/task/*; do
  st=$(cat "$t/stat" 2>/dev/null) || continue
  # After the LAST ')': everything from there is "state ppid pgrp ... utime stime ..."
  rest=${st##*") "}
  u=$(echo "$rest" | cut -d' ' -f12)
  s=$(echo "$rest" | cut -d' ' -f13)
  echo "$((u+s)) $(basename $t)"
done
EOS
adb -s "$DEV" push /tmp/hooks_sampler.sh /data/local/tmp/hooks_sampler.sh >/dev/null
a "chmod 755 /data/local/tmp/hooks_sampler.sh"

snap() { r "sh /data/local/tmp/hooks_sampler.sh $PID" | sort -rn; }

echo
echo "=== snapshot 1: cumulative ticks, top 10 ==="
snap > /tmp/hooks_s1.txt
head -10 /tmp/hooks_s1.txt | while read -r t tid; do
    echo "  tid=$tid ticks=$t  $(r "cat /proc/$PID/task/$tid/comm 2>/dev/null")"
done
busy=$(awk '$1>0' /tmp/hooks_s1.txt | wc -l)
echo "  threads with ANY cpu time: $busy of $(wc -l < /tmp/hooks_s1.txt)"

echo
echo "=== snapshot 2, 4s later ==="
sleep 4
snap > /tmp/hooks_s2.txt
head -10 /tmp/hooks_s2.txt | while read -r t tid; do
    echo "  tid=$tid ticks=$t  $(r "cat /proc/$PID/task/$tid/comm 2>/dev/null")"
done

echo
echo "=== DELTA over those 4s: who is running NOW ==="
awk 'NR==FNR {a[$2]=$1; next} {d=$1-a[$2]; if (d>0) print d, $2}' \
    /tmp/hooks_s1.txt /tmp/hooks_s2.txt | sort -rn | head -10 | while read -r d tid; do
    echo "  tid=$tid  +$d ticks/4s  $(r "cat /proc/$PID/task/$tid/comm 2>/dev/null")"
done
echo "  (nothing above = no measurable CPU in 4s; the game is idle at a menu)"