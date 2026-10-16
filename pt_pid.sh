#!/bin/sh
# pidof finds pt_target but not pt_spin. Why?
DEV=172.32.1.94:5555
. ./devenv.sh

r '
pkill -9 -f pt_spin 2>/dev/null
sleep 1
rm -f /data/local/tmp/ptt.out
nohup /data/local/tmp/pt_spin </dev/null > /data/local/tmp/ptt.out 2>&1 &
sleep 1
'
echo "=== what ps calls it ==="
r "ps -A -o PID,NAME | grep -i spin"
echo "=== pidof variants ==="
r "echo pidof_pt_spin=[$(pidof pt_spin)]"
r "echo pidof_spin=[$(pidof spin)]"
r "echo pidof_full=[$(pidof /data/local/tmp/pt_spin)]"
r "echo pidof_sbin=[$(pidof sbin/pt_spin)]"
echo "=== is it alive at all? ==="
r "cat /data/local/tmp/ptt.out"
