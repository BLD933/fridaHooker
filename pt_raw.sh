#!/bin/sh
# What did the device actually print? Parsing it blind is how `pid=` ended up empty.
DEV=172.32.1.94:5555
. ./devenv.sh
BIN=/data/local/tmp/pt_spin
TGT=/data/local/tmp/ptt.out

r '
pkill -9 -f pt_spin 2>/dev/null
sleep 1
rm -f '"$TGT"'
nohup '"$BIN"' </dev/null > '"$TGT"' 2>&1 &
i=0
while [ $i -lt 20 ]; do
  grep -q PARKING '"$TGT"' 2>/dev/null && break
  sleep 1; i=$((i+1))
done
PID=$(pidof pt_spin | awk "{print \$1}")
echo "PID=[$PID]"
echo "pidof raw=[$(pidof pt_spin)]"
M=$(grep pt_spin /proc/$PID/maps)
echo "maps first=[$(echo "$M" | head -1)]"
echo "PID2=$PID"
' | cat -A | head -20
