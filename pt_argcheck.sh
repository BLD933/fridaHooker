#!/bin/sh
# What does the probe actually receive as argv? Prints it, then runs.
DEV=172.32.1.94:5555
. ./devenv.sh
BIN=/data/local/tmp/pt_target
GATE=/data/local/tmp/pt_gate

r "pkill -9 -f pt_target; true" >/dev/null
sleep 1
r "rm -f $GATE /data/local/tmp/ptt.out; mkfifo $GATE"
r "nohup $BIN 2000 </dev/null > /data/local/tmp/ptt.out 2>&1 &" >/dev/null
for i in $(seq 1 20); do a "cat /data/local/tmp/ptt.out" | grep -q WARMUP && break; sleep 1; done
PID=$(a "pidof pt_target" | tr -d '\r' | awk '{print $1}')
RANGE=$(r "grep 'pt_target' /proc/$PID/maps")
LO=$(echo "$RANGE" | head -1 | cut -d- -f1)
HI=$(echo "$RANGE" | tail -1 | cut -d- -f2)
echo "host sees: PID=$PID LO=[$LO] HI=[$HI]"

echo
echo "=== the exact command line, echoed by the device shell ==="
r "set -- 0x$LO 0x$HI 20000; echo \"argc-bits: 1=[\$1] 2=[\$2] 3=[\$3]\""
echo
echo "HI with the permissions suffix stripped: [$(echo "$HI" | awk '{print $1}')]"

echo
echo "=== what the probe sees when run that way ==="
r "echo go > $GATE; true"
sleep 1
r "/data/local/tmp/pt_reach $PID 0x$LO 0x$(echo "$HI" | awk '{print $1}') 200 2>&1 | head -8"
r "pkill -9 -f pt_target; true" >/dev/null
