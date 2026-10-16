#!/bin/sh
# Are the debug slots free, and is a bare rdwatch still functional?
#
# Why this matters to the previous run: rdmulti reported "not armed" for its last two
# sites, which is the signature of POOL EXHAUSTION -- arm64 has 6 execute breakpoints and
# something else already holds them. If the pool is full, EVERY zero in the engine sweep is
# explained without saying anything about the engine, and this becomes the seventh
# instance of the trap rather than a seventh finding.
#
# And the libc control was also zero, which has two possible causes that must be told
# apart: the pool is full, or MCRenderer simply does not call that libc offset. A full pool
# predicts BOTH are zero regardless of the address. So: check the pool, then re-probe.
DEV=R9YRB07CKZH
. ./devenv.sh
PKG=com.miniclip.eightballpool

echo "=== what the module has armed ==="
# The superkey is whatever predict_shot.py has, NOT the literal "su" -- passing su gives
# `KernelPatch supercall returned -1 (errno=1: Operation not permitted)`, which reads as
# "the module is not loaded" and is actually a wrong key.
SUKEY=$(grep -m1 '^SUKEY' predict_shot.py | sed 's/.*"\(.*\)".*/\1/')
r "KFRIDA_SUPERKEY=$SUKEY /data/local/tmp/kfrida_cli -m kfrida raw list_hw" | tail -5

echo
echo "=== detach everything and re-probe libc (the same address that just reported zero) ==="
r "KFRIDA_SUPERKEY=$SUKEY /data/local/tmp/kfrida_cli -m kfrida raw detach" | tail -2

PID=$(a "pidof $PKG" | tr -d '\r' | awk '{print $1}')
r "sh /data/local/tmp/hooks_sampler.sh $PID" > /tmp/h_t1.txt 2>/dev/null
sleep 2
r "sh /data/local/tmp/hooks_sampler.sh $PID" > /tmp/h_t2.txt 2>/dev/null
TID=$(awk 'NR==FNR{a[$2]=$1;next}{d=$1-a[$2]; if(d>m){m=d;t=$2}}END{print t}' \
        /tmp/h_t1.txt /tmp/h_t2.txt)
echo "tid=$TID name=$(r "cat /proc/$PID/task/$TID/comm")"

LIBC=$(r "grep 'libc.so' /proc/$PID/maps | awk '\$2 ~ /r-xp/ {print \$1}' | head -1 | cut -d- -f1)
LB=$(printf '%d' "0x$LIBC")
echo
echo "=== 4 libc offsets, sequential, pool now free ==="
for o in 0x800 0x1000 0x1800 0x2000; do
  A=$(printf '%x' $((LB + o)))
  printf '  libc+%-6s %s ... ' "$o" "$A"
  r "timeout 8 /data/local/tmp/rdwatch $TID $A 0x60003 5 4 2>&1" | grep -oE 'traps=[0-9]+|ERR[^ ]*|error[^ ]*' | tr '\n' ' '
  echo
done

echo
echo "=== and the engine's first 4 offsets again, same session ==="
LO=$(r "grep VHx1KJM /proc/$PID/maps | awk '\$2==\"r-xp\" {print \$1}' | head -1 | cut -d- -f1)
LD=$(printf '%d' "0x$LO")
for o in 0x1000 0x2000 0x3000 0x4000; do
  A=$(printf '%x' $((LD + o)))
  printf '  engine+%-5s %s ... ' "$o" "$A"
  r "timeout 8 /data/local/tmp/rdwatch $TID $A 0x60003 5 4 2>&1" | grep -oE 'traps=[0-9]+|ERR[^ ]*|error[^ ]*' | tr '\n' ' '
  echo
done
