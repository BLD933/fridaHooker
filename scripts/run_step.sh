#!/bin/sh
# run_step.sh — fire a shot and trap the game's full physics step.
#
# Usage: run_step.sh <mode> <bl_addr_hex> <step_addr_hex> <pid> <tid>
# Addresses and ids are passed in because the device shell cannot do 64-bit
# arithmetic ($(( )) wraps 0x74ce65b000+0x3a958a8 to fffffffXd20f08a8).
MODE=${1:-watch}
BL=$2
ST=$3
PID=$4
TID=$5

OUT=/data/local/tmp/step_out.txt
{
  echo "pid=$PID tid=$TID bl=$BL step=$ST mode=$MODE"
  GAME_PID=$PID TRAP_SECS=8 timeout 15 /data/local/tmp/objcall step "$TID" "$BL" "$ST"
} > "$OUT" 2>&1 &
OBJCALL=$!

sleep 0.4
su -c 'input swipe 105 200 105 600 800'   # charge the LEFT power bar
su -c 'input swipe 750 620 900 200 80'    # flick across the table

wait $OBJCALL || true
cat "$OUT"
echo "--- game pid after: $(su -c 'pidof com.miniclip.eightballpool' | tr -d '\r') ---"