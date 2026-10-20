#!/system/bin/sh
# Probe a list of addresses on one thread in a single device-side pass.
#
# Built because each P.sh call costs a root prompt plus adb (~10 s of wall clock), so N
# sequential probes blow any sane timeout and the run gets truncated mid-way. A truncated
# run reads exactly like "that site did not fire" -- which is how two wrong answers got
# believed during this work. The loop belongs on the device.
#
# usage: probesites.sh <tid> <secs> <addr_hex> [addr_hex ...]
# output: ADDR <a> TRAPS <n>   per address, then "=== done ==="
#
# Strictly sequential. Two perf events on one thread contend for the arm64 debug
# registers and both report nonsense -- that has produced two confidently wrong answers
# already, so never parallelise these.
TID=$1
SECS=$2
shift 2
[ -z "$TID" ] && { echo "usage: $0 <tid> <secs> <addr> [addr...]"; exit 2; }

for A in "$@"; do
  OUT=$(timeout $((SECS + 4)) /data/local/tmp/rdwatch "$TID" "$A" 0x1 "$SECS" 2 2>&1)
  T=$(echo "$OUT" | grep -o 'traps=[0-9]*' | head -1 | cut -d= -f2)
  [ -z "$T" ] && T="-1"
  echo "ADDR $A TRAPS $T"
done
echo "=== done ==="