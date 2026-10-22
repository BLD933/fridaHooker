#!/bin/bash
# Test the data watchpoint on a target that GUARANTEES a write.
#
# The game's ball position changes every frame and the watchpoint did not fire. That
# leaves three possibilities the game cannot separate: the gate dropped, the tid was
# wrong, or this kernel will not deliver data watchpoints at all. Every one of those is
# a property of the harness, not of the game, so remove the game entirely.
#
# wtest forks a child that busy-writes to a buffer forever and prints its tid. The write
# is the child's only activity, so a hit is unambiguous and a miss is about the kernel.
#
# Prints: FIRED <n> <ip> <mem>   or   SILENT <n>
KEY=bouloud2006
su -c "pkill -9 -f wtest" <<< "$KEY" >/dev/null 2>&1

OUT=$(su -c "/data/local/tmp/wtest 2>/dev/null" <<< "$KEY" &
        sleep 6
        su -c "cat /proc/\$(pgrep -f 'wtest c')/stat 2>/dev/null" <<< "$KEY")

BUF=$(echo "$OUT" | grep '^BUF' | awk '{print $2}')
TID=$(echo "$OUT" | grep '^TID' | awk '{print $2}')

if [ -z "$BUF" ] || [ -z "$TID" ]; then
  echo "could not start wtest; got:"
  echo "$OUT"
  exit 1
fi

echo "child tid=$TID   watched address=$BUF (buf[0], 8 bytes)"
echo "the child does nothing but write there, so a hit is unambiguous."
echo

# --- the test ---
for SPEC in "$BUF 8 w" "$BUF 8 r" "$BUF 8 rw"; do
  set -- $SPEC
  ADDR=$1; LEN=$2; MODE=$3
  RES=$(su -c "timeout 10 /data/local/tmp/rdwatchd $TID $ADDR $LEN $MODE 0x1 6 3 2>&1" <<< "$KEY")
  N=$(echo "$RES" | grep '^traps=' | awk '{print $1}' | cut -d= -f2)
  HIT=$(echo "$RES" | grep -c 'ip=' || true)
  if [ "$N" -gt 0 ] 2>/dev/null; then
    echo "mode=$MODE len=$LEN  FIRED  traps=$N"
    echo "$RES" | grep 'ip=' | head -3 | sed 's/^/    /'
  else
    echo "mode=$MODE len=$LEN  SILENT (traps=$N)"
  fi
done

echo
echo "reading the buffer to prove the child really wrote it:"
su -c "/data/local/tmp/wtest a 2 2>/dev/null" <<< "$KEY" | head -4

su -c "pkill -9 -f wtest" <<< "$KEY" >/dev/null 2>&1
echo "(wtest stopped)"