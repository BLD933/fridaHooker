#!/bin/bash
# Dump ALL of the game's executable mappings, not just the first one.
#
# WHY. Everything found so far lives in the engine's FIRST r-xp mapping -- 70 MB ending
# at 0x7889564FFF. Three independent lines of evidence say the aim computation is not in
# that slice:
#
#   1. the only writer of the shot object's gate byte (+0x18) in the whole physics
#      cluster is inside a function proven DEAD at runtime (0 traps, real shot fired,
#      control firing 32)
#   2. neither physics_step nor IntegrateBall contains any trig or libm call, so the
#      live chain consumes a pre-set velocity and never computes one
#   3. the aim inputs the dead function reads (event+0x18 raw drag, +0x48/+0x4c table
#      indices) belong to the touch-input layer, which is above the dump's end
#
# So dump everything and let the analysis span the whole binary.
#
# Output: one file per mapping plus a manifest, so Ghidra can import them and the
# offsets stay traceable to their mapping.
set -u
PKG=com.miniclip.eightballpool
DIR=/data/local/tmp/engmaps
KEY=bouloud2006

PID=$(su -c "pidof $PKG" <<< "$KEY" | tr -d '\r' | awk '{print $1}')
if [ -z "$PID" ]; then
  echo "game is not running"; exit 1
fi
echo "pid=$PID"

su -c "rm -rf $DIR; mkdir -p $DIR" <<< "$KEY"

# r-xp only: executable code. Readable data segments are dumped separately if needed.
su -c "grep 'r-xp' /proc/$PID/maps | grep -vE '\[|/dev|ashmem|stack'" <<< "$KEY" | tr -d '\r' > $DIR/_maps.txt
echo
echo "=== executable mappings ==="
cat $DIR/_maps.txt

: > $DIR/manifest.txt
n=0
while read -r line; do
  [ -z "$line" ] && continue
  RANGE=$(echo "$line" | awk '{print $1}')
  LO=${RANGE%-*}
  HI=${RANGE#*-}
  OFF=$(echo "$line" | awk '{print $3}')
  PATHNAME=$(echo "$line" | awk '{print $NF}')
  SZ=$(( 0x$HI - 0x$LO ))
  # skip anything absurd: a 0.5 GB mapping is not the game
  if [ "$SZ" -gt 536870912 ]; then
    echo "  skip (too large: $SZ bytes) $PATHNAME"
    continue
  fi
  OUT=$DIR/m${n}.bin
  su -c "/data/local/tmp/procread $PID 0x$LO $SZ $OUT" <<< "$KEY" | tr -d '\r' | sed 's/^/    /'
  echo "MANIFEST m${n}.bin lo=0x$LO hi=0x$HI size=$SZ off=$OFF path=$PATHNAME" >> $DIR/manifest.txt
  printf '  m%-2s %s..%s  %10d bytes  %s\n' "$n" "$LO" "$HI" "$SZ" "$PATHNAME"
  n=$(( n + 1 ))
done < $DIR/_maps.txt

echo
echo "=== manifest ==="
su -c "cat $DIR/manifest.txt" <<< "$KEY" | tr -d '\r'
echo
echo "=== sizes ==="
su -c "ls -la $DIR/*.bin" <<< "$KEY" | tr -d '\r'