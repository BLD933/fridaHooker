#!/bin/sh
# Step 1, READ ONLY, through su.
#
# TWO FIXES, both about a fetch that reported itself as a finding.
#
# 1. THE FETCH NEEDS su. `adb shell wc -l /proc/31575/maps` answers
#
#        wc: /proc/31575/maps: Permission denied
#
#    from the shell uid -- /proc/<pid>/maps is only readable by the process's own uid or
#    root. The recon script fetched it with a() (no su) and got one line, then reported
#
#        (total mappings: 1)
#        NO MATCH -- the current filter finds nothing on this build
#
#    A 195 MB process does not have one mapping. That is a FETCH failure dressed as a
#    negative finding, and it is the same shape as every other mistake in this session:
#    "no output" read as "nothing to find". Everything here goes through r().
#
# 2. PARSED HOST-SIDE. Two earlier attempts parsed on the device and produced nothing:
#    `awk: calling undefined function strtonum` (gawk, toybox has none) and
#    `backslash not last character on line` (three shells' worth of escaping through the
#    heredoc). Both were silent, and a silent parser failure and an empty result are the
#    same absence. So the device only reads the text and the arithmetic happens here,
#    where $(( )) is 64-bit and there is no strtonum to be missing.
#
# Nothing is armed, nothing is written, and TracerPid is printed as the control.
DEV=R9YRB07CKZH
. "$(dirname "$0")/devenv.sh"
PKG=${1:-com.miniclip.eightballpool}

PID=$(a "pidof $PKG" | tr -d '\r' | awk '{print $1}')
echo "package=$PKG pid=${PID:-NONE}"
if [ -z "$PID" ]; then echo "(not running)"; exit 0; fi

echo
echo "=== C. status, nothing attached (the control) ==="
r "grep -E 'State|TracerPid|Threads|VmRSS' /proc/$PID/status"

echo
echo "=== B. threads, busiest first ==="
r "ls /proc/$PID/task" > /tmp/hooks_tids.txt
echo "  (count: $(wc -l < /tmp/hooks_tids.txt))"
while read -r T; do
    ST=$(r "cat /proc/$PID/task/$T/stat 2>/dev/null")
    [ -n "$ST" ] || continue
    # Fields 14/15 are utime/stime. A comm containing spaces or parens shifts the
    # numbering, so the LAST ')' is the split point -- not the first, which is what
    # `sed 's/.*) //'` on a name like "AdWorker(NG) #1" gets wrong.
    U=$(echo "$ST" | sed 's/^.*) //' | cut -d' ' -f12)
    S2=$(echo "$ST" | sed 's/^.*) //' | cut -d' ' -f13)
    N=$(r "cat /proc/$PID/task/$T/comm 2>/dev/null")
    [ -n "$U" ] && [ -n "$S2" ] && echo "$((U+S2)) $T $N"
done < /tmp/hooks_tids.txt | sort -rn | head -12 | while read -r ticks tid name; do
    echo "  tid=$tid  ticks=$ticks  $name"
done

echo
echo "=== A. executable mappings, biggest first ==="
r "cat /proc/$PID/maps" > /tmp/hooks_maps.txt
echo "  (total mappings: $(wc -l < /tmp/hooks_maps.txt))"
while read -r range perms off dev inode path; do
    case "$perms" in r-xp*) ;; *) continue;; esac
    LO=${range%%-*}; HI=${range#*-}
    echo "$(( 0x$HI - 0x$LO )) $range $perms $path"
done < /tmp/hooks_maps.txt | sort -rn | head -10 | while read -r sz range perms path; do
    echo "  $((sz/1048576)) MB  $range  $perms  $path"
done

echo
echo "=== A2. the CURRENT filter: r-xp AND (deleted) AND >16MB ==="
n=0
while read -r range perms off dev inode path; do
    case "$perms" in r-xp*) ;; *) continue;; esac
    case "$path" in *deleted*) ;; *) continue;; esac
    LO=${range%%-*}; HI=${range#*-}
    SZ=$(( 0x$HI - 0x$LO ))
    [ "$SZ" -gt 16777216 ] && { echo "  MATCH  $range  $((SZ/1048576))MB  $path"; n=$((n+1)); }
done < /tmp/hooks_maps.txt
[ "$n" -eq 0 ] && echo "  NO MATCH -- the current filter finds nothing on this build"

echo
echo "=== A3. the fallback: largest r-xp, whatever it is called ==="
while read -r range perms off dev inode path; do
    case "$perms" in r-xp*) ;; *) continue;; esac
    LO=${range%%-*}; HI=${range#*-}
    echo "$(( 0x$HI - 0x$LO )) $range $path"
done < /tmp/hooks_maps.txt | sort -rn | head -3 | while read -r sz range path; do
    echo "  $((sz/1048576)) MB  $range  $path"
done

echo
echo "=== A4. odd pathnames, any size (the review's three forms) ==="
grep -E 'deleted|\[anon|memfd|ashmem|jit-cache' /tmp/hooks_maps.txt | head -6 | while read -r l; do
    echo "  $l"
done

echo
echo "=== nothing was attached ==="
r "grep TracerPid /proc/$PID/status"
