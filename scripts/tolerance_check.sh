#!/bin/sh
# tolerance_check.sh -- the CONTROL for pt_tolerate, run before its answer is believed.
#
# pt_tolerate returns one of four verdicts about whether the live game survives a tracer.
# Before that verdict means anything, the instrument has to be shown able to produce the
# OPPOSITE one -- otherwise "SURVIVED" is indistinguishable from a probe that cannot see a
# process die, and "DIED" is indistinguishable from a probe that kills what it touches.
#
# So this runs the two control cases on pt_spin, where the answer is known in advance:
#
#   case 1  pt_spin left alive for the whole window  -> pt_tolerate MUST say SURVIVED
#   case 2  pt_spin killed from OUTSIDE at t+4s      -> pt_tolerate MUST say DIED
#
# Case 2 is the one that matters: the killer is a sibling of the tracer, not the tracer
# itself, so a DIED verdict proves the liveness poll really polls. A probe whose waitpid is
# subtly wrong reports "alive" forever and case 1 alone would never catch it.
#
# ONE DEVICE SHELL. The whole run is handed to tolerance_device.sh and executed over a
# single adb session. A target started with `nohup ... &` across two adb calls is reaped
# when the first session ends -- measured here, which is why this is not split up.
#
# Exit 0 = the control held; nonzero = do NOT trust pt_tolerate on the game.
set -u
DEV=${DEV:-R9YRB07CKZH}
# Absolute, because it names the device-side script next to this one; then move to the repo
# root, where make put the binaries this pushes.
HERE=$(cd "$(dirname "$0")" && pwd)
cd "$HERE/.." || exit 2

echo "=== pushing pt_tolerate, pt_spin, tolerance_device.sh ==="
adb -s "$DEV" push bin/pt_tolerate /data/local/tmp/pt_tolerate >/dev/null || exit 2
adb -s "$DEV" push bin/pt_spin     /data/local/tmp/pt_spin     >/dev/null || exit 2
adb -s "$DEV" push "$HERE/tolerance_device.sh" /data/local/tmp/tol.sh >/dev/null || exit 2
adb -s "$DEV" shell "chmod 755 /data/local/tmp/pt_tolerate /data/local/tmp/pt_spin /data/local/tmp/tol.sh"

echo
echo "=== running both control cases in ONE device shell ==="
OUT=$(adb -s "$DEV" shell "sh /data/local/tmp/tol.sh control" 2>&1 | tr -d '\r')
echo "$OUT" | sed 's/^/  /'

echo
echo "============================================================"
printf '%s\n' "$OUT" | awk '/CASE 1/ {c=1} c && /RESULT:/ {print "  case1 verdict:", $0; exit}' | grep -q SURVIVED \
    && C1=SURVIVED || C1=OTHER
printf '%s\n' "$OUT" | awk '/CASE 2/ {c=1} c && /RESULT:/ {print "  case2 verdict:", $0; exit}' | grep -q DIED \
    && C2=DIED || C2=OTHER

echo "CASE 1 (alive,  expect SURVIVED): $C1"
echo "CASE 2 (killed, expect DIED)    : $C2"
if [ "$C1" = SURVIVED ] && [ "$C2" = DIED ]; then
    echo "CONTROL HOLDS -- pt_tolerate produces both answers. Its game verdict is meaningful."
    exit 0
fi
echo "CONTROL FAILED -- pt_tolerate cannot be trusted on the game. Fix the probe first."
exit 1
