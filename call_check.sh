#!/bin/sh
# call_check.sh -- host side of the pt_call check. Pushes and runs the device half.
#
# Exit 0 means every known-answer call returned its known answer, the target survived, and
# the dry-run round trip landed. Anything else means do NOT point pt_call at the game.
set -u
DEV=${DEV:-R9YRB07CKZH}
HERE=$(dirname "$0")

echo "=== building ==="
make -s pt_call pt_target_call || exit 2

echo "=== pushing ==="
adb -s "$DEV" push pt_call        /data/local/tmp/pt_call        >/dev/null || exit 2
adb -s "$DEV" push pt_target_call /data/local/tmp/pt_target_call >/dev/null || exit 2
adb -s "$DEV" push "$HERE/call_device.sh" /data/local/tmp/call_device.sh >/dev/null || exit 2
adb -s "$DEV" shell "chmod 755 /data/local/tmp/pt_call /data/local/tmp/pt_target_call /data/local/tmp/call_device.sh"

echo "=== running the check in ONE device shell ==="
adb -s "$DEV" shell "sh /data/local/tmp/call_device.sh /data/local/tmp/pt_call /data/local/tmp/pt_target_call" 2>&1 | tr -d '\r'
