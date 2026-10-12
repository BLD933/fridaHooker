#!/bin/bash
# enter_table.sh — relaunch the game and get into a Practice Offline table.
#
# `am start -n .../.MainActivity` does NOT work on this build — it returns
# `Error type 3 ... does not exist`. The launcher activity is
# `.EightBallPoolActivity`, and monkey reaches it reliably, so that is what is
# used here.
#
# Button positions were read off 1600x720 landscape screenshots. The order
# matters and is not the obvious one: the tournament panel covers the mode row,
# so it has to be collapsed before Play 1 on 1 can be hit. Tapping through the
# panel instead lands on the Clubs screen or an offer popup.
#
# Every root command runs inside ONE `su` shell. Over adb there is no cached su
# credential, so each separate `su -c` would stop to ask for a password and then
# fail; one shell authenticates once and reads the whole script from stdin.
PKG=com.miniclip.eightballpool
SUKEY=bouloud2006    # KernelPatch/APatch superkey

adb shell "su -c 'sh -s' <<'EOS'
set -e
am force-stop $PKG
sleep 1
monkey -p $PKG -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1 || true
EOS" <<< "$SUKEY"

# The splash holds on a loading bar for a while and the button row is not there
# yet, so wait for the game window to actually take focus before tapping.
for _ in $(seq 40); do
    sleep 3
    adb shell "su -c 'sh -s' <<'EOS'
dumpsys window | grep -q \"mCurrentFocus=.*eightballpool\"
EOS" <<< "$SUKEY" >/dev/null 2>&1 && break
done
sleep 6

adb shell "su -c 'sh -s' <<'EOS'
input tap 1283 40      # close X on the \"Cursed Circus\" offer popup; may be absent
sleep 2
input tap 88 665       # tournament panel -> clean menu
sleep 3
input tap 180 360      # Play 1 on 1 -> submenu
sleep 5
input tap 1435 355     # Practice Offline -> table
sleep 5
pidof $PKG
screencap -p /data/local/tmp/tbl.png
EOS" <<< "$SUKEY"