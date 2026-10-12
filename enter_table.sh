#!/bin/sh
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
PKG=com.miniclip.eightballpool
OFFER=1283 40        # close X on the "Cursed Circus" offer popup
COLLAPSE=88 665      # collapse arrow on the tournament panel
PLAY11=180 360       # "Play 1 on 1" row, once the menu is clean
PRACTICE=1435 355    # "Practice Offline" in the Play 1 on 1 submenu

su -c "am force-stop $PKG"
sleep 1
su -c "monkey -p $PKG -c android.intent.category.LAUNCHER 1" >/dev/null 2>&1

# The splash holds on a loading bar for a while and the button row is not there
# yet, so wait for the game window to actually take focus before tapping.
i=0
while [ $i -lt 40 ]; do
    sleep 3
    su -c "dumpsys window | grep -q 'mCurrentFocus=.*eightballpool'" && break
    i=$((i + 1))
done
sleep 6

su -c "input tap $OFFER"      # the offer popup may or may not be there
sleep 2
su -c "input tap $COLLAPSE"   # tournament panel -> clean menu
sleep 3
su -c "input tap $PLAY11"     # Play 1 on 1 -> submenu
sleep 5
su -c "input tap $PRACTICE"   # Practice Offline -> table
sleep 5

su -c "pidof $PKG"
su -c "screencap -p /data/local/tmp/tbl.png"