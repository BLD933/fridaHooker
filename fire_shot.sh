#!/bin/sh
# fire_shot.sh — charge the power bar and flick across the table.
#
# Kept in its own script because it has to start and keep running while something
# else arms underneath it. Driving it from the host with a plain backgrounded
# pipeline returns the moment the pipeline forks, so the swipes were landing
# before the perf event was even open.
sleep "${1:-2}"
su -c 'input swipe 105 200 105 600 800'
sleep 0.6
su -c 'input swipe 750 620 900 200 80'