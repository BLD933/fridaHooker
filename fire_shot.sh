#!/bin/sh
# fire_shot.sh — charge the power bar and flick across the table.
#
# Kept in its own script because it has to start and keep running while something
# else arms underneath it. Driving it from the host with a plain backgrounded
# pipeline returns the moment the pipeline forks, so the swipes were landing
# before the perf event was even open.
#
# usage: fire_shot.sh [charge_secs] [power]
#   charge_secs: how long the power-bar drag lasts, default 0.5
#   power:       vertical extent of the flick, default 620. Larger = harder shot.
#
# The 2 s charge drag this used to use is why the gated loop was observed so
# inconsistently. A screenshot taken on a "miss" showed dX/dY populated and the
# aim line drawn but Prs: 0.0 -- the game had the shot and had not released it.
# The bar charges on a timer, so a long drag is a long window in which the probe's
# 10 s budget can expire before the ball ever moves. A short charge releases
# quickly and lands the break inside the probe window.
sleep 0.2
su -c "input swipe 105 200 105 200 ${1:-200}"
sleep 0.2
su -c "input swipe 750 620 900 200 ${2:-80}"