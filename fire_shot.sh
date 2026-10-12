#!/bin/sh
# fire_shot.sh — charge the power bar and flick across the table.
#
# Kept in its own script because it has to start and keep running while something
# else arms underneath it. Driving it from the host with a plain backgrounded
# pipeline returns the moment the pipeline forks, so the swipes were landing
# before the perf event was even open.
#
# usage: fire_shot.sh [charge_ms] [power_ms]
#   charge_ms: duration of the power-bar drag, default 2000
#   power_ms:  duration of the flick, default 80
#
# The charge drag has to be LONG -- 2 s, as it has always been. Shortening it to
# 0.2 s looks like an obvious improvement and is not: the bar is charged by the drag
# holding, and a 200 ms drag leaves the shot with too little power to move anything.
# Measured at 0.2 s: `traps=0 shown=0` at the ball fetch, i.e. no break at all.
#
# A "missed" gated loop is NOT this. A probe reporting fired=False while the same
# snapshot reports balls still moving means the loop was not running at that moment --
# correct behaviour once the game has advanced past the break and the balls are back at
# rest. See docs/CALLING-GAME-PHYSICS.md "Trap #7".
sleep 0.2
su -c "input swipe 105 200 105 600 ${1:-2000}"
sleep 0.6
su -c "input swipe 750 620 900 200 ${2:-80}"