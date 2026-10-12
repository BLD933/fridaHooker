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
# The power bar is charged by dragging UP THE BAR ITSELF (the vertical control on the
# left edge), and the release flick is a separate short drag over the table. Both
# gestures need to actually MOVE: `input swipe y1 y1` is rejected by the game, which
# reads it as a tap, and the screenshot afterwards shows the shot still charged --
# dX/dY populated, aim line drawn, Prs: 0.0 -- with traps=0 at the ball fetch.
#
# charge_ms must stay long (2 s). At 200 ms the shot is charged but too weak to move
# anything, which looks identical from here: Prs goes to 0 and nothing runs.
#
# A "missed" gated loop is NOT this. A probe reporting fired=False while the same
# snapshot reports balls still moving means the loop was not running at that moment --
# correct behaviour once the game has advanced past the break and the balls are back at
# rest. See docs/CALLING-GAME-PHYSICS.md "Trap #7".
sleep 0.2
su -c "input swipe 95 380 95 180 ${1:-2000}"
sleep 0.6
su -c "input swipe 750 620 900 200 ${2:-80}"