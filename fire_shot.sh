#!/bin/sh
# fire_shot.sh — pull the cue back and release, as one held drag.
#
# usage: fire_shot.sh <from_x> <from_y> <to_x> <to_y> [steps]
#   from_x/from_y  touch-down, ON the cue ball, in screen pixels
#   to_x/to_y      where the cue is pulled back to, in screen pixels
#   steps:         number of MOVE events in the pull, default 10
#
# WHY NOT `input swipe`. swipe synthesizes one short flick. The game reads that as a
# direction change and nothing more: measured, a swipe across the cue moved dX/dY and
# rotated the aim line while Prs stayed 0.0 forever and the ball loop never ran. It
# wants a drag that is HELD -- down, move, move, up -- because power is the distance
# the cue is pulled back at release, not the speed of the flick.
#
# `input motionevent` is the only shell command that emits that sequence, so the
# gesture is spelled out here. Each `input` is its own process, which is slow, hence
# the step count: too few MOVE events and the drag looks like a tap.
#
# The pull geometry is NOT decided here. Two things it cannot know: where the cue ball
# is (it moves after every break) and which way the shot is aimed (so the pull is
# opposite it). The caller passes both, which also makes sweeping one of them a
# one-argument change instead of an edit to this file.
#
# Touching down off the ball is not a weaker shot, it is a rejected one: the game
# paints a red "no" circle at the touch point and nothing happens, so a miss there
# looks identical to a miss from a wrong release. Only trust this script's output
# from a known-good from_x/from_y.
#
# A "missed" gated loop is NOT a failed gesture. A probe reporting traps=0 while the
# same snapshot reports balls still moving means the loop was not running at that
# moment -- correct behaviour once the game has advanced past the break and the balls
# are back at rest. See docs/CALLING-GAME-PHYSICS.md "Trap #7".

FROM_X=$1
FROM_Y=$2
TO_X=$3
TO_Y=$4
STEPS=${5:-10}

su -c "input motionevent DOWN $FROM_X $FROM_Y"
i=1
while [ "$i" -le "$STEPS" ]; do
	su -c "input motionevent MOVE $((FROM_X + (TO_X - FROM_X) * i / STEPS)) $((FROM_Y + (TO_Y - FROM_Y) * i / STEPS))"
	i=$((i + 1))
done
sleep 0.15
su -c "input motionevent UP $TO_X $TO_Y"