#!/bin/bash
# Fire a charged shot with RAW evdev events.
#
# WHY THIS EXISTS. `input motionevent` reaches the game's shot state but never commits
# the release (four gestures measured: Prs 1.0 -> 0.0, traps=0, rack untouched).
# `input swipe` is a flick the game reads as an aim change only. sendevent writes at the
# evdev layer, BELOW InputManager, so nothing marks the events as injected. Measured:
# a raw tap moved Size 0.32 -> 0.64, drew the cue back and armed a charged aim --
# strictly further than motionevent ever reached.
#
# COORDINATES. No screen->raw conversion is needed, and none is attempted: the panel is
# rotated relative to the landscape display and the game snaps a touch to the nearest
# ball, so a solved mapping would be wrong anyway. Raw (360,800) is the empirically
# known point that grabs the cue ball, and every argument below is a raw panel delta
# from it. That makes "which way to pull" a sweep over raw deltas, which is what the
# first run does.
#
# EVDEV CODES. EV_SYN=0 SYN_REPORT=0 | EV_KEY=1 BTN_TOUCH=330 | EV_ABS=3
#   ABS_MT_SLOT=47  ABS_MT_TRACKING_ID=57  ABS_MT_POSITION_X=53  _Y=54
E=/dev/input/event8
ev() { sendevent $E "$@"; }

RX1=360; RY1=800          # known-good: grabs the cue ball
DX=${1:--260}             # raw pull, in panel axes
DY=${2:-0}
STEPS=${3:-14}
RX2=$(( RX1 + DX )); RY2=$(( RY1 + DY ))

ev 3 57 42
ev 3 53 "$RX1"; ev 3 54 "$RY1"
ev 1 330 1; ev 0 0 0
sleep 0.15
i=1
while [ "$i" -le "$STEPS" ]; do
  ev 3 53 $(( RX1 + (RX2 - RX1) * i / STEPS ))
  ev 3 54 $(( RY1 + (RY2 - RY1) * i / STEPS ))
  ev 0 0 0
  sleep 0.03
  i=$((i + 1))
done
sleep 0.25
ev 1 330 0; ev 3 57 -1; ev 0 0 0
echo "raw ($RX1,$RY1) -> ($RX2,$RY2) released"
