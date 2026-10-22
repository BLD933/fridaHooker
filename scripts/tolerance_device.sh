#!/system/bin/sh
# tolerance_device.sh -- the control and the measurement, on-device and in ONE shell.
#
# WHY ONE SHELL. A target started with `nohup ... &` over adb is reaped the moment the adb
# session ends: measured, pt_spin answers pidof in the same shell (18227) and is gone by the
# next adb call two seconds later. This is the trap devenv.sh already records -- the same
# reason rhb() exists. So the target is started with `&` inside THIS shell, its `$!` is the
# pid, and the tracer runs before the shell exits.
#
# usage: tolerance_device.sh <control|game> [pid_for_game]
set -u
TOL=/data/local/tmp/pt_tolerate
SPIN=/data/local/tmp/pt_spin
OUT=/data/local/tmp/tol_spin.out

start_target() {
    pkill -9 -f pt_spin 2>/dev/null
    sleep 0.5
    # The output file is removed first: a previous run may have left it owned by root, and
    # an unprivileged shell cannot truncate a root-owned file -- the redirect fails, the
    # target never starts, and the tracer then reports "not running at start", which reads
    # as a dead target rather than as a file-permission problem.
    rm -f "$OUT" /data/local/tmp/pt_stop 2>/dev/null
    "$SPIN" > "$OUT" 2>&1 &
    TPID=$!
    sleep 1.5
}

# ---- control case: pt_spin, killed from OUTSIDE the tracer at t+4s ----------------
# The killer is a sibling of the tracer, not the tracer itself, so a DIED verdict here
# proves the liveness poll sees a death it did not cause. That is the property the game
# verdict rests on.
control_killed() {
    start_target
    echo "  [control/killed] pt_spin pid=$TPID"
    ( sleep 4; kill -9 "$TPID" ) >/dev/null 2>&1 &
    "$TOL" "$TPID" 10 4
    echo "  [control/killed] tracer rc=$?"
    kill -9 "$TPID" 2>/dev/null
    true
}

# ---- control case: pt_spin, left alone ------------------------------------------
control_alive() {
    start_target
    echo "  [control/alive] pt_spin pid=$TPID"
    "$TOL" "$TPID" 10 4
    echo "  [control/alive] tracer rc=$?"
    kill -9 "$TPID" 2>/dev/null
    true
}

case "${1:-control}" in
control)
    echo "############ CASE 1: target left alive -- expect SURVIVED ############"
    control_alive
    echo
    echo "############ CASE 2: target killed at t+4s -- expect DIED ############"
    control_killed
    ;;
game)
    P=${2:-}
    [ -z "$P" ] && { echo "game mode needs a pid"; exit 2; }
    echo "############ GAME: pid $P -- the actual measurement ############"
    "$TOL" "$P" "${3:-15}" "${4:-5}"
    echo "  [game] tracer rc=$?"
    ;;
*)
    echo "usage: $0 <control|game> [pid]"; exit 2 ;;
esac
