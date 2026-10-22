#!/bin/sh
# Shared device helpers. Sourced, not executed.
#
# The scripts moved into scripts/ and the binaries they push stayed at the repo root, so a
# caller that only did `. ./devenv.sh` used to work from the root and breaks from here.
# Resolve this file from the CALLER's path ($0 is still the sourcing script) and move to
# the root once, here, so every `adb push <bare-name>` below and every one in the scripts
# that source this resolves the same way. Scripts should source it as
#
#     . "$(dirname "$0")/devenv.sh"
DEV=R9YRB07CKZH

cd "$(dirname "$0")/.." || exit 2

# WHY su IS WRAPPED RATHER THAN CALLED INLINE. Three separate failures came from getting
# one line of quoting wrong, so it lives in exactly one place:
#
#   1. adb shell su -c "cmd"    -> the host shell eats the argument
#   2. adb shell su -c '$*'     -> "$*" flattens it into adb's own argv and su takes
#                                   only the first fragment. Observed: a run printed
#                                   `pid=570`, the tail of a previous run's PID.
#   3. adb shell su -c "'$1'"   -> the inner quotes make the DEVICE shell tokenise a
#                                   `(` as a syntax error.
#
# So: write the command to a file with a heredoc, then hand su the file. No quoting is
# involved at any layer, which is the only form none of the three shells can mis-tokenise.
SU=/data/local/tmp/.su_cmd.sh

# r <command> -- one command (or several lines) as root on the device.
r() {
    adb -s "$DEV" shell "cat > $SU" <<EOF
$1
EOF
    adb -s "$DEV" shell su -c "'sh $SU'" 2>&1
}

# a <args> -- adb shell, no root.
a() { adb -s "$DEV" shell "$@" 2>&1; }

# rhb <script-body> <arg1> [arg2...] -- write a device-side script and run it with args.
#
# NEEDED BECAUSE SPLITTING A RACE ACROSS ADB CALLS LOSES THE RACE. Addressing the target
# costs an adb round trip; 2000 unhooked calls finish in under a second. Both orders were
# tried and both failed:
#
#   attach, then release the gate -> the tracer steps a thread parked in read(), which
#                                    never yields: 8.3M stops at one libc address
#   release, then attach           -> the target is gone: `SEIZE: No such process`
#
# So the whole run -- start the target, read its pid and maps, attach, release the gate,
# wait -- has to be one device-side script with no host round trip in the middle.
#
# The body is substituted by the HOST, so host-side variables ($BIN, $VS) expand when the
# file is written, and the DEVICE shell expands everything else when it runs: the things
# the device must compute -- \$PID, \$LO, \$ENTRY -- are escaped so they survive the trip.
# Conflating the two sides is what produced an empty pid and a zero entry address earlier,
# which reads as a broken probe rather than as a variable that expanded on the wrong side.
rhb() {
    adb -s "$DEV" shell "cat > /data/local/tmp/pt_script.sh" <<EOF
$1
EOF
    shift
    adb -s "$DEV" shell su -c "'sh /data/local/tmp/pt_script.sh $1'" 2>&1
}
