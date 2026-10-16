#!/bin/sh
# Shared device helpers. Sourced, not executed.
#
# WHY su IS WRAPPED RATHER THAN CALLED INLINE. Three separate failures came from
# getting this one line wrong, so it lives in exactly one place:
#
#   1. adb shell su -c "cmd"           -> the host shell eats the argument
#   2. adb shell su -c '$*'             -> "$*" flattens it into adb's own argv and
#                                         su takes only the first fragment. Observed:
#                                         a run printed `pid=570`, the tail of a
#                                         previous run's PID.
#   3. adb shell su -c "'$1'"          -> the inner quotes make the DEVICE shell
#                                         tokenise a `(` as a syntax error.
#
# So: write the command to a temp file with a heredoc, then hand su the file. No
# quoting is involved at any layer, which is the only form that cannot be
# mis-tokenised by one of the three shells between here and the device.
SU=/data/local/tmp/.su_cmd.sh

# r <command>  -- run <command> as root on the device
r() {
    adb -s "$DEV" shell "cat > $SU" <<EOF
$1
EOF
    adb -s "$DEV" shell su -c "'sh $SU'" 2>&1
}

a() { adb -s "$DEV" shell "$@" 2>&1; }
