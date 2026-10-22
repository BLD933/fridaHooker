#!/bin/sh
# Build every binary a driver pushes, then PROVE each is newer than its source.
#
# The Makefile already says why: "a probe that is not built by `make` is one whose
# binary can be older than its source, and an older binary that still works is
# indistinguishable from a correct one." This makes that check runnable instead of a
# comment, because the failure it prevents is silent.
#
# Usage: sh scripts/build_verify.sh     -- builds, then exits non-zero on any stale binary.
set -e
# The scripts live in scripts/ now and the sources in src/; make and the binary/source
# pairs below are both relative to the repo root.
cd "$(dirname "$0")/.."

make arm64_bins >/dev/null 2>&1 || { echo "[!] build failed"; make arm64_bins; exit 1; }

# name:source pairs. A device driver that pushes a binary with no entry here is a
# driver that can ship a stale instrument, so the list is checked too.
PAIRS="
rdsample:rdsample.c
readsnap:readsnap.c
readsnap16:readsnap16.c
rdwatch:rdwatch.c
rdwatchd:rdwatchd.c
rdbt:rdbt.c
rdmulti:rdmulti.c
tidscan:tidscan.c
procread:tools/procread.c
procwrite:procwrite.c
onleave2:onleave2.c
pt_spin:pt_spin.c
pt_text:pt_text.c
pt_tolerate:pt_tolerate.c
pt_call:pt_call.c
pt_target_call:pt_target_call.c
ptrace_onleave:ptrace_onleave.c
btvia:btvia.c
btshape:btshape.c
btgated:btgated.c
"

stale=0
for pair in $PAIRS; do
    bin=${pair%%:*}
    src=${pair##*:}
    # The sources live in src/; tools/procread.c is the one exception and stays in tools/.
    # An earlier version of this line was `[ -f "$src" ] || continue`, which after the move
    # silently skipped EVERY pair -- a check that runs and reports nothing is the exact
    # failure this script exists to catch, so a source that cannot be found is now an error.
    if [ ! -f "src/$src" ]; then
        if [ -f "$src" ]; then
            src="$src"
        else
            echo "NOSOURCE $bin ($src is in neither src/ nor the repo root)"
            stale=$((stale + 1))
            continue
        fi
    else
        src="src/$src"
    fi
    # The Makefile builds <name>_arm64. A bare <name> in the tree is a leftover from an
    # older layout and is NOT what a driver pushes -- devexec and the tool_check drivers
    # all reference the bare remote path, but it is populated by `make`'s `cp` step or by
    # an adb push, never by the compiler.
    #
    # PREFER THE BUILT ONE. Checking the bare name first reported a false alarm on three
    # binaries that are actually built, and then reported a false alarm on `rdbt` -- whose
    # bare file is a stale leftover while rdbt_arm64 is freshly built. A false alarm is
    # the same failure as no alarm at all, so the check names the binary make produces.
    # Both the built form and the bare name live in bin/ now. Check the built one first,
    # for the reason below -- the bare name is a hand copy and can be older.
    real="bin/${bin}_arm64"
    [ -f "$real" ] || real="bin/${bin}"
    if [ ! -f "$real" ]; then
        echo "MISSING $bin (neither ${bin}_arm64 nor $bin exists)"
        stale=$((stale + 1))
        continue
    fi
    if [ "$real" -ot "$src" ]; then
        echo "STALE   $real is older than $src"
        stale=$((stale + 1))
        continue
    fi
    echo "ok      $real"
done

echo "checked=$(echo $PAIRS | wc -w) stale=$stale"
if [ "$stale" -gt 0 ]; then
    # A stale probe still runs and still reports numbers; they are just not the numbers
    # this source produces. That is why the check exits non-zero rather than warning.
    exit 1
fi
exit 0
