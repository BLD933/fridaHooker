#!/system/bin/sh
# call_device.sh -- pt_call's check, on-device and in ONE shell.
#
# Proves the primitive against pt_target_call, whose four functions have answers known
# BEFORE the call. "A call completed" and "the call returned the right number" are different
# claims, and only the second is worth anything: a tracer with an off-by-one in its argument
# window returns a plausible integer and nothing else would notice.
#
# The gadget comes from the target itself. It prints GADGET= its own branch-to-self address,
# so no file scanning and no rebasing -- a scan for the `b .` WORD without an alignment check
# finds thousands of hits of which almost none are instructions.
#
# usage: call_device.sh <path-to-pt_call> <path-to-pt_target_call>
set -u
CALL=$1
TGT=$2
OUT=/data/local/tmp/call_target.out

# -x (exact process NAME), not -f: this script's own command line contains the string
# "pt_target_call" as an argument, so `pkill -f pt_target_call` kills the shell running it.
# Measured -- the run produced no output at all and read as a dead target.
pkill -9 -x pt_target_call 2>/dev/null
sleep 0.5
# A stale root-owned output file cannot be truncated by an unprivileged shell: the redirect
# fails, the target never starts, and the tracer then reports "no such process".
rm -f "$OUT" /data/local/tmp/pt_stop 2>/dev/null

"$TGT" > "$OUT" 2>&1 &
TPID=$!
sleep 1.5

# ABSOLUTE addresses come from the target itself. It prints both, so no addition is needed
# here: this device's awk is toybox's, which has no strtonum(), and the offset arithmetic
# silently produced an empty string -- the tracer was handed func=0 and refused.
BASE=$(sed -n 's/^BASE=//p'        "$OUT" | head -1)
GAD=$(sed -n  's/^GADGET=//p'      "$OUT" | head -1)
ADD_A=$(sed -n  's/^ABS_ADD=//p'   "$OUT" | head -1)
FMUL_A=$(sed -n 's/^ABS_FMUL=//p'  "$OUT" | head -1)
SUM8_A=$(sed -n 's/^ABS_SUM8=//p'  "$OUT" | head -1)
DEEP_A=$(sed -n 's/^ABS_DEEP=//p'  "$OUT" | head -1)
echo "target pid=$TPID base=$BASE gadget=$GAD"
echo "  add=$ADD_A fmul=$FMUL_A sum8=$SUM8_A deep=$DEEP_A"

if [ -z "$GAD" ]; then
    echo "CONTROL CANNOT RUN: the target did not report GADGET. Output:"
    sed 's/^/    /' "$OUT"
    kill -9 "$TPID" 2>/dev/null
    exit 2
fi


pass=0; fail=0
check() { # check <name> <expected> <got>
    if [ "$2" = "$3" ]; then echo "  PASS  $1: $3"; pass=$((pass+1))
    else echo "  FAIL  $1: expected $2, got $3"; fail=$((fail+1)); fi
}

echo
echo "=== 1. dry-run: the round trip works with PC untouched ==="
# PC is NOT redirected, so the thread just runs on. This proves attach/set/land/detach
# without calling anything -- if it cannot land here, no real call would have either.
"$CALL" "$TPID" --gadget "$GAD" --dry-run 2>&1 | sed 's/^/  /'

echo
echo "=== 2. add(7, 35) == 42 ==="
R=$("$CALL" "$TPID" --gadget "$GAD" --func "$ADD_A" --args 7,35 2>&1)
echo "$R" | sed 's/^/  /'
GOT=$(echo "$R" | sed -n 's/.*RETURN  x0=\(0x[0-9a-f]*\).*/\1/p' | head -1)
check "add(7,35)" "0x2a" "$GOT"

echo
echo "=== 3. sum8(1,2,3,4,5,6,7,8) == 12345678 -- arg WINDOW order ==="
# The answer is order-dependent by construction, so a shifted register window gives a
# wrong number rather than a plausible one.
R=$("$CALL" "$TPID" --gadget "$GAD" --func "$SUM8_A" --args 1,2,3,4,5,6,7,8 2>&1)
echo "$R" | sed 's/^/  /'
GOT=$(echo "$R" | sed -n 's/.*RETURN  x0=\(0x[0-9a-f]*\).*/\1/p' | head -1)
check "sum8(...)" "$(printf '0x%x' 12345678)" "$GOT"

echo
echo "=== 4. fmul(2.5, 4.0) == 10.0 -- float args in d0/d1, result in d0 ==="
R=$("$CALL" "$TPID" --gadget "$GAD" --func "$FMUL_A" --fp --args 2.5,4.0 2>&1)
echo "$R" | sed 's/^/  /'
GOT=$(echo "$R" | sed -n 's/.*RETURN  d0=\([0-9.eE+-]*\).*/\1/p' | head -1)
case "$GOT" in 10|10.0|10.0000000000000*) check "fmul(2.5,4.0)" "10" "10";; *) check "fmul(2.5,4.0)" "10" "$GOT";; esac

echo
echo "=== 5. fp must SURVIVE: call fmul again, then assert FP differs from a no-fp run ==="
# Same call twice: once with FP saved, once with --no-fp. The --no-fp run must leave the
# target's FP state changed, or the saving was never necessary and this suite is testing
# nothing.
R1=$("$CALL" "$TPID" --gadget "$GAD" --func "$FMUL_A" --fp --args 3.0,3.0 2>&1)
echo "$R1" | sed -n '/fp:/p;/RETURN/p' | sed 's/^/  save-fp  /'
R2=$("$CALL" "$TPID" --gadget "$GAD" --func "$FMUL_A" --fp --no-fp --args 3.0,3.0 2>&1)
echo "$R2" | sed -n '/FP after/p;/RETURN/p' | sed 's/^/  no-fp    /'
# Report, do not assert: whether the call clobbers FP depends on the compiler, and a
# compiler that happens not to use d-registers here would make --no-fp look safe. Stated
# rather than claimed -- and the two branches must stay exclusive, because the first version
# printed the second line unconditionally and the run reported both answers at once.
if echo "$R2" | grep -q 'DIFFERENT'; then
    echo "  NOTE: --no-fp left FP corrupted (as expected) -- saving is load-bearing"
else
    echo "  NOTE: --no-fp left FP unchanged, so THIS call did not clobber FP and this run"
    echo "        does not demonstrate that saving is load-bearing. Try call_deep."
fi

echo
echo "=== 6. call_deep(3) -- 64 stack doubles in a loop, SP and FP both must survive ==="
# This is the function that makes the FP saving necessary rather than merely correct: 64
# volatile doubles on the stack, so it uses d-registers heavily AND moves SP far. A tracer
# that failed to restore either would corrupt the target here and not in call_add.
R3=$("$CALL" "$TPID" --gadget "$GAD" --func "$DEEP_A" --args 3 2>&1)
echo "$R3" | sed 's/^/  /'
GOT3=$(echo "$R3" | sed -n 's/.*RETURN  d0=\([0-9.eE+-]*\).*/\1/p' | head -1)
# Asserted, not recorded. The expected value was computed independently in Python from the
# same arithmetic (acc[i]*1.000001+0.5 three times, summed) and is bitwise-stable because
# every operation is a single IEEE-754 double op in the same order on both sides.
case "$GOT3" in
    2112.0061440060795|2112.00614400608*) echo "  PASS  call_deep(3) = 2112.0061440060795"
                                          pass=$((pass+1)) ;;
    *) echo "  FAIL  call_deep(3): expected 2112.0061440060795, got $GOT3"
       fail=$((fail+1)) ;;
esac

echo
echo "=== 7. target must still be alive and spinning ==="
sleep 1
if kill -0 "$TPID" 2>/dev/null; then
    echo "  PASS  target alive after $(($pass+$fail)) calls"
    pass=$((pass+1))
else
    echo "  FAIL  target died -- a call destroyed it"
    fail=$((fail+1))
fi

kill -9 "$TPID" 2>/dev/null
echo
echo "============================================================"
echo "PASS=$pass FAIL=$fail"
[ "$fail" = 0 ] && exit 0 || exit 1
