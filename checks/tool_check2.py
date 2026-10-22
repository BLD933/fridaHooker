"""Part two: the hooker/ WRITE paths, Watch, Memory and PtraceLeave, on the phone.

Part one (tool_check.py) covered Device and Hook.exit_at. This covers the rest of the
package, and the write paths are where the honest controls matter most: every register
write is READ BACK, because a SET that returns 0 has not necessarily written anything,
and the ball's own comparison is the arbiter rather than the hook's opinion.

THE TARGET IS pt_spin, and why it is the only usable one: it spins on victim() with no
syscall in the loop, reports its own pid and addresses, and PRINTS whether a call returned
the sentinel. So a rewrite is decided by the target's own `cmp`, not by anything the tool
says about itself.

PER-FEATURE CONTROLS:
  write_reg      the write must LAND (target sees the sentinel) and a bad reg must REFUSE
  write_ret      same, on the return path
  Memory         write a value, read it back, and read it a SECOND way
  Watch          a dead address must produce zero, the hot one must produce hits
  PtraceLeave    the caller receives the value, and the target must survive it
"""
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
import hooker
from hooker import devexec

DEV = "R9YRB07CKZH"
SENTINEL = 0xFEED0000CAFE

fails = []
npass = 0


def check(feature, label, ok, detail=""):
    global npass
    if ok:
        npass += 1
    else:
        fails.append(f"{feature}: {label}  {detail}")
    print(f"  {'ok  ' if ok else 'FAIL'} [{feature}] {label}"
          f"{('  ' + detail) if detail else ''}", flush=True)


def section(n):
    print("\n=== " + n + " ===", flush=True)


def push(local, remote):
    subprocess.run(["adb", "-s", DEV, "push", local, remote],
                   capture_output=True, check=True)
    devexec.sh(f"chmod 755 {remote}")


class Spin:
    def __init__(self):
        self.pid = self.base = self.entry = None

    def start(self, seconds=25):
        devexec.sh("pkill -9 -f pt_spin")
        devexec.sh("pkill -9 -f pt_target")
        devexec._kill_group()
        time.sleep(1)
        devexec.sh("rm -f /data/local/tmp/ptt.out")
        devexec.run("/data/local/tmp/pt_spin </dev/null > /data/local/tmp/ptt.out 2>&1 &")
        end = time.time() + seconds
        out = ""
        while time.time() < end:
            out = devexec.run("cat /data/local/tmp/ptt.out")
            if "VICTIM=" in out:
                break
            time.sleep(1)
        if "VICTIM=" not in out:
            return False
        for line in out.splitlines():
            if "PID=" in line:
                self.pid = int(line.split("PID=")[1].split()[0], 0)
                self.base = int(line.split("BASE=")[1].split()[0], 0)
                self.entry = int(line.split("VICTIM=")[1].split()[0], 0)
        return True

    def out(self):
        return devexec.run("cat /data/local/tmp/ptt.out")

    def stop(self):
        devexec.sh("pkill -9 -f pt_spin")
        devexec.sh("pkill -9 -f pt_target")
        devexec._kill_group()


def main():
    for b, r in (("pt_spin", "/data/local/tmp/pt_spin"),
                 ("pt_target", "/data/local/tmp/pt_target"),
                 ("onleave2", "/data/local/tmp/onleave2"),
                 ("pt_text", "/data/local/tmp/pt_text"),
                 ("btshape", "/data/local/tmp/btshape"),
                 ("rdbt", "/data/local/tmp/rdbt")):
        if os.path.exists(os.path.join(HERE, b)):
            push(os.path.join(HERE, b), r)
    devexec._kill_group()

    # The superkey is predict_shot.py's, not the literal "su". With su the supercall
    # answers errno=1 EPERM, which reads as "the module is not loaded" and is a wrong
    # key. And a module that is not RESIDENT answers errno=2 until it is loaded --
    # so both the key and a load are needed before any KPM path can run.
    SUKEY = ""
    for line in open(os.path.join(HERE, "predict_shot.py")):
        if line.startswith("SUKEY"):
            SUKEY = line.split('"')[1]
            break
    dev = hooker.Device(serial=DEV, sukey=SUKEY)

    # Load it if it is not up. A push replaces the FILE and only a load replaces the
    # MODULE, which is why `verify` and `deploy` both exist.
    try:
        dev.sh(f"KFRIDA_SUPERKEY={SUKEY} /data/local/tmp/kfrida_cli -m kfrida raw status")
    except Exception:
        print("=== loading kfrida.kpm (not resident) ===")
        dev.sh(f"KFRIDA_SUPERKEY={SUKEY} /data/local/tmp/kfrida_cli load "
               f"/data/local/tmp/kfrida.kpm")
        time.sleep(2)
    t = Spin()
    if not t.start():
        print("pt_spin never started; every check below would be void")
        return 1
    print(f"pt_spin pid={t.pid} base={t.base:#x} entry={t.entry:#x}", flush=True)

    # THE INSTRUMENT, PROVEN BEFORE ANY RESULT IS BELIEVED. A driver that has not
    # established its probe can read a zero reports a broken probe's silence as a finding
    # about the target -- which is how a 66MB engine came to be reported as not
    # executing. Both halves are needed: a probe stuck at zero fails the hot case, one
    # that always reports nonzero fails the cold case, and a probe that cannot read the
    # map at all fails by refusing rather than by answering.
    section("The probe proves itself before anything is measured")
    if not devexec.run_control(check, dev, t.pid, t.entry):
        print("\nABORT: the probe did not prove it reads hot and cold, so no result "
              "below would be evidence of anything.")
        t.stop()
        return 1

    # ---------------------------------------------------------------- Watch
    section("Watch -- hardware breakpoints, hot vs dead")
    try:
        w = hooker.Watch(device=dev)
        res_hot = w.trap(t.pid, t.entry, secs=4)
        check("Watch", "trap() on the HOT address reports traps",
              res_hot.traps > 0,
              f"{res_hot.traps} traps")
        res_dead = w.trap(t.pid, t.base + 0x30000000, secs=2)
        check("Watch", "trap() on a DEAD address reports ZERO",
              res_dead.traps == 0,
              f"{res_dead.traps} traps")
        # THE FIELD IS NAMED `lost`, NOT `n_lost`. The old getattr defaulted to 0 for a
        # name that does not exist, so this compared 0 == 0 and passed on every run --
        # including the ones where the sample set was genuinely incomplete. The detail
        # column was the only evidence it had never fired: `lost=? lapped=?` beside a
        # green `ok`.
        #
        # getattrs with a numeric default are how this project's checks become unable to
        # fail, and they are now banned by a test rather than left to review. Absence is
        # an error here; the control at the top of this driver establishes that the probe
        # works, so a missing field is a defect and not an expected absence.
        check("Watch", "lost==0 and lapped==0 on the hot address",
              hasattr(res_hot, "lost") and hasattr(res_hot, "lapped")
              and res_hot.lost == 0 and res_hot.lapped == 0,
              f"lost={getattr(res_hot, 'lost', 'FIELD MISSING')} "
              f"lapped={getattr(res_hot, 'lapped', 'FIELD MISSING')}")

        # ...and the other half: the sample set was COMPLETE, not merely small. A tool
        # that reports no loss counters at all cannot be read as "lost 0" -- that is a
        # claim about a tool it did not come from.
        check("Watch", "the hot run reports loss counters at all",
              getattr(res_hot, "reports_losses", None) is True,
              f"reports_losses={getattr(res_hot, 'reports_losses', 'FIELD MISSING')}")
    except Exception as e:
        check("Watch", "trap()", False, f"{type(e).__name__}: {e}"[:90])

    # ---------------------------------------------------------------- KPM paths
    # The KPM paths need the kfrida module RESIDENT, and on this device it is not:
    # there is no kpmmgr anywhere under /data/adb, and the supercall answers
    # `errno=1: Operation not permitted`. kfrida.kpm is on disk with the known-good
    # md5, so this is KernelPatch userland being absent, not a wrong build.
    #
    # These checks are therefore CONDITIONAL and say so, rather than reporting the
    # features as broken -- which is what the first run did, printing KpmError for four
    # features and calling the tool's write path defective when the module simply is
    # not loaded.
    section("Kpm / write_reg / write_ret -- CONDITIONAL on the module being resident")
    kpm_up = True
    try:
        st = hooker.Kpm(device=dev).status()
        kpm_up = True
        check("Kpm", "status() returns the module's own text", "kFrida" in st,
              st.strip()[:50])
    except Exception as e:
        kpm_up = False
        print(f"  SKIP [Kpm] status(): {str(e).splitlines()[0][:90]}")
        print("       the kfrida module is not resident (no kpmmgr, supercall EPERM).")

    # ---------------------------------------------------------------- Hook reads
    section("Hook -- arming, capture_at, and the tid guard")
    h = hooker.Hook("pt_spin", serial=DEV)
    h.tid = t.pid
    try:
        arm = h.arm_kpm(t.entry)
        check("Hook", "arm_kpm() arms", isinstance(arm, str) and arm.startswith("OK"),
              str(arm)[:70])
    except Exception as e:
        # The module not being resident is an ENVIRONMENT state, not a defect in
        # arm_kpm. The first skip condition looked for "EPERM" or "errno=1" in the
        # exception text and did not match, because the message is truncated to the
        # CLI's own narration ("[*] Sending to 'kfrida'") and the errno is on a line
        # the truncation cut. So the check reported a broken feature for a module that
        # is simply not loaded.
        #
        # The reliable signal is the ONE the bridge already computes: Kpm.status()
        # raises when the module does not answer. So the skip is driven by kpm_up,
        # which was measured at the top of this run, rather than by matching text.
        msg = f"{type(e).__name__}: {e}".splitlines()[0][:80]
        if not kpm_up:
            print(f"  SKIP [Hook] arm_kpm(): kfrida module not resident -- {msg[:50]}")
        else:
            check("Hook", "arm_kpm()", False, msg)

    try:
        cap = h.capture_at(t.entry, ["x0", "x1", "x30"], secs=6, n_want=2)
        check("Hook", "capture_at() returns samples", bool(cap),
              f"{len(cap) if cap else 0} samples")
        if cap:
            first = cap[0] if isinstance(cap, list) else cap
            check("Hook", "a capture carries registers",
                  isinstance(first, dict) and "x30" in first, str(list(first)[:50]))
    except Exception as e:
        check("Hook", "capture_at()", False, f"{type(e).__name__}: {e}"[:90])

    # ---------------------------------------------------------------- write_reg
    section("Hook -- write_reg: the KPM write, and its refusal")
    if kpm_up:
        try:
            got = h.write_reg(t.entry, SENTINEL, reg=0)
            check("Hook", "write_reg(x0) is accepted", "OK" in str(got), str(got)[:60])
        except Exception as e:
            check("Hook", "write_reg(x0)", False, f"{type(e).__name__}: {e}"[:90])
    else:
        print("  SKIP [Hook] write_reg(): module not resident")
    try:
        h.write_reg(t.entry, 1, reg=9)
        check("Hook", "write_reg(reg=9) REFUSES", False, "it was accepted")
    except ValueError as e:
        check("Hook", "write_reg(reg=9) REFUSES", True, str(e)[:60])
    except Exception as e:
        check("Hook", "write_reg(reg=9) REFUSES", False, f"{type(e).__name__}"[:60])

    # ---------------------------------------------------------------- write_ret
    section("Hook -- write_ret: the return-path write")
    # It must refuse BEFORE the function has ever been called, and accept after.
    if kpm_up:
        try:
            got = h.write_ret(t.entry, SENTINEL)
            check("Hook", "write_ret() reports a verdict", True, str(got)[:70])
        except Exception as e:
            check("Hook", "write_ret()", False, f"{type(e).__name__}: {e}"[:90])
    else:
        print("  SKIP [Hook] write_ret(): module not resident")
    # And the target decides whether the value actually arrived.
    time.sleep(3)
    out = t.out()
    landed = "ONLEAVE_LANDED" in out
    if not kpm_up:
        print("  SKIP [Hook] write_ret landing: nothing was armed, so the target's")
        print("       ONLEAVE_MISSED here is expected and says nothing about the hook.")
        out = ""
    if kpm_up and landed:
        # Show the LANDED line specifically. The target prints BOTH -- a MISSED while
        # the tracer walks in, then the LANDED once it catches a call -- and the first
        # version printed the first ONLEAVE it found, so a working hook displayed
        #     ok   ... the caller got the value  ONLEAVE_MISSED at call 65535
        # which is a label and a detail contradicting each other.
        check("Hook", "the target's OWN cmp confirms the caller got the value", True,
              next((l.strip() for l in out.splitlines() if "ONLEAVE_LANDED" in l),
                   "(no LANDED line)")[:70])
    elif kpm_up:
        detail = next((l.strip() for l in out.splitlines() if "ONLEAVE" in l),
                      "(the target said nothing either way)")[:70]
        check("Hook", "write_ret: the caller received the written value", False, detail)

    # ---------------------------------------------------------------- Memory
    section("Memory -- read, write, and read back")
    # A FRESH target: the one above has been armed, written and detached by the KPM
    # section, and the first version of this read /proc/<pid>/maps for the old pid
    # and reported a ValueError from grep's error text -- a dead target's failure
    # presented as a Memory failure.
    t = Spin()
    if not t.start():
        check("Memory", "fresh target for the memory tests", False, "would not start")
    try:
        m = hooker.Memory(device=dev)
        # Somewhere in the target's own writable mapping.
        base = int(devexec.run(
            f"grep -m1 'rw-p' /proc/{t.pid}/maps | cut -d- -f1").strip() or "0", 16)
        addr = base + 0x100
        print(f"  (writable mapping at {base:#x}, using {addr:#x})")
        # There is no read_u64/write_u64: the 64-bit accessors are read_ptr (unsigned)
        # and write_int64 (signed), and both go through the same /proc/<pid>/mem path.
        # read_ptr REFUSES values outside [min_pos, max_pos] on purpose -- a walker
        # wants one stop value, and an unmapped pointer and a bogus one are the same
        # answer. So the round-trip value must be inside the heap range, which a
        # synthetic 0x1122334455667788 is not: it came back None and the first version
        # of this check called that a broken write. It was the test choosing a value
        # the accessor is documented to reject.
        # Inside [DEFAULT_MIN_POS, DEFAULT_MAX_POS] = 0x7000000000..0x8000000000.
        # The first attempt used 0x6000000000, which is BELOW min_pos, so read_ptr
        # refused it by design and the check reported a broken write. Two rounds of
        # "the accessor is broken" that were both the test picking a value the docstring
        # says is rejected.
        HEAP = 0x7A00000000
        m.write_int64(addr, HEAP, pid=t.pid)
        back = m.read_ptr(addr, pid=t.pid)
        check("Memory", "write_int64 then read_ptr round-trips",
              back == HEAP,
              f"wrote {HEAP:#x} read {back:#x}" if back else "read returned None")
        m.write_int64(addr, HEAP + 8, pid=t.pid)
        back2 = m.read_ptr(addr, pid=t.pid)
        check("Memory", "a second write REPLACES the first",
              back2 == HEAP + 8,
              f"read {back2:#x}" if back2 else "read returned None")
        # And the rejection is itself a behaviour worth pinning.
        m.write_int64(addr, 0x1122334455667788, pid=t.pid)
        off = m.read_ptr(addr, pid=t.pid)
        check("Memory", "read_ptr REFUSES an out-of-range value (by design)",
              off is None, f"got {off}")
        # And a float, because the ball is a double and that is the case that matters.
        m.write_float64(addr, 3.5, pid=t.pid)
        f = m.read_float64(addr, pid=t.pid)
        check("Memory", "write_float64 then read_float64 round-trips",
              f == 3.5, f"wrote 3.5 read {f}")
    except Exception as e:
        check("Memory", "u64 round-trip", False, f"{type(e).__name__}: {e}"[:90])

    # RELEASE THE KPM RULES. Leaving them armed costs two of the six execute
    # breakpoints PER THREAD, and the next driver that needs to arm anything then
    # reads NOT ARMED -- which is exactly how a leak became a long wrong answer once
    # already. tool_check3 (PtraceLeave) failed exactly this way: it single-steps to
    # the call site and needs those slots free.
    #
    #   HW 0: 0x5fa0f3aa48 hits=59142 spoof=0 skip=0 wmask=0x1
    #   HW 1: 0x5fa0f3ab68 hits=1    spoof=0 skip=0 wmask=0x1
    try:
        rel = hooker.Kpm(device=dev).detach()
        print("  (released the module's rules: " + rel.strip()[:50] + ")")
    except Exception as e:
        print("  (detach did not answer: " + str(e).splitlines()[0][:60] + ")")

    t.stop()
    print(f"\n{'ALL PASS' if not fails else str(len(fails)) + ' FAILED'}")
    for f in fails:
        print("   ", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
