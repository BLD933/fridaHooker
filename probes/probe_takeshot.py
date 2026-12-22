#!/usr/bin/env python3
"""Settle whether Table::takeShot runs in this build, and on which thread.

WHAT IS IN DOUBT, AND WHY IT IS WORTH A SHOT
    `eng+0x3A93720` (Ghidra `FUN_7888D06720`) is the only function in the engine
    image that computes a launch velocity and writes the physics gate:

        fmul  d0, d10, d0        ; power * cos(angle)
        fmul  d1, d10, d1        ; power * sin(angle)
        ...
        strb  w8, [x0, #0x18]    ; the gate byte

    If it runs on a real shot, a script can fire through the game's own path
    instead of writing a velocity by hand.  Two earlier probes said it does not
    (docs/GHIDRA-SETUP.md: "0 traps, real shot, control 32"), but BOTH armed only
    the physics thread.  The gate byte is written by code that is not in any of
    the four engine mappings -- which is exactly what a JNI/UI-thread caller
    would look like.  So "dead" and "live on another thread" are still both open,
    and the difference decides whether actuator A exists at all.

WHAT THIS PROBE DOES DIFFERENTLY
    1. CONTROL FIRST.  A breakpoint at `step+0x40` on the physics thread is armed
       and must trap before anything else is believed.  `step+0x40` is the
       prologue (`mov x22, x1`), above the timestep early-out, so it runs whether
       or not the table is moving -- measured at 2 traps in 0.11 s at rest.  A
       control that does not trap invalidates the run; it is not evidence that
       takeShot is dead.
    2. EVERY THREAD, NOT ONE.  The default scan is `tid_scan`, which arms one
       breakpoint on each thread in one round trip and reports hits per tid.  A
       hit on a thread other than the physics one is the interesting answer, and
       a single-thread probe can only ever miss it.
    3. BOTH ABI SHAPES.  The recorded calling convention (`x0`=object,
       `x1`=&power, `x2`=&aim, `x3`=&spin) came from static analysis, never from a
       trap.  Each argument is decoded as a POINTER (dereferenced 1-3 doubles) and
       as a VALUE (the register bits reinterpreted as a double), and matched
       against the live fields sampled at ~30 Hz during the window.
    4. A MACHINE-READABLE VERDICT.  The `TAKE_*` lines at the end are what
       `game/shot_ctl.py` copies; the prose above them is for the operator.

USAGE

    # shot 1 -- does it run at all, and on which thread?
    python3 probes/probe_takeshot.py

    # shot 2 -- read the ABI on the thread the scan named
    python3 probes/probe_takeshot.py --tid 12345

    python3 probes/probe_takeshot.py --tid 12345 --secs 30   # longer window
    python3 probes/probe_takeshot.py --control-only          # harness check only

EXIT CODES
    0  a verdict was produced (live or dead)
    2  no physics thread / no live shot object -- not at a table
    3  CONTROL FAILED -- the breakpoint harness saw nothing; the run means nothing
    4  NO SHOT OBSERVED -- the window measured nothing; run it again and fire

READ-ONLY apart from the hardware breakpoints, which are disarmed by the probe.
"""
import argparse
import math
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import predict_shot as P                                    # noqa: E402
from game.shot_state import (ShotStateReader, SHOT_AIM_HOLDER,   # noqa: E402
                             SHOT_POWER_RAW, HOLDER_AIM, ENGLISH_VAL,
                             CUE_CLASS_OFF, TABLE_CLASS_OFF, GM_CLASS_OFF)

TAKE_SHOT_OFF = 0x3A93720       # eng+ ; Ghidra FUN_7888D06720
STEP_PROLOGUE = 0x40            # step+0x40 is `mov x22, x1`, above the early-out
R_BALL = 3.80048                # the engine's ball radius (src/hud/hud.h)

# A trap's argument is compared to a live field with this much slack.  The values
# are passed by value out of memory, so a correct match is bit-identical; the
# slack exists only to absorb a double that went through a float register.
TOL = 1e-9


def log(msg):
    print(msg, flush=True)


# ---------------------------------------------------------------- transport

def game_pid():
    out = P.sh("pidof " + P.PKG)
    return int(out.split()[0]) if out.split() else None


def _u64(b, off=0):
    return struct.unpack_from("<Q", b, off)[0]


def _f64(b, off=0):
    return struct.unpack_from("<d", b, off)[0]


def _looks_ptr(v):
    return 0x100000000 <= v < 0x1000000000000 and (v & 7) == 0


def _class_of(pid, obj):
    b = P.read_mem(pid, obj, 8)
    return _u64(b) if b and len(b) == 8 else 0


# ---------------------------------------------------------------- control

def read_x22(pid, tid, step, secs=6):
    """Trap the step prologue and return (traps, x22).

    `step+0x40` is reached on every call of the physics step, before the
    timestep check, so this works on a table at rest -- no shot needed and no
    waiting.  One sample is enough, so rdwatch disarms immediately.
    """
    out = P.sh("timeout %d /data/local/tmp/rdwatch %d %x %x %d 1 2>&1"
               % (secs + 10, tid, step + STEP_PROLOGUE, 1 << 22, secs),
               timeout=secs + 20)
    traps = _traps(out)
    x22 = None
    for line in out.splitlines():
        if "x22=" in line:
            try:
                x22 = int(line.split("x22=")[1].split()[0], 16)
            except ValueError:
                pass
            break
    return traps, x22


def _traps(out):
    m = re.search(r"\btraps=(\d+)", out)
    return int(m.group(1)) if m else -1


# ---------------------------------------------------------------- live state

def rack_signature(pid):
    """{id: (x, y, state)} -- the proof that a shot actually happened.

    A scan that reports "no thread reaches takeShot" after a window in which
    nobody fired is a test measuring nothing, and this project has paid for that
    failure before (docs/GHIDRA-SETUP.md, "Method note worth keeping").  Ball
    motion is the one thing the game cannot fake, so the probe refuses to draw
    a conclusion without it.

    Reading the rack goes through game.shot_ctl, which follows the learned
    table chain; importing it here keeps the two definitions of "the rack" from
    drifting apart.
    """
    from game.shot_ctl import ShotCtl
    ctl = ShotCtl(pid=pid)
    ctl.locate()
    return ctl.rack()


def shot_happened(before, after):
    """(did a ball move or change state, one-line reason)."""
    for bid, b in before.items():
        a = after.get(bid)
        if not a:
            continue
        if b["state"] != a["state"]:
            return True, "ball %d state %d -> %d" % (bid, b["state"], a["state"])
        if math.hypot(a["x"] - b["x"], a["y"] - b["y"]) > 0.5:
            return True, "ball %d moved %.2f units" % (
                bid, math.hypot(a["x"] - b["x"], a["y"] - b["y"]))
    return False, None


def print_state(s):
    log("  aim        %9.3f deg  (%.6f rad)" % (s["angle_deg"], s["aim_rad"]))
    log("  power raw  %9.4f      scaled %.3f  hud %.0f"
        % (s["power_raw"], s["power_scaled"] or 0.0, s["power_hud"]))
    log("  english    (%.3f, %.3f)" % s["english"])
    cs = s.get("cue_stats") or {}
    log("  k_base     %9.3f      k_spin %.6f"
        % (cs.get("k_base", float("nan")), cs.get("k_spin", float("nan"))))
    log("  gm %#x  table %#x  shot %#x  holder %#x  english_ctrl %s"
        % (s["gm"], s["table"], s["shot"], s["holder"],
           ("%#x" % s["english_ctrl"]) if s.get("english_ctrl") else "none"))


# ---------------------------------------------------------------- ABI decode

def _spin_from(s, k_spin):
    """The spin triple takeShot builds, per src/hud/hud_sim.c build():
    scalar = k_spin * v / r ; (uy*ey, -ux*ey, ex) * scalar."""
    raw = s["power_raw"]
    k = (s.get("cue_stats") or {}).get("k_base") or 0.0
    if not (0.0 < raw <= 1.0 and k > 100.0 and k_spin):
        return None
    v = k * (1.0 - math.sqrt(1.0 - raw))
    ux, uy = math.cos(s["aim_rad"]), math.sin(s["aim_rad"])
    ex, ey = s["english"]
    sc = k_spin * v / R_BALL
    return (uy * ey * sc, -ux * ey * sc, ex * sc)


def _targets(s, k_spin):
    """Named live values an argument could legitimately equal."""
    t = [("power_raw", s["power_raw"]), ("aim_rad", s["aim_rad"]),
         ("aim_deg", s["angle_deg"]),
         ("english_x", s["english"][0]), ("english_y", s["english"][1])]
    sp = _spin_from(s, k_spin)
    if sp:
        t += [("spin_x", sp[0]), ("spin_y", sp[1]), ("spin_z", sp[2])]
    return t


def _match(a, b):
    return abs(a - b) <= TOL + TOL * abs(b)


def _hits(v, targets):
    return [name for name, t in targets if _match(v, t)]


def analyse_arg(pid, reg, value, targets):
    """Print and return the decoded shapes of one argument register.

    A pointer argument is dereferenced and read as 1, 2 and 3 consecutive
    doubles -- a `&double`, a `{x,y}` pair and a `{x,y,z}` spin vector are the
    three shapes the call sites use.  A by-value double is the register bits
    reinterpreted.  Both are printed, because the disassembly-derived ABI was
    never confirmed by a trap and one of these is going to be wrong.
    """
    out = {"reg": reg, "raw": value, "kind": "unknown", "matches": []}
    as_double = struct.unpack("<d", struct.pack("<Q", value))[0]
    d_ok = math.isfinite(as_double) and abs(as_double) < 1e9
    if d_ok:
        hits = _hits(as_double, targets)
        log("  %-3s %#018x  value->double %+.9f  %s"
            % (reg, value, as_double, ("MATCH " + ",".join(hits)) if hits else ""))
        if hits:
            out["kind"] = "values"
            out["matches"] += [("value", h, as_double) for h in hits]
    else:
        log("  %-3s %#018x  value->double  (not a finite double)" % (reg, value))

    if _looks_ptr(value):
        blob = P.read_mem(pid, value, 32)
        if blob and len(blob) == 32:
            vals = struct.unpack("<4d", blob)
            log("  %-3s            *ptr = %s"
                % (reg, " ".join("%+.9f" % v for v in vals[:3])))
            for n in (1, 2, 3):
                hits = [h for h in (_hits(vals[k], targets) for k in range(n)) if h]
                if hits:
                    log("  %-3s            %d double(s) MATCH %s"
                        % (reg, n, ",".join(hits)))
                    out["kind"] = "pointers" if out["kind"] != "values" else "mixed"
                    out["matches"] += [("ptr%d" % n, h, 0.0) for h in hits]
            if _hits(vals[0], targets) and _hits(vals[1], targets):
                log("  %-3s            pair {%s, %s}"
                    % (reg, ",".join(_hits(vals[0], targets)),
                       ",".join(_hits(vals[1], targets))))
        else:
            log("  %-3s            *ptr unreadable" % reg)
    return out


# ---------------------------------------------------------------- scan modes

def scan_threads(pid, addr, secs):
    """Every thread, one round trip.  {tid: hits} or None if the scan could not run."""
    dev = P._dev()
    if dev is None:
        log("  no hookerd transport -- cannot scan every thread")
        return None
    log("  arming one breakpoint on every thread for %d s ..." % secs)
    try:
        counts = dev.tid_scan(pid, addr, secs=secs)
    except Exception as e:                                   # noqa: BLE001
        log("  tid_scan failed: %s" % e)
        return None
    return counts


def watch_one(pid, tid, addr, secs):
    """Arm rdwatch on one thread and return its raw output.

    x0..x7 and THREE samples, not one: a real shot trapped takeShot three times
    on the physics thread, and the arguments are only meaningful on the call
    that carries the release values.  Eight registers cost eight slots in the
    ring, which three samples easily fit.
    """
    out = P.sh("timeout %d /data/local/tmp/rdwatch %d %x 0xff %d 3 2>&1"
               % (secs + 15, tid, addr, secs), timeout=secs + 30)
    return out


def parse_samples(out):
    rows = []
    for line in out.splitlines():
        if "ip=" not in line:
            continue
        row = {}
        for k, v in re.findall(r"(x\d+)=(0x[0-9a-f]+)", line):
            row[k] = int(v, 16)
        if row:
            rows.append(row)
    return rows


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--secs", type=int, default=20, help="shot window (default 20)")
    ap.add_argument("--tid", type=int, default=None,
                    help="arm takeShot on this thread instead of scanning them all")
    ap.add_argument("--control-only", action="store_true",
                    help="only prove the breakpoint harness works, then exit")
    args = ap.parse_args()

    pid = game_pid()
    if not pid:
        log("the game is not running")
        return 2
    base = P.engine_base(pid)
    step, fetch = P.find_step_and_fetch(pid, base)
    tid, hits = P.pick_physics_tid(pid, base, step)
    target = base + TAKE_SHOT_OFF
    log("pid %d  base %#x  step %#x  fetch %#x" % (pid, base, step, fetch))
    log("physics tid %s (%d hits)  takeShot %#x" % (tid, hits, target))

    if not tid:
        log("no thread reaches the physics step -- not at a table")
        return 2

    # ---- 1. control, before anything else is believed
    ctraps, x22 = read_x22(pid, tid, step)
    log("\n[control] step+0x40 on tid %d: traps=%d  x22=%s"
        % (tid, ctraps, ("%#x" % x22) if x22 else "none"))
    if ctraps <= 0 or not x22:
        log("\nCONTROL FAILED -- the breakpoint harness saw nothing on the physics\n"
            "thread.  Nothing this probe says about takeShot would mean anything.")
        return 3

    # ---- 2. live shot object
    log("\n[live] locating the shot object ...")
    reader = ShotStateReader(pid, base)
    if not reader.locate():
        log("no live shot object -- not at a table (%s)" % reader.last_error)
        return 2
    s0 = reader.sample()
    if not s0:
        log("shot object found but the fields did not read (%s)" % reader.last_error)
        return 2
    # sample() does not carry the english controller's address (it is a property
    # of the located object, not of a reading), and the gate comparison needs it.
    s0["english_ctrl"] = reader.english_ctrl
    print_state(s0)

    log("\n[gate] the step branches on the byte at x22; the static analysis said\n"
        "       takeShot writes [x0+0x18].")
    log("       x22                %#x" % x22)
    log("       shot + 0x18        %#x  %s"
        % (s0["shot"] + 0x18,
           "SAME" if x22 == s0["shot"] + 0x18 else "DIFFERENT"))
    for name, obj in (("shot", s0["shot"]), ("table", s0["table"]),
                      ("gm", s0["gm"]), ("holder", s0["holder"])):
        if obj == x22:
            log("       x22 IS the %s" % name)
    gcls = _class_of(pid, x22)
    if gcls:
        log("       class at x22       %#x  (VisualCue %s, Table %s, GameManager %s)"
            % (gcls, gcls == base + CUE_CLASS_OFF, gcls == base + TABLE_CLASS_OFF,
               gcls == base + GM_CLASS_OFF))
    else:
        log("       class at x22       0 -- a plain struct, not an object")

    if args.control_only:
        log("\ncontrol OK; stopping as asked")
        return 0

    # ---- 3. the shot
    before = rack_signature(pid)
    if args.tid:
        log("\n[shot] arming takeShot on tid %d for %d s" % (args.tid, args.secs))
        log(">>> FIRE A REAL SHOT NOW <<<")
        out = watch_one(pid, args.tid, target, args.secs)
        ttraps = _traps(out)
        samples = parse_samples(out)
        counts = None
        log("  traps=%d  samples=%d" % (ttraps, len(samples)))
        for row in samples[:4]:
            log("  ip=%#x %s" % (row.get("ip", 0),
                                 " ".join("%s=%#x" % (k, row[k])
                                          for k in ("x0", "x1", "x2", "x3",
                                                    "x4", "x5", "x6", "x7")
                                          if k in row)))
    else:
        log("\n[shot] scanning EVERY thread for takeShot for %d s" % args.secs)
        log(">>> FIRE A REAL SHOT NOW <<<")
        counts = scan_threads(pid, target, args.secs)
        ttraps = -1
        samples = []

    after = rack_signature(pid)
    fired, why = shot_happened(before, after)
    log("\n[shot] %s" % (("a shot happened -- " + why) if fired else
                         "NOTHING MOVED in the window"))

    # The state right after the trap is the only reading taken close to the
    # event: rdwatch exits on the first sample, so this lands within ~10 ms of
    # the launch.  Power may already have been reset by the game; the aim has not.
    s1 = reader.sample()
    if s1:
        s1["english_ctrl"] = reader.english_ctrl
        log("  live after the window: aim %.3f deg  raw %.4f  english (%.3f, %.3f)"
            % (s1["angle_deg"], s1["power_raw"], s1["english"][0], s1["english"][1]))

    # ---- 4. verdict
    log("\n=== VERDICT ===")
    log("CONTROL_TRAPS %d" % ctraps)
    log("GATE_IS_SHOT_PLUS_18 %d" % (1 if x22 == s0["shot"] + 0x18 else 0))
    log("SHOT_OBSERVED %d" % (1 if fired else 0))

    if not fired:
        log("TAKE_SHOT_LIVE unknown")
        log("\nNOTHING MOVED, so the window measured nothing.  The control proves the\n"
            "breakpoint harness works; it does not prove takeShot is dead.  Fire a\n"
            "real shot inside the window and run again.")
        return 4

    if not args.tid:
        if counts is None:
            log("TAKE_SCAN FAILED")
            return 3
        live = sorted(((t, c) for t, c in counts.items() if c > 0),
                      key=lambda kv: -kv[1])
        log("THREADS_ARMED %d" % len(counts))
        log("TAKE_THREADS_WITH_HITS %d" % len(live))
        for t, c in live[:6]:
            log("  tid %-7d %d hits%s" % (t, c, "  <- the physics thread"
                                          if t == tid else ""))
        log("TAKE_SHOT_LIVE %d" % (1 if live else 0))
        if live:
            log("TAKE_TID %d" % live[0][0])
            log("\nIt runs.  Re-run with `--tid %d` and fire a second shot to read\n"
                "the argument ABI." % live[0][0])
        else:
            log("\nNo thread in the process reaches %#x during a real shot, and a\n"
                "shot DID happen (see SHOT_OBSERVED above).  With a live control on\n"
                "the physics thread, that is the answer: the launch path is not this\n"
                "function.  Use the velocity write." % target)
        return 0

    log("TAKE_TID %d" % args.tid)
    log("TAKE_TRAPS %d" % ttraps)
    if ttraps <= 0:
        log("TAKE_SHOT_LIVE 0")
        log("\nNothing trapped on tid %d, but the rack moved -- so the shot went\n"
            "through some other path.  %#x is not it." % (args.tid, target))
        return 0

    # ---- 5. ABI
    k_spin = (s0.get("cue_stats") or {}).get("k_spin")
    targets = _targets(s1 or s0, k_spin)
    log("\n[abi] matching the trapped registers against the live values")
    log("  targets: " + "  ".join("%s=%+.6f" % (n, v) for n, v in targets))
    results = []
    for row in samples:
        log("  --- ip %#x" % row.get("ip", 0))
        x0 = row.get("x0")
        if x0 is not None:
            who = {s0["shot"]: "shot", s0["table"]: "table", s0["gm"]: "gm",
                   s0["holder"]: "holder", x22: "gate-block",
                   x22 - 0x18: "gate-block-0x18"}.get(x0)
            log("  x0  %#018x  %s" % (x0, ("IS the " + who) if who else "unknown object"))
        for reg in ("x1", "x2", "x3"):
            if reg in row:
                results.append(analyse_arg(pid, reg, row[reg], targets))

    kinds = {r["kind"] for r in results}
    log("TAKE_SHOT_LIVE 1")
    log("TAKE_X0 %s" % next((("%#x" % row["x0"]) for row in samples
                             if "x0" in row), "?"))
    log("TAKE_ARG_KIND %s"
        % ("mixed" if len(kinds) > 1 else (kinds.pop() if kinds else "unknown")))
    spin = [r for r in results if r["reg"] == "x3"]
    if spin and any(m[1].startswith("spin_") for m in spin[0]["matches"]):
        log("TAKE_SPIN_KIND spin")
    elif spin and any(m[1].startswith("english") for m in spin[0]["matches"]):
        log("TAKE_SPIN_KIND english")
    else:
        log("TAKE_SPIN_KIND unknown")
    return 0


if __name__ == "__main__":
    sys.exit(main())
