#!/usr/bin/env python3
"""Live Omni-Directional & Multi-Power Pool Simulator Dashboard.

Provides REAL-TIME PRE-SHOT PREDICTION and POST-SHOT OUTCOME:
  - Continuously tracks stick direction (0°-360°) and power level (100-1000)
    as player aims and pulls the stick back on the phone screen.
  - Computes instant (<0.05ms) physics trajectory: target ball, cut angle,
    pocket alignment, pot score, and scratch warnings BEFORE releasing the shot.
  - Watches the rack at ~4 Hz and, once the balls settle, reports what the shot
    ACTUALLY did: which balls dropped, whether the cue ball scratched, and
    whether the pre-shot prediction held.
  - Interactive terminal controls (Arrow keys / WASD) to test any angle and power.
  - On-demand forked engine-loop ground-truth verification (Spacebar / 'v').

Usage:
  python3 game/live_radar.py                 # Live pre-shot + post-shot dashboard
  python3 game/live_radar.py --sweep         # Instant 360-deg sweep table
  python3 game/live_radar.py --angle 46.0    # Evaluate specific angle
"""
import argparse
import math
import os
import select
import struct
import subprocess
import sys
import termios
import threading
import time
import tty

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import predict_shot as P
import sample_traj as ST
from game.aim_solver import solve_polar_sweep, evaluate_shot, judge_shot, POWERS
from game.shot_state import ShotStateReader

# Screen to table world affine transformation constants (fit_screen.py)
SCREEN_W, SCREEN_H = 1600.0, 720.0
AFFINE_OFFSET_X = 799.48
AFFINE_SCALE_X = 3.87954
AFFINE_OFFSET_Y = 413.29
AFFINE_SCALE_Y = 3.93785

POWER_BAR_MAX_X = 220.0
POWER_BAR_MIN_Y = 140.0
POWER_BAR_MAX_Y = 600.0


def screen_to_world(sx, sy):
    """Convert landscape screen pixel coordinates to pool table world coordinates."""
    wx = (sx - AFFINE_OFFSET_X) / AFFINE_SCALE_X
    wy = (AFFINE_OFFSET_Y - sy) / AFFINE_SCALE_Y
    return wx, wy


class TouchListener(threading.Thread):
    """Reads live touchscreen events from Android /dev/input/event8."""

    def __init__(self, callback):
        super().__init__(daemon=True)
        self.callback = callback
        self.running = True
        self.proc = None

    def run(self):
        cmd = ["adb", "shell", "getevent", "/dev/input/event8"]
        try:
            self.proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1
            )
        except Exception:
            return

        raw_x = None
        raw_y = None

        while self.running and self.proc and self.proc.poll() is None:
            line = self.proc.stdout.readline()
            if not line:
                break
            parts = line.strip().split()
            if len(parts) >= 3:
                try:
                    ev_type = int(parts[0], 16)
                    ev_code = int(parts[1], 16)
                    ev_val = int(parts[2], 16)
                except ValueError:
                    continue

                if ev_type == 3:  # EV_ABS
                    if ev_code == 0x35:  # ABS_MT_POSITION_X (portrait X: 0..720)
                        raw_x = ev_val
                    elif ev_code == 0x36:  # ABS_MT_POSITION_Y (portrait Y: 0..1600)
                        raw_y = ev_val
                elif ev_type == 0 and ev_code == 0:  # SYN_REPORT
                    if raw_x is not None and raw_y is not None:
                        # Transform portrait touch to ROTATION_90 landscape screen:
                        # screen_x = portrait_y (0..1600)
                        # screen_y = 720 - portrait_x (0..720)
                        sx = float(raw_y)
                        sy = float(720 - raw_x)
                        self.callback(sx, sy)

    def stop(self):
        self.running = False
        if self.proc:
            try:
                self.proc.kill()
            except Exception:
                pass


def find_array(pid, tid, step, fetch, force_discover=False):
    """The ball-pointer array: cached first, probed (and re-cached) when missing."""
    array = None if force_discover else P.cached_array(pid, step)
    if not array:
        from probes.call_step import discover_array
        array = discover_array(pid, tid, step, fetch)
        if array:
            P.cache_array(pid, step, array)
    return array


def coalesce_ptrs(ptrs, span=ST.BALL, gap=0x100):
    """Group nearby ball pointers so one read covers several structs.

    The engine allocates most balls contiguously, so a rack is typically four
    spans rather than sixteen separate reads. Each span is [lo, hi, members].
    """
    spans = []
    for p, i in sorted((p, i) for i, p in enumerate(ptrs) if p):
        if spans and p <= spans[-1][1] + gap:
            spans[-1][1] = max(spans[-1][1], p + span)
            spans[-1][2].append((p, i))
        else:
            spans.append([p, p + span, [(p, i)]])
    return spans


def fast_ball_read(pid, ptrs):
    """All 16 ball structs in a few coalesced hookerd reads.

    ST.fresh_read_many writes one file per ball, tars them and pulls the tar --
    measured at 1.9 s per rack, which cannot power a 4 Hz shot watcher. Nearby
    pointers are merged into spans instead, and each span is one pread64 over
    the hookerd socket (~0.1 s for all sixteen structs).
    """
    blobs = [None] * len(ptrs)
    for lo, hi, members in coalesce_ptrs(ptrs):
        chunk = P.read_mem(pid, lo, hi - lo)
        if not chunk or len(chunk) != hi - lo:
            for p, i in members:
                blobs[i] = P.read_mem(pid, p, ST.BALL)
            continue
        for p, i in members:
            off = p - lo
            blobs[i] = chunk[off:off + ST.BALL]
    return blobs


def read_rack(pid, tid, step, fetch, force_discover=False):
    """Read the rack using an already-known engine layout (no re-discovery)."""
    array = find_array(pid, tid, step, fetch, force_discover)
    if not array:
        return None
    raw = P.read_mem(pid, array, 16 * 8)
    if not raw or len(raw) != 16 * 8:
        return None
    blobs = fast_ball_read(pid, struct.unpack("<16Q", raw))
    rack = {}
    for blob in blobs:
        if not blob:
            continue
        try:
            b = ST.parse_ball(blob)
        except struct.error:
            continue
        if ST.sane(b) and 0 <= b["id"] < 16:
            rack[b["id"]] = b
    return rack or None


def rack_ok(rack):
    """A rack worth handing to the solver: the cue plus at least one object ball."""
    return bool(rack) and 0 in rack and len(rack) >= 2


def load_live_rack(pid=None):
    """Discover pid/engine/thread once, then read the rack. No game writes."""
    if pid is None:
        pids = P.sh("pidof %s" % P.PKG).split()
        if not pids:
            return None, None, None, None, None
        pid = int(pids[0])
    base = P.engine_base(pid)
    step, fetch = P.find_step_and_fetch(pid, base)
    tid, _ = P.pick_physics_tid(pid, base, step)
    if not tid:
        return None, None, None, None, None

    rack = read_rack(pid, tid, step, fetch)
    if not rack_ok(rack):
        # The cached array can survive a table change with stale contents.
        rack = read_rack(pid, tid, step, fetch, force_discover=True)
    return rack, pid, tid, step, fetch


def render_ascii_radar(heatmap, current_angle=None):
    """Render a 72-column polar radar band covering 360 degrees."""
    chars = " .:-=+*#%@"
    step_deg = 5
    n_bins = 360 // step_deg
    band = []
    for bi in range(n_bins):
        deg = bi * step_deg
        idx = int(deg) % 360
        max_p = float(heatmap[idx].max())
        ci = min(int(max_p * (len(chars) - 1)), len(chars) - 1)
        ch = chars[ci]
        if current_angle is not None and abs(deg - current_angle) < 2.5:
            ch = "\033[1;33m▲\033[0m"  # Yellow pointer for active aim
        band.append(ch)

    line1 = "".join(band[:36])
    line2 = "".join(band[36:])
    return (
        "  0°                   45°                  90°                 135°                 180°\n"
        f"  ├─────────────────────┴────────────────────┼─────────────────────┴────────────────────┤\n"
        f"  {line1}\n\n"
        "180°                  225°                 270°                 315°                 360°\n"
        f"  ├─────────────────────┴────────────────────┼─────────────────────┴────────────────────┤\n"
        f"  {line2}"
    )


def print_candidates_table(candidates):
    """Format pot candidates into an ASCII summary table."""
    if not candidates:
        print("\n  [No direct pot windows open on the table]")
        return

    print("\n  ┌──────┬────────┬──────────────┬─────────────┬───────────┬─────────┬──────────┐")
    print("  │ Ball │ Pocket │ Stick Angle  │ Min Power   │ Cut Angle │ Score   │ Hazard   │")
    print("  ├──────┼────────┼──────────────┼─────────────┼───────────┼─────────┼──────────┤")
    for c in candidates[:10]:
        hzd = "Scratch!" if c["scratch"] else "Clean"
        print(f"  │  {c['ball']:2d}  │   {c['pocket']:2s}   │   {c['angle']:5.1f}°     │  {c['min_power']:4.0f} /1000 │   {c['cut_deg']:4.1f}°   │  {c['score']:4.2f}   │ {hzd:8s} │")
    print("  └──────┴────────┴──────────────┴─────────────┴───────────┴─────────┴──────────┘")


def summarize_shot(baseline, now, prediction=None, angle=None, power=None):
    """Diff the settled rack against the pre-shot one.

    state 4 is OFF THE TABLE: a potted ball keeps travelling down the pocket
    line, so a pot is the state transition, not a rest test. A ball missing
    from `now` is a dropped read, not a pot.
    """
    potted, moved = [], []
    for bid, before in baseline.items():
        after = now.get(bid)
        if after is None:
            continue
        if before.get("state") != 4 and after.get("state") == 4:
            potted.append(bid)
        elif (before.get("state") != 4 and after.get("state") != 4
              and (abs(after["x"] - before["x"]) > ST.MOVE_EPS
                   or abs(after["y"] - before["y"]) > ST.MOVE_EPS)):
            moved.append(bid)
    potted.sort()
    moved.sort()

    pred = prediction or {}
    target = pred.get("target_ball")
    pocket = pred.get("pocket")
    predicted_pot = bool(pred.get("potted"))
    target_potted = target is not None and target in potted
    other_potted = [i for i in potted if i != 0]

    parts = []
    if other_potted:
        parts.append("POTTED: " + ", ".join(str(i) for i in other_potted))
    if 0 in potted:
        parts.append("SCRATCH (cue ball)")
    if target is not None and predicted_pot:
        if target_potted:
            parts.append("predicted ball %d -> %s" % (target, pocket or "?"))
        else:
            parts.append("MISS: ball %d stayed up (aimed %s)"
                         % (target, pocket or "?"))
    if not parts:
        parts.append("NO POT" if moved else "NO SHOT DETECTED")

    if 0 in potted:
        verdict = "scratch"
    elif other_potted:
        verdict = "pot"
    elif target is not None and predicted_pot:
        verdict = "miss"
    elif moved:
        verdict = "no_pot"
    else:
        verdict = "nothing"

    return {
        "verdict": verdict,
        "text": " | ".join(parts),
        "potted": potted,
        "moved": moved,
        "target": target,
        "pocket": pocket,
        "predicted_pot": predicted_pot,
        "angle": angle,
        "power": power,
    }


class ShotTracker:
    """Rack snapshots in, a post-shot verdict out.

    A shot runs from the first read that shows any ball moving until two
    consecutive at-rest reads. The pre-shot rack is the last settled one, so
    the verdict is a straight diff and does not depend on the Tier-1
    prediction; the prediction is kept only to say whether the shown aim held.
    """

    def __init__(self):
        self.baseline = None
        self.in_shot = False
        self.motion_ts = 0.0
        self.rest_streak = 0
        self.shot_angle = None
        self.shot_power = None
        self.prediction = None
        self.outcome = None
        self.shots = 0

    @staticmethod
    def moving(rack):
        """Any ball on the table still rolling. State 4 is exempt on purpose."""
        return any(b.get("state") != 4
                   and (abs(b.get("vx", 0.0)) > ST.REST_V
                        or abs(b.get("vy", 0.0)) > ST.REST_V)
                   for b in rack.values())

    def update(self, rack, angle, power, now=None):
        if not rack:
            return
        now = time.time() if now is None else now

        if self.baseline is None:
            # The dashboard can start mid-shot; whatever is here now is the only
            # baseline available, and balls already in state 4 are not re-counted.
            self.baseline = rack
            if self.moving(rack):
                self.in_shot = True
                self.motion_ts = now
            return

        if not self.in_shot:
            if self.moving(rack):
                self.in_shot = True
                self.motion_ts = now
                self.rest_streak = 0
                self.shot_angle, self.shot_power = angle, power
                self.prediction = evaluate_shot(self.baseline, angle, power)
            else:
                # Ball in hand or a reposition while nothing rolls becomes the
                # new pre-shot rack.
                self.baseline = rack
            return

        if self.moving(rack):
            self.rest_streak = 0
            return
        self.rest_streak += 1
        if self.rest_streak >= 2 and now - self.motion_ts >= 0.6:
            self.outcome = summarize_shot(self.baseline, rack, self.prediction,
                                          self.shot_angle, self.shot_power)
            self.shots += 1
            self.baseline = rack
            self.in_shot = False
            self.prediction = None


class RackWatcher(threading.Thread):
    """Polls the rack at ~4 Hz and feeds the shot tracker.

    The render loop used to re-read the rack every 2 s, which cannot see a shot
    start, let alone settle. This runs off the render loop; the loop only
    recomputes the polar sweep when the published revision changes.
    """

    def __init__(self, hud, interval=0.2):
        super().__init__(daemon=True)
        self.hud = hud
        self.interval = interval
        self.running = True

    def run(self):
        hud = self.hud
        failures = 0
        while self.running:
            t0 = time.time()
            try:
                rack = read_rack(hud.pid, hud.tid, hud.step, hud.fetch)
                if not rack_ok(rack):
                    # A restart or a table change invalidates pid/step/array.
                    rack, pid, tid, step, fetch = load_live_rack()
                    if not rack_ok(rack):
                        raise RuntimeError("rack unreadable")
                    with hud.lock:
                        pid_changed = pid != hud.pid
                        hud.pid, hud.tid, hud.step, hud.fetch = pid, tid, step, fetch
                        if pid_changed:
                            hud.engine = ShotStateReader(pid) if pid else None
                            hud.engine_state = None
                            hud.engine_error = None
                            hud.pulled = None
                    if pid_changed and hud.engine:
                        hud.engine.start()
                with hud.lock:
                    now = time.time()
                    hud.rack = rack
                    hud.revision += 1
                    # The shot tracker latches the stick at the first moving
                    # read; by then the engine has already reset the pull, so
                    # hand it the last sample taken BEFORE the release.
                    latch = hud.pulled
                    if latch and now - latch["ts"] > 5.0:
                        latch = None
                    angle = latch["angle_deg"] if latch else hud.angle
                    power = latch["power_hud"] if latch else hud.power
                    hud.tracker.update(rack, angle, power, now=now)
                    hud.watch_error = None
                failures = 0
            except Exception as exc:
                failures += 1
                with hud.lock:
                    hud.watch_error = str(exc) or exc.__class__.__name__
                time.sleep(min(5.0, 0.5 * failures))
                continue
            time.sleep(max(0.02, self.interval - (time.time() - t0)))

    def stop(self):
        self.running = False


class EngineSampler(threading.Thread):
    """Samples the game's OWN aim/power at ~20 Hz.

    A 4 ms sample does not need the rack's 4 Hz cadence: the stick and the pull
    both move faster than that, and the pre-release latch should be as close to
    the release as possible. Runs independently so a slow rack read (or a heap
    scan on startup) never freezes the aim display.
    """

    def __init__(self, hud, interval=0.05):
        super().__init__(daemon=True)
        self.hud = hud
        self.interval = interval
        self.running = True

    def run(self):
        hud = self.hud
        while self.running:
            t0 = time.time()
            try:
                engine = hud.sample_engine()
                with hud.lock:
                    now = time.time()
                    hud.engine_state = engine
                    if engine:
                        if now >= hud.manual_until:
                            hud.angle = engine["angle_deg"]
                            hud.power = engine["power_hud"]
                        if engine["pulling"]:
                            hud.pulled = engine
            except Exception as exc:        # noqa: BLE001 - keep the HUD alive
                with hud.lock:
                    hud.engine_error = str(exc) or exc.__class__.__name__
            time.sleep(max(0.01, self.interval - (time.time() - t0)))

    def stop(self):
        self.running = False


class LiveHUD:
    def __init__(self):
        self.rack, self.pid, self.tid, self.step, self.fetch = load_live_rack()
        self.angle = 0.0
        self.power = 600.0
        self.verified_gt = None
        self.verifying = False
        self.lock = threading.Lock()
        self.last_touch_time = 0.0
        self.tracker = ShotTracker()
        self.revision = 0
        self.watch_error = None
        # The engine's own aim/power.  Discovery runs in the background; until
        # it lands (or if the game is not on a table) touch/keyboard fallback.
        self.engine = ShotStateReader(self.pid) if self.pid else None
        if self.engine:
            self.engine.start()
        self.engine_state = None
        self.engine_error = None
        self.pulled = None              # last engine sample taken while pulled
        self.manual_until = 0.0         # keyboard test override window

    def sample_engine(self):
        reader = self.engine
        if reader is None:
            return None
        try:
            st = reader.sample()
        except Exception as exc:        # noqa: BLE001 - the HUD must keep running
            self.engine_error = str(exc) or exc.__class__.__name__
            return None
        self.engine_error = reader.last_error
        return st

    def on_touch(self, sx, sy):
        with self.lock:
            if self.engine_state is not None:
                # The engine's own aim/power is the truth; raw touch coordinates
                # would fight it.  Keyboard nudges remain as a test override.
                return
            self.last_touch_time = time.time()
            if sx < POWER_BAR_MAX_X:
                # Power bar drag on left of screen
                pull = max(0.0, min(1.0, (sy - POWER_BAR_MIN_Y) / (POWER_BAR_MAX_Y - POWER_BAR_MIN_Y)))
                self.power = 100.0 + pull * 900.0
            else:
                # Aiming on table
                cue = self.rack.get(0) if self.rack else None
                if cue:
                    wx, wy = screen_to_world(sx, sy)
                    dx = wx - cue["x"]
                    dy = wy - cue["y"]
                    if math.hypot(dx, dy) > 2.0:
                        self.angle = (math.degrees(math.atan2(dy, dx)) + 360.0) % 360.0
            self.verified_gt = None

    def nudge(self, d_angle=0.0, d_power=0.0):
        """Keyboard test input, overriding the engine values for a moment."""
        with self.lock:
            self.manual_until = time.time() + 2.5
            self.angle = (self.angle + d_angle) % 360.0
            self.power = max(100.0, min(1000.0, self.power + d_power))
            self.verified_gt = None

    def trigger_native_verify(self, target_ball, pocket):
        if self.verifying or target_ball is None or pocket is None:
            return
        with self.lock:
            pid, tid, step, fetch = self.pid, self.tid, self.step, self.fetch
            power = self.power
            engine = dict(self.engine_state) if self.engine_state else None
        array = P.cached_array(pid, step) if (pid and step) else None
        # step()'s x0 is the Table, and it is per-RACK. This sample was validated
        # against the live GameManager and aim holder moments ago, so it cannot be
        # the previous table's freed pointer -- the one that killed MCRenderer on
        # tick 0 when the verifier fell back to its pid+step cache.
        table = (engine.get("table")
                 if engine and time.time() - engine.get("ts", 0.0) <= 5.0 else None)
        self.verifying = True
        self.verified_gt = "Verifying with the forked engine loop..."

        def worker():
            out_path = f"/tmp/verify_{target_ball}_{pocket}.json"
            cmd = [
                sys.executable, os.path.join(HERE, "aim_predict.py"),
                "--target", str(target_ball), "--pocket", pocket,
                "--power", str(power), "--out", out_path, "--forked",
                "--verdict-only",
            ]
            # The HUD already knows all of these. The verifier re-validates the
            # array and the Table, so a stale address is a fallback rather than a
            # wrong answer.
            if pid:
                cmd += ["--pid", str(pid)]
            if tid:
                cmd += ["--tid", str(tid)]
            if step:
                cmd += ["--step", hex(step)]
            if fetch:
                cmd += ["--fetch", hex(fetch)]
            if array:
                cmd += ["--array", hex(array)]
            if table:
                cmd += ["--engine", hex(table)]
            r = subprocess.run(cmd, capture_output=True, text=True)
            if r.returncode == 4:
                res = "NO SHOT: engine did not step clones (retry)"
            elif r.returncode != 0:
                res = "VERIFY FAILED (exit %d)" % r.returncode
            elif "target potted: yes" in r.stdout:
                res = "CONFIRMED POT"
            elif "target potted: no" in r.stdout:
                res = "MISS"
            else:
                res = "VERIFY FAILED (no verdict)"
            with self.lock:
                self.verified_gt = res
                self.verifying = False

        threading.Thread(target=worker, daemon=True).start()

    def draw_hud(self, heatmap, candidates):
        with self.lock:
            angle = self.angle
            power = self.power
            gt = self.verified_gt
            rack = dict(self.rack) if self.rack else {}
            outcome = self.tracker.outcome
            in_shot = self.tracker.in_shot
            shots = self.tracker.shots
            watch_error = self.watch_error
            engine = dict(self.engine_state) if self.engine_state else None
            engine_error = self.engine_error
            manual_until = self.manual_until

        manual = time.time() < manual_until
        if engine and not manual:
            pulling = engine["pulling"]
            source_tag = "ENGINE"
            pull_tag = "  (engine pull %3.0f%%)" % engine["power_percent"]
            engine_line = ""
        else:
            pulling = None
            if engine:
                source_tag = "KB TEST"
                engine_line = ""
            elif engine_error:
                source_tag = "TOUCH/KB"
                engine_line = ("  ENGINE LINK     : \033[0;90m%s "
                               "(touch/kb fallback)\033[0m\n" % engine_error)
            else:
                source_tag = "TOUCH/KB"
                engine_line = ("  ENGINE LINK     : \033[0;90mlocating the shot "
                               "object... (touch/kb fallback)\033[0m\n")
            pull_tag = ""

        eval_res = evaluate_shot(rack, angle, power)
        verdict = judge_shot(rack, angle, power, candidates, pulling=pulling)
        cue = rack.get(0, {})

        # Power meter ASCII bar
        p_bars = int(power / 1000.0 * 25)
        p_bar_str = "[" + "█" * p_bars + "░" * (25 - p_bars) + f"] {power:4.0f}/1000{pull_tag}"

        verdict_colors = {
            "pot": "\033[1;32m",
            "pot_scratch": "\033[1;33m",
            "aim_only": "\033[1;36m",
            "no_pot": "\033[1;31m",
            "no_target": "\033[0;90m",
            "cue_off": "\033[0;90m",
        }
        verdict_line = (verdict_colors.get(verdict["verdict"], "")
                        + verdict["headline"] + "\033[0m")
        sug = verdict.get("suggestion")
        suggestion_line = ("  SUGGESTION      : aim %.1f° at ball %d → %s\n"
                           % (sug["angle"], sug["ball"], sug["pocket"])
                           if sug else "")

        # Trajectory status display
        if eval_res.get("status") == "no_cue":
            hit_line = "\033[1;31mCUE BALL OFF TABLE (scratch / ball in hand)\033[0m"
            detail_line = "No aim prediction until the cue is back in play"
        elif eval_res.get("hit_type") == "ball":
            bid = eval_res["target_ball"]
            cut = eval_res["cut_deg"]
            pock = eval_res.get("pocket")
            potted = eval_res.get("potted")
            scratch = eval_res.get("scratch")

            if potted:
                status_color = "\033[1;32m"  # Green
                status_text = f"★ DIRECT POT INTO {pock} ★"
            elif pock:
                err = eval_res.get("err_deg", 0.0)
                status_color = "\033[1;33m"  # Yellow
                status_text = f"CLOSE ALIGNMENT TO {pock} (Err: {err:.1f}°)"
            else:
                status_color = "\033[0;37m"  # White
                status_text = f"STRIKES BALL {bid}"

            hzd = " \033[1;31m[SCRATCH HAZARD!]\033[0m" if scratch else ""
            hit_line = f"{status_color}{status_text}\033[0m{hzd}"
            detail_line = (
                f"Target: Ball {bid:2d} | Cut: {cut:4.1f}° | Hit Point: ({eval_res['hit_point'][0]:.1f}, {eval_res['hit_point'][1]:.1f})"
            )
        else:
            hit_line = f"\033[0;34mCUSHION BOUNCE ({eval_res.get('wall', 'NONE')})\033[0m"
            detail_line = f"Hit Cushion at ({eval_res.get('hit_point', (0,0))[0]:.1f}, {eval_res.get('hit_point', (0,0))[1]:.1f})"

        gt_line = f"Engine Forked Ground Truth: \033[1;36m{gt}\033[0m" if gt else "Press [SPACE] to verify shot with the forked engine loop"

        # Post-shot verdict, straight from the live rack
        if in_shot:
            shot_line = "\033[1;36mSHOT IN PROGRESS\033[0m -- watching the rack..."
            shot_detail = ""
        elif outcome:
            colors = {
                "pot": "\033[1;32m",
                "scratch": "\033[1;31m",
                "miss": "\033[1;33m",
                "no_pot": "\033[0;37m",
                "nothing": "\033[0;90m",
            }
            color = colors.get(outcome["verdict"], "")
            shot_line = f"\033[1m#{shots}\033[0m {color}{outcome['text']}\033[0m"
            bits = []
            if outcome.get("target") is not None:
                aim = "aimed ball %d" % outcome["target"]
                if outcome.get("pocket"):
                    aim += " -> %s" % outcome["pocket"]
                bits.append(aim)
            bits.append("moved %d" % len(outcome["moved"]))
            if outcome.get("angle") is not None:
                bits.append("%.1f° @ %d" % (outcome["angle"], outcome.get("power") or 0))
            shot_detail = " | ".join(bits)
        else:
            shot_line = "\033[0;90m(waiting for a shot -- the result lands here)\033[0m"
            shot_detail = ""
        if watch_error:
            shot_detail = ("\033[1;31mwatcher: %s\033[0m" % watch_error
                           + (" | " + shot_detail if shot_detail else ""))

        # Render Terminal HUD
        sys.stdout.write("\033[H\033[J")  # Clear screen and move cursor to home
        sys.stdout.write(
            f"╔══════════════════════════════════════════════════════════════════════════════╗\n"
            f"║          LIVE PRE-SHOT POOL SIMULATOR (OMNI-DIRECTION & POWER)               ║\n"
            f"╚══════════════════════════════════════════════════════════════════════════════╝\n"
            f" Target PID: {self.pid} | Cue Position: ({cue.get('x', 0):.2f}, {cue.get('y', 0):.2f})\n"
            f" ─────────────────────────────────────────────────────────────────────────────\n"
            f"  STICK DIRECTION : \033[1;32m{angle:5.1f}°\033[0m  [{source_tag}]\n"
            f"  PULL-BACK POWER : \033[1;33m{p_bar_str}\033[0m\n"
            f"{engine_line}"
            f" ─────────────────────────────────────────────────────────────────────────────\n"
            f"  VERDICT         : {verdict_line}\n"
            f"  WHY             : {verdict['why']}\n"
            f"{suggestion_line}"
            f" ─────────────────────────────────────────────────────────────────────────────\n"
            f"  PREDICTED IMPACT: {hit_line}\n"
            f"  TRAJECTORY DATA : {detail_line}\n"
            f"  GROUND TRUTH    : {gt_line}\n"
            f" ─────────────────────────────────────────────────────────────────────────────\n"
            f"  LAST SHOT       : {shot_line}\n"
            f"  SHOT DETAIL     : {shot_detail}\n"
            f" ─────────────────────────────────────────────────────────────────────────────\n"
            f"  [360° POLAR RADAR BAND] (▲ = Your Aim Direction):\n"
            f"{render_ascii_radar(heatmap, angle)}\n"
            f" ─────────────────────────────────────────────────────────────────────────────\n"
            f"  KEY CONTROLS: [←/→] Aim Angle  [↑/↓] Power  [SPACE] Native Verify  [Q] Exit\n"
        )
        sys.stdout.flush()


def run_interactive_dashboard():
    hud = LiveHUD()
    if not hud.rack:
        print("Error: Could not read table rack from game. Is Eight Ball Pool running on a table?")
        sys.exit(1)

    watcher = RackWatcher(hud)
    watcher.start()

    sampler = EngineSampler(hud)
    sampler.start()

    touch = TouchListener(hud.on_touch)
    touch.start()

    # Configure non-blocking raw terminal stdin for keyboard control
    old_term = termios.tcgetattr(sys.stdin)
    tty.setcbreak(sys.stdin.fileno())

    try:
        angles, heatmap, candidates = solve_polar_sweep(hud.rack, powers=POWERS)
        last_rev = hud.revision

        while True:
            # The watcher publishes a rack ~4 times a second; re-solve only on
            # a new one, and let the tracker see the same snapshots it does.
            with hud.lock:
                rev = hud.revision
                rack = hud.rack
            if rev != last_rev and rack:
                angles, heatmap, candidates = solve_polar_sweep(rack, powers=POWERS)
                last_rev = rev

            hud.draw_hud(heatmap, candidates)

            # Check keyboard input (timeout 50ms = 20 FPS refresh)
            r, _, _ = select.select([sys.stdin], [], [], 0.05)
            if r:
                ch = sys.stdin.read(1)
                if ch in ("q", "Q"):
                    break
                elif ch == " ":
                    with hud.lock:
                        cur_eval = evaluate_shot(hud.rack, hud.angle, hud.power)
                    if cur_eval.get("hit_type") == "ball" and cur_eval.get("pocket"):
                        hud.trigger_native_verify(cur_eval["target_ball"], cur_eval["pocket"])
                elif ch == "\x1b":  # Escape sequence for arrow keys
                    seq = sys.stdin.read(2)
                    if seq == "[C":  # Right arrow
                        hud.nudge(d_angle=1.0)
                    elif seq == "[D":  # Left arrow
                        hud.nudge(d_angle=-1.0)
                    elif seq == "[A":  # Up arrow (Increase power)
                        hud.nudge(d_power=50.0)
                    elif seq == "[B":  # Down arrow (Decrease power)
                        hud.nudge(d_power=-50.0)
                elif ch in ("d", "D"):
                    hud.nudge(d_angle=1.0)
                elif ch in ("a", "A"):
                    hud.nudge(d_angle=-1.0)
                elif ch in ("w", "W"):
                    hud.nudge(d_power=50.0)
                elif ch in ("s", "S"):
                    hud.nudge(d_power=-50.0)

    finally:
        watcher.stop()
        sampler.stop()
        termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old_term)
        touch.stop()
        sys.stdout.write("\n\033[0m")
        sys.stdout.flush()


def main():
    ap = argparse.ArgumentParser(description="Live Omni-Directional & Multi-Power Simulator")
    ap.add_argument("--sweep", action="store_true", help="output single 360-degree sweep radar")
    ap.add_argument("--angle", type=float, default=None, help="evaluate specific stick angle")
    ap.add_argument("--power", type=float, default=600.0, help="cue power")
    args = ap.parse_args()

    if args.sweep:
        rack, pid, tid, _, _ = load_live_rack()
        if not rack:
            print("Cannot read table rack from game.")
            sys.exit(1)
        angles, heatmap, candidates = solve_polar_sweep(rack)
        print("\n=== 360° POLAR POT RADAR ===")
        print(render_ascii_radar(heatmap))
        from game.live_radar import print_candidates_table
        print_candidates_table(candidates)
        return

    if args.angle is not None:
        rack, pid, tid, _, _ = load_live_rack()
        if not rack:
            print("Cannot read table rack from game.")
            sys.exit(1)
        res = evaluate_shot(rack, args.angle, args.power)
        print(f"\nAngle: {args.angle:.1f}° | Power: {args.power:.0f}")
        print(f"Impact: {res.get('hit_type')} | Target: Ball {res.get('target_ball')} | Pocket: {res.get('pocket')}")
        print(f"Potted: {res.get('potted')} | Cut: {res.get('cut_deg')}° | Scratch: {res.get('scratch')}")
        return

    run_interactive_dashboard()


if __name__ == "__main__":
    main()
