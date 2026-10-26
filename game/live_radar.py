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
  - Automatic forked engine-loop ground truth: once the aim (angle, power and
    rack) holds still for ~0.35 s, the shot is run on the engine's own copies in
    a background daemon and the exact verdict is shown with its age.  It goes
    stale the moment the aim or the rack moves.  Spacebar forces one now.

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
import game.engine_verifier as EV
from game.aim_solver import solve_polar_sweep, evaluate_shot, judge_shot, POWERS, POCKETS
from game.shot_state import (
    ShotStateReader, raw_to_launch_speed, power_to_launch_velocity, DEFAULT_K_BASE
)

EXACT_SOCKET = "/tmp/fridahooker_verify.sock"
EXACT_LOG = "/tmp/fridahooker_verify.log"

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


def exact_shot_key(angle, power, rack, english=None, k_base=None):
    """What a verdict is a verdict ABOUT: the aim, the power, the spin, the cue, the rack.

    Quantised, because the engine's aim jitters in the last decimals while the
    stick is merely held; the exact angle and power are still what is sent for
    the shot, this key is only how the HUD decides "same shot" vs "moved".
    """
    if not rack:
        return None
    rows = ((int(bid), float(b.get("x", 0.0)), float(b.get("y", 0.0)),
             int(b.get("state", 0))) for bid, b in rack.items())
    ex = round(float(english[0]), 2) if english else 0.0
    ey = round(float(english[1]), 2) if english else 0.0
    kb = round(float(k_base or 666.0), 1)
    return (round(float(angle) % 360.0, 1) % 360.0,
            round(float(power), 0),
            (ex, ey),
            kb,
            EV.rack_digest(rows))


def exact_verdict_text(r):
    potted = r.get("potted") or []
    if r.get("scratch"):
        return "SCRATCH -- cue ball potted"
    if potted:
        return "POT " + ", ".join("#%d" % b for b in potted)
    if r.get("no_shot"):
        return "NO SHOT -- nothing moves"
    return "NO POT -- %d moved, none potted" % len(r.get("moved") or [])


def exact_hud_value(result, pending, error, msg, key_matches, age):
    """One line for the HUD: the exact verdict, dimmed once it stops applying."""
    if pending:
        return "\033[1;36msolving this shot on the forked copies...\033[0m"
    if error:
        return "\033[1;33m%s  (retrying)\033[0m" % error
    if result is None:
        return "\033[0;90m%s\033[0m" % (msg or "waiting for a steady aim...")
    text = exact_verdict_text(result)
    tail = "%d ticks, %.0f ms" % (result.get("ticks", 0), result.get("total_ms", 0.0))
    if key_matches:
        color = ("\033[1;31m" if result.get("scratch")
                 else "\033[1;32m" if result.get("potted") else "\033[1;33m")
        return "%s%s  |  %s, %.1f s ago\033[0m" % (color, text, tail, age)
    req = result.get("requested") or (None, None)
    return ("\033[0;90m%s  |  %s, %.1f° @ %.0f, %.1f s ago"
            "  (stale: aim/rack moved)\033[0m"
            % (text, tail, req[0] or 0.0, req[1] or 0.0, age))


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


def render_ascii_table(rack, eval_res, trace=None, width=65, height=11):
    """Top-down ASCII table: active balls, and the shot's path.

    When the forked engine has answered, `trace` is its own recorded per-tick
    positions ({ball id: [[t, x, y], ...]}) and the path drawn is the real one --
    cushion bounces and all.  Without it the analytic aim/impact/pocket segments
    stand in, which is instant but only approximate.
    """
    grid = [[" " for _ in range(width)] for _ in range(height)]
    color_grid = [[None for _ in range(width)] for _ in range(height)]

    for x in range(width):
        grid[0][x] = "═"
        grid[height - 1][x] = "═"
    for y in range(height):
        grid[y][0] = "║"
        grid[y][width - 1] = "║"

    grid[0][0] = "╔"; grid[0][width - 1] = "╗"
    grid[height - 1][0] = "╚"; grid[height - 1][width - 1] = "╝"

    grid[0][1:5] = list("[TL]")
    grid[0][width // 2 - 2:width // 2 + 2] = list("[TM]")
    grid[0][width - 5:width - 1] = list("[TR]")
    grid[height - 1][1:5] = list("[BL]")
    grid[height - 1][width // 2 - 2:width // 2 + 2] = list("[BM]")
    grid[height - 1][width - 5:width - 1] = list("[BR]")

    def w2g(wx, wy):
        gx = int(round((wx + 127.0) / 254.0 * (width - 3))) + 1
        gy = int(round((63.5 - wy) / 127.0 * (height - 3))) + 1
        return max(1, min(width - 2, gx)), max(1, min(height - 2, gy))

    def draw_line(p1, p2, ch, col):
        x1, y1 = p1
        x2, y2 = p2
        dx = x2 - x1
        dy = y2 - y1
        steps = max(abs(dx), abs(dy))
        if steps == 0:
            return
        for i in range(1, steps):
            rx = x1 + int(round(dx * i / steps))
            ry = y1 + int(round(dy * i / steps))
            if 0 < rx < width - 1 and 0 < ry < height - 1 and grid[ry][rx] == " ":
                grid[ry][rx] = ch
                color_grid[ry][rx] = col

    for bid, b in rack.items():
        if bid == 0 or b.get("state") != 1:
            continue
        gx, gy = w2g(b["x"], b["y"])
        grid[gy][gx] = str(bid % 10)
        color_grid[gy][gx] = "\033[0;90m"

    # The engine's recorded path, when there is one: it replaces the analytic
    # rays entirely, because it IS what will happen.
    if trace:
        for bid, path in trace.items():
            if not path or len(path) < 2:
                continue
            pts = [w2g(p[1], p[2]) for p in path]
            col = "\033[1;37m" if bid == 0 else "\033[1;35m"
            for i in range(len(pts) - 1):
                draw_line(pts[i], pts[i + 1], "·", col)

    cue = rack.get(0)
    if cue and eval_res and not trace:
        cgx, cgy = w2g(cue["x"], cue["y"])
        hx, hy = eval_res.get("hit_point", (0.0, 0.0))
        hgx, hgy = w2g(hx, hy)
        draw_line((cgx, cgy), (hgx, hgy), "·", "\033[1;36m")

        if eval_res.get("hit_type") == "ball":
            # Target ball future direction
            if eval_res.get("pocket"):
                p_name = eval_res["pocket"]
                px, py = POCKETS[p_name]
                pgx, pgy = w2g(px, py)
                p_col = "\033[1;32m" if eval_res.get("potted") else "\033[1;33m"
                draw_line((hgx, hgy), (pgx, pgy), "·", p_col)
            elif eval_res.get("target_dir"):
                tdx, tdy = eval_res["target_dir"]
                tgx_end, tgy_end = w2g(hx + tdx * 45.0, hy + tdy * 45.0)
                draw_line((hgx, hgy), (tgx_end, tgy_end), "·", "\033[1;33m")

            # Cue post-impact deflection ray (carom path)
            c_def = eval_res.get("cue_deflect")
            if c_def and (c_def[0] != 0.0 or c_def[1] != 0.0):
                mag = math.hypot(c_def[0], c_def[1])
                if mag > 1e-4:
                    ndx, ndy = c_def[0] / mag, c_def[1] / mag
                    dgx, dgy = w2g(hx + ndx * 35.0, hy + ndy * 35.0)
                    draw_line((hgx, hgy), (dgx, dgy), "x", "\033[0;35m")

        elif eval_res.get("hit_type") == "cushion" and eval_res.get("reflect_dir"):
            rdx, rdy = eval_res["reflect_dir"]
            rgx, rgy = w2g(hx + rdx * 35.0, hy + rdy * 35.0)
            draw_line((hgx, hgy), (rgx, rgy), "·", "\033[0;34m")

    # The cue and its marked target are drawn last and on top, in both modes, so
    # a path crossing a ball never hides it.
    if cue:
        cgx, cgy = w2g(cue["x"], cue["y"])
        grid[cgy][cgx] = "○"
        color_grid[cgy][cgx] = "\033[1;37m"
    if eval_res and eval_res.get("hit_type") == "ball":
        tb = eval_res.get("target_ball")
        if tb is not None and tb in rack:
            tgx, tgy = w2g(rack[tb]["x"], rack[tb]["y"])
            grid[tgy][tgx] = "●"
            color_grid[tgy][tgx] = ("\033[1;32m" if eval_res.get("potted")
                                    else "\033[1;33m")

    lines = []
    for y in range(height):
        row = []
        for x in range(width):
            ch = grid[y][x]
            col = color_grid[y][x]
            row.append(f"{col}{ch}\033[0m" if col else ch)
        lines.append("  " + "".join(row))
    return "\n".join(lines)


def format_trajectory_path(eval_res):
    """Format the multi-segment shot path and cue deflection."""
    if not eval_res or eval_res.get("status") == "no_cue":
        return "No trajectory available", ""

    c_pos = eval_res.get("cue_pos", (0.0, 0.0))
    h_pos = eval_res.get("hit_point", (0.0, 0.0))
    dist = eval_res.get("dist", 0.0)

    if eval_res.get("hit_type") == "ball":
        bid = eval_res.get("target_ball")
        b_pos = eval_res.get("target_pos", (0.0, 0.0))
        pock = eval_res.get("pocket")
        if pock and eval_res.get("potted"):
            tail = f"──> \033[1;32mPocket {pock} [DIRECT POT ★]\033[0m"
        elif pock:
            err = eval_res.get("err_deg", 0.0)
            tail = f"──> Pocket {pock} (\033[1;33mErr: {err:.1f}°\033[0m)"
        else:
            tail = "──> [Thin Glance / No Pocket Target]"
        stop = eval_res.get("target_stop")
        stop_s = "" if eval_res.get("potted") or not stop else \
            f" → stops ({stop[0]:.0f}, {stop[1]:.0f})"
        path_line = (f"Cue ({c_pos[0]:.1f},{c_pos[1]:.1f}) ──[{dist:.1f}u]──> "
                     f"Ball {bid} ({b_pos[0]:.1f},{b_pos[1]:.1f}) {tail}{stop_s}")

        cue_def = eval_res.get("cue_deflect")
        cue_deg = eval_res.get("cue_deflect_deg")
        cue_stop = eval_res.get("cue_stop")
        hzd = " \033[1;31m[SCRATCH HAZARD]\033[0m" if eval_res.get("scratch") else ""
        cs = "" if not cue_stop else f" → rests ({cue_stop[0]:.0f}, {cue_stop[1]:.0f})"
        if cue_def and cue_deg is not None:
            deflect_line = f"Cue deflects @ {cue_deg:5.1f}°{cs}{hzd}"
        else:
            deflect_line = f"Stun / Direct inline collision{cs}{hzd}"
        return path_line, deflect_line

    if eval_res.get("hit_type") == "cushion":
        wall = eval_res.get("wall", "WALL")
        rdx, rdy = eval_res.get("reflect_dir", (0.0, 0.0))
        cue_stop = eval_res.get("cue_stop")
        cs = f" → rests ({cue_stop[0]:.0f}, {cue_stop[1]:.0f})" if cue_stop else ""
        path_line = (f"Cue ({c_pos[0]:.1f},{c_pos[1]:.1f}) ──[{dist:.1f}u]──> "
                     f"{wall} Rail ({h_pos[0]:.1f},{h_pos[1]:.1f}) "
                     f"──[bounce {rdx:+.2f},{rdy:+.2f}]──>{cs}")
        deflect_line = "Bank shot: cue reflects off the cushion"
        return path_line, deflect_line

    return "Aim open table", ""


def format_english_art(english):
    """Render a 3x3 ASCII cue ball spin contact diagram and English label."""
    if not english:
        english = (0.0, 0.0)
    ex, ey = float(english[0]), float(english[1])
    col = 1 if abs(ex) <= 0.25 else (2 if ex > 0.25 else 0)
    row = 1 if abs(ey) <= 0.25 else (0 if ey > 0.25 else 2)

    tags = []
    if ey > 0.2:
        tags.append("FOLLOW / TOPSPIN")
    elif ey < -0.2:
        tags.append("DRAW / BACKSPIN")
    if ex > 0.2:
        tags.append("RIGHT ENGLISH")
    elif ex < -0.2:
        tags.append("LEFT ENGLISH")
    tag_str = " + ".join(tags) if tags else "CENTER (NO SPIN)"

    dot = "\033[1;31m●\033[0m"
    cells = [["·" for _ in range(3)] for _ in range(3)]
    cells[row][col] = dot

    return (
        f"  ENGLISH (SPIN)  : \033[1;37m(X: {ex:+.2f}, Y: {ey:+.2f})\033[0m"
        f"  [\033[1;33m{tag_str}\033[0m]\n"
        f"                    ╭───────╮\n"
        f"                    │ {cells[0][0]} {cells[0][1]} {cells[0][2]} │  "
        "[I/K]: Top/Backspin\n"
        f"                    │ {cells[1][0]} {cells[1][1]} {cells[1][2]} │  "
        "[J/L]: Left/Right Spin\n"
        f"                    │ {cells[2][0]} {cells[2][1]} {cells[2][2]} │  "
        "[O]  : Reset Spin\n"
        f"                    ╰───────╯"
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
                            hud.english = engine.get("english", (0.0, 0.0))
                        if engine["pulling"]:
                            hud.pulled = engine
            except Exception as exc:        # noqa: BLE001 - keep the HUD alive
                with hud.lock:
                    hud.engine_error = str(exc) or exc.__class__.__name__
            time.sleep(max(0.01, self.interval - (time.time() - t0)))

    def stop(self):
        self.running = False


class ExactVerifier(threading.Thread):
    """Asks the persistent forked verifier for the shot currently being aimed.

    The expensive one-time work -- engine base, gadget scan, the payload's
    load, the verified array and Table -- is paid once by `game/engine_verifier.py`
    running in its own process.  This thread only decides WHEN to ask, so a
    verdict costs the physics thread a ~90 ms stop instead of the old per-press
    ~3.6 s subprocess, and the display follows the aim instead of a keypress.

    A request is sent once the angle, the power and the RACK have been unchanged
    for `settle` seconds.  The rack is part of the identity because a verdict
    from before a ball moved is not about this shot; the same key is never sent
    twice, and a changed key re-arms the trigger.  A failed request backs off
    and the daemon is restarted (it keeps the target pid, so a game restart is
    exactly a restart trigger).
    """

    def __init__(self, hud, settle=0.35, interval=0.1):
        super().__init__(daemon=True)
        self.hud = hud
        self.settle = settle
        self.interval = interval
        self.running = True
        self.force_now = False
        self.proc = None
        self._daemon_ids = None
        self.socket = EXACT_SOCKET
        self._seen_key = None
        self._stable_since = 0.0
        self._last_verified = None
        self._retry_at = 0.0
        self._backoff = 2.0
        self._log = None
        self._cache = {}
        self._last_speculative_ts = 0.0

    def force(self):
        """Verify the current aim on the next tick, settled or not (SPACE)."""
        self.force_now = True

    def stop(self):
        self.running = False

    def kill_daemon(self):
        """Last resort on exit: a request stuck longer than the join timeout."""
        proc, self.proc = self.proc, None
        if proc is not None and proc.poll() is None:
            proc.kill()

    # ---------------------------------------------------------------- loop

    def run(self):
        while self.running:
            t0 = time.time()
            try:
                self._tick()
            except Exception as exc:        # noqa: BLE001 - never kill the HUD
                self._publish(pending=False,
                              error=str(exc) or exc.__class__.__name__)
                time.sleep(1.0)
            time.sleep(max(0.02, self.interval - (time.time() - t0)))
        self._stop_daemon()

    def _find_tolerance_hit(self, snap):
        """Check if snap falls inside a verified pot's tolerance cone."""
        if not self._cache:
            return None
        key = snap["key"]
        rack_digest = key[4]
        english = key[2]
        k_base = key[3]
        angle = snap["angle"]
        power = snap["power"]

        for c_key, c_resp in reversed(list(self._cache.items())):
            if c_key[4] != rack_digest or c_key[2] != english or c_key[3] != k_base:
                continue
            if not c_resp.get("potted"):
                continue
            req = c_resp.get("requested")
            if not req:
                continue
            c_angle, c_pwr = req
            if abs(power - c_pwr) > 35.0:
                continue
            tol_deg = float(c_resp.get("tol_deg") or 1.2)
            safe_margin = max(0.25, min(1.2, tol_deg * 0.4))
            d_angle = abs((angle - c_angle + 180.0) % 360.0 - 180.0)
            if d_angle <= safe_margin:
                hit = dict(c_resp)
                hit["tolerance_hit"] = True
                return hit
        return None

    def _speculative_check(self, snap):
        """Pre-verify top pot candidates while the user is idle on aim."""
        candidates = getattr(self.hud, "candidates", None) or []
        if not candidates or not self.proc or self.proc.poll() is not None:
            return
        now = time.time()
        self._last_speculative_ts = now

        for cand in candidates[:3]:
            c_ang = float(cand.get("angle", 0.0))
            c_pwr = float(cand.get("min_power", 500.0))
            cand_key = exact_shot_key(c_ang, c_pwr, snap["rack"],
                                      english=snap.get("english"),
                                      k_base=snap.get("k_base"))
            if cand_key not in self._cache:
                spec_snap = dict(snap)
                spec_snap["angle"] = c_ang
                spec_snap["power"] = c_pwr
                spec_snap["raw"] = max(0.0, min(1.0, (c_pwr - 100.0) / 900.0))
                spec_snap["key"] = cand_key
                self._verify(spec_snap, speculative=True)
                break

    def _tick(self):
        snap = self._snapshot()
        if snap is None:
            self._seen_key = None
            self._stable_since = 0.0
            return
        key = snap["key"]
        now = time.time()
        if key != self._seen_key:
            self._seen_key = key
            self._stable_since = now
        forced = self.force_now
        if forced:
            self.force_now = False

        # Instant exact cache hit
        cached = self._cache.get(key)
        # Tolerance cone cache hit (<1ms)
        if cached is None:
            cached = self._find_tolerance_hit(snap)

        if cached is not None:
            if key != self._last_verified:
                self._last_verified = key
                cached_resp = dict(cached)
                cached_resp["requested"] = (snap["angle"], snap["power"])
                self._publish(pending=False, result=cached_resp, key=key)

            if not forced and now - self._last_speculative_ts >= 1.5:
                self._speculative_check(snap)
            return

        settled = now - self._stable_since >= self.settle
        if not (forced or settled):
            return
        if not forced and (key == self._last_verified or now < self._retry_at):
            return
        self._verify(snap)

    def _snapshot(self):
        """The shot as it stands, or None when there is nothing safe to ask."""
        hud = self.hud
        with hud.lock:
            if hud.tracker.in_shot:
                return None
            rack = dict(hud.rack) if hud.rack else None
            if not rack_ok(rack) or rack[0].get("state") != 1:
                return None
            angle, power = hud.angle, hud.power
            english = hud.english
            engine = dict(hud.engine_state) if hud.engine_state else None
            pid, tid, step, fetch = hud.pid, hud.tid, hud.step, hud.fetch
        if not (pid and tid and step):
            return None
        now = time.time()
        # A stale Table pointer is the one input that can kill MCRenderer; the
        # sampler refreshes it 20 times a second, so a >5 s old one means the
        # shot object is gone, not that the table is quiet.
        if not engine or now - engine.get("ts", 0.0) > 5.0 or not engine.get("table"):
            return None
        array = P.cached_array(pid, step)
        if not array:
            return None
        raw = engine.get("power_raw") if engine else (power - 100.0) / 900.0
        cue = (engine or {}).get("cue_stats") or {}
        k = exact_shot_key(angle, power, rack, english=english,
                           k_base=cue.get("k_base"))
        # Prune stale rack entries from cache
        if self._cache and k:
            cur_digest = k[4]
            stale = [ck for ck in self._cache if ck[4] != cur_digest]
            for ck in stale:
                del self._cache[ck]

        return {"pid": pid, "tid": tid, "step": step, "fetch": fetch,
                "array": array, "table": engine["table"], "rack": rack,
                "angle": angle, "power": power, "raw": raw, "english": english,
                "k_base": cue.get("k_base"), "k_spin": cue.get("k_spin"),
                "key": k}

    # ---------------------------------------------------------------- request

    def _verify(self, snap, speculative=False):
        if not speculative:
            self._publish(pending=True, error=None)
        try:
            if not self._ensure_daemon(snap):
                raise EV.VerifyError("the verifier did not come up")
            vx, vy = power_to_launch_velocity(snap["angle"], snap["power"],
                                              raw=snap.get("raw"),
                                              k_base=snap.get("k_base"))
            req = {
                "op": "verify",
                "pid": snap["pid"],
                "array": hex(snap["array"]),
                "engine": hex(snap["table"]),
                "rack": {str(bid): {"x": float(b["x"]), "y": float(b["y"]),
                                    "state": int(b["state"])}
                         for bid, b in snap["rack"].items()},
                "angle": float(snap["angle"]),
                "power": float(snap["power"]),
                "vx": float(vx),
                "vy": float(vy),
                "english": list(snap.get("english") or (0.0, 0.0)),
                "k_spin": snap.get("k_spin"),
                # The detailed path: the child records every tick's positions,
                # so the drawn curve is the engine's own integration.
                "trace": True,
            }
            resp = EV.request(self.socket, req, timeout=30.0)
            if not resp.get("ok"):
                raise EV.VerifyError(resp.get("error") or "the verifier refused")
        except Exception as exc:            # noqa: BLE001 - shown, then retried
            msg = str(exc) or exc.__class__.__name__
            if isinstance(exc, OSError) or "pid changed" in msg:
                self._stop_daemon()         # a fresh process answers a fresh pid
            if not speculative:
                self._last_verified = None
                self._retry_at = time.time() + self._backoff
                self._backoff = min(30.0, self._backoff * 2.0)
                self._publish(pending=False, error=msg)
            return
        resp = dict(resp)
        resp["requested"] = (snap["angle"], snap["power"])
        try:
            eval_res = evaluate_shot(snap["rack"], snap["angle"], snap["power"],
                                     english=snap.get("english"),
                                     k_base=snap.get("k_base"))
            resp["tol_deg"] = eval_res.get("tol_deg")
            resp["err_deg"] = eval_res.get("err_deg")
        except Exception:
            pass

        if len(self._cache) >= 128:
            self._cache.pop(next(iter(self._cache)))
        self._cache[snap["key"]] = resp

        if not speculative:
            self._last_verified = snap["key"]
            self._retry_at = 0.0
            self._backoff = 2.0
            self._publish(pending=False, result=resp, key=snap["key"])

    def _ensure_daemon(self, snap):
        ids = (snap["pid"], snap["tid"], snap["step"], snap["fetch"])
        if self.proc is not None:
            if self.proc.poll() is not None:
                rc = self.proc.returncode
                self.proc = None
                self._publish(pending=True,
                              msg="verifier exited (%s); restarting..." % rc)
            elif self._daemon_ids != ids:
                self._stop_daemon()         # a new pid/thread/step is a new daemon
            else:
                try:
                    ping = EV.request(self.socket, {"op": "ping"}, timeout=2.0)
                except Exception:           # noqa: BLE001 - socket not up yet
                    ping = None
                if ping and ping.get("pid") == snap["pid"]:
                    return True
                self._stop_daemon()
        return self._spawn(snap)

    def _spawn(self, snap):
        self._publish(pending=True,
                      msg="starting the forked verifier for engine %#x..."
                          % snap["table"])
        cmd = [
            sys.executable, os.path.join(HERE, "game", "engine_verifier.py"),
            "--pid", str(snap["pid"]), "--tid", str(snap["tid"]),
            "--step", hex(snap["step"]), "--fetch", hex(snap["fetch"]),
            "--array", hex(snap["array"]), "--engine", hex(snap["table"]),
            "--socket", self.socket, "--timeout", "15.0",
        ]
        if self._log is None:
            self._log = open(EXACT_LOG, "ab")
        self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                                     stderr=self._log)
        self._daemon_ids = (snap["pid"], snap["tid"], snap["step"], snap["fetch"])
        deadline = time.time() + 30.0
        while time.time() < deadline and self.running:
            if self.proc.poll() is not None:
                rc = self.proc.returncode
                self.proc = None
                raise EV.VerifyError(
                    "verifier failed to start (exit %d); see %s" % (rc, EXACT_LOG))
            try:
                ping = EV.request(self.socket, {"op": "ping"}, timeout=2.0)
                if ping.get("ok"):
                    return True
            except Exception:               # noqa: BLE001 - not listening yet
                pass
            time.sleep(0.25)
        self._stop_daemon()
        raise EV.VerifyError("the verifier was not ready in 30 s; see %s" % EXACT_LOG)

    def _stop_daemon(self):
        proc, self.proc = self.proc, None
        self._daemon_ids = None
        if proc is None:
            return
        try:
            EV.request(self.socket, {"op": "shutdown"}, timeout=3.0)
        except Exception:                   # noqa: BLE001 - it may already be gone
            pass
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass

    def _publish(self, pending=None, result=None, key=None, msg=None, error=None):
        with self.hud.lock:
            hud = self.hud
            if pending is not None:
                hud.exact_pending = pending
            if result is not None:
                hud.exact_result = result
                hud.exact_key = key
                hud.exact_ts = time.time()
                hud.exact_error = None
                hud.exact_msg = None
            if msg is not None:
                hud.exact_msg = msg
            if error is not None:
                hud.exact_error = error


class LiveHUD:
    def __init__(self):
        self.rack, self.pid, self.tid, self.step, self.fetch = load_live_rack()
        self.angle = 0.0
        self.power = 600.0
        self.exact = None               # ExactVerifier, started by the dashboard
        self.exact_result = None        # last successful verdict
        self.exact_key = None           # the (angle, power, rack) it answers
        self.exact_ts = 0.0
        self.exact_pending = False
        self.exact_msg = None
        self.exact_error = None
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
        self.english = (0.0, 0.0)       # cue-ball contact point (ex, ey), -1..1
        self.candidates = []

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

    def nudge(self, d_angle=0.0, d_power=0.0):
        """Keyboard test input, overriding the engine values for a moment."""
        with self.lock:
            self.manual_until = time.time() + 2.5
            self.angle = (self.angle + d_angle) % 360.0
            self.power = max(100.0, min(1000.0, self.power + d_power))

    def nudge_english(self, d_ex=0.0, d_ey=0.0, reset=False):
        """Shift the cue-ball contact point (English spin), overriding the engine."""
        with self.lock:
            self.manual_until = time.time() + 3.0
            if reset:
                self.english = (0.0, 0.0)
                return
            ex, ey = self.english
            self.english = (round(max(-1.0, min(1.0, ex + d_ex)), 2),
                            round(max(-1.0, min(1.0, ey + d_ey)), 2))

    def trigger_exact_verify(self):
        """SPACE: ask for the exact verdict now, without waiting to settle."""
        if self.exact:
            self.exact.force()

    def draw_hud(self, heatmap, candidates):
        with self.lock:
            self.candidates = candidates or []
            angle = self.angle
            power = self.power
            english = self.english
            rack = dict(self.rack) if self.rack else {}
            outcome = self.tracker.outcome
            in_shot = self.tracker.in_shot
            shots = self.tracker.shots
            watch_error = self.watch_error
            engine = dict(self.engine_state) if self.engine_state else None
            engine_error = self.engine_error
            manual_until = self.manual_until
            exact_result = dict(self.exact_result) if self.exact_result else None
            exact_key = self.exact_key
            exact_ts = self.exact_ts
            exact_pending = self.exact_pending
            exact_msg = self.exact_msg
            exact_error = self.exact_error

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

        verdict = judge_shot(rack, angle, power, candidates, pulling=pulling)
        cue = rack.get(0, {})

        raw_power = engine["power_raw"] if (engine and not manual) else (power - 100.0) / 900.0
        raw_power = max(0.0, min(1.0, float(raw_power)))
        cue_stats = (engine or {}).get("cue_stats") or {}
        k_base = cue_stats.get("k_base")
        launch_speed = raw_to_launch_speed(raw_power, k_base)
        eval_res = evaluate_shot(rack, angle, power, english=english, k_base=k_base)
        path_line, deflect_line = format_trajectory_path(eval_res)
        english_art = format_english_art(english)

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

        # Trajectory status display.  The per-segment numbers live in
        # TRAJECTORY PATH / CUE AFTER IMPACT below, so this carries the headline.
        if eval_res.get("status") == "no_cue":
            hit_line = "\033[1;31mCUE BALL OFF TABLE (scratch / ball in hand)\033[0m"
        elif eval_res.get("hit_type") == "ball":
            bid = eval_res["target_ball"]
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
        else:
            hit_line = f"\033[0;34mCUSHION BOUNCE ({eval_res.get('wall', 'NONE')})\033[0m"

        key_matches = (exact_key is not None
                       and exact_key == exact_shot_key(angle, power, rack,
                                                        english=english,
                                                        k_base=k_base))
        table_ascii = render_ascii_table(rack, eval_res,
                                         trace=(exact_result.get("trace")
                                                if key_matches and exact_result
                                                else None))
        gt_line = exact_hud_value(
            exact_result, exact_pending, exact_error, exact_msg, key_matches,
            time.time() - exact_ts if exact_ts else 0.0)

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
            f"  LAUNCH VELOCITY : \033[1;36m{launch_speed:5.1f} u/s\033[0m  "
            f"(exact: v = 666*(1-√(1-p)), raw {raw_power*100.0:4.1f}%)\n"
            f"{english_art}\n"
            f"{engine_line}"
            f" ─────────────────────────────────────────────────────────────────────────────\n"
            f"  VERDICT         : {verdict_line}\n"
            f"  WHY             : {verdict['why']}\n"
            f"{suggestion_line}"
            f" ─────────────────────────────────────────────────────────────────────────────\n"
            f"  PREDICTED IMPACT: {hit_line}\n"
            f"  TRAJECTORY PATH : {path_line}\n"
            f"  CUE AFTER IMPACT: {deflect_line}\n"
            f"  EXACT ENGINE    : {gt_line}\n"
            f" ─────────────────────────────────────────────────────────────────────────────\n"
            f"  [TABLE MAP] (○ Cue  ● Target  · Path  x Cue Deflect  stops marked ●/○ at rest):\n"
            f"{table_ascii}\n"
            f" ─────────────────────────────────────────────────────────────────────────────\n"
            f"  LAST SHOT       : {shot_line}\n"
            f"  SHOT DETAIL     : {shot_detail}\n"
            f" ─────────────────────────────────────────────────────────────────────────────\n"
            f"  [360° POLAR RADAR BAND] (▲ = Your Aim Direction):\n"
            f"{render_ascii_radar(heatmap, angle)}\n"
            f" ─────────────────────────────────────────────────────────────────────────────\n"
            f"  KEYS: [←/→] Angle  [↑/↓] Power  [W/S] Power x10  [I/K] Top/Draw  "
            f"[J/L] Left/Right Spin\n"
            f"        [O] Reset spin  [SPACE] Verify now  [Q] Exit\n"
        )
        sys.stdout.flush()


def run_interactive_dashboard(web_port=None):
    hud = LiveHUD()
    if not hud.rack:
        print("Error: Could not read table rack from game. Is Eight Ball Pool running on a table?")
        sys.exit(1)

    if web_port:
        from game.web_radar import WebRadarServer
        WebRadarServer(hud, port=web_port).start_background()

    watcher = RackWatcher(hud)
    watcher.start()

    sampler = EngineSampler(hud)
    sampler.start()

    hud.exact = ExactVerifier(hud)
    hud.exact.start()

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
                    hud.trigger_exact_verify()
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
                elif ch in ("i", "I"):
                    hud.nudge_english(d_ey=0.25)
                elif ch in ("k", "K"):
                    hud.nudge_english(d_ey=-0.25)
                elif ch in ("j", "J"):
                    hud.nudge_english(d_ex=-0.25)
                elif ch in ("l", "L"):
                    hud.nudge_english(d_ex=0.25)
                elif ch in ("o", "O"):
                    hud.nudge_english(reset=True)

    finally:
        watcher.stop()
        sampler.stop()
        if hud.exact:
            hud.exact.stop()
            hud.exact.join(timeout=3.0)
            if hud.exact.is_alive():
                hud.exact.kill_daemon()
        termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old_term)
        touch.stop()
        sys.stdout.write("\n\033[0m")
        sys.stdout.flush()


def main():
    ap = argparse.ArgumentParser(description="Live Omni-Directional & Multi-Power Simulator")
    ap.add_argument("--sweep", action="store_true", help="output single 360-degree sweep radar")
    ap.add_argument("--angle", type=float, default=None, help="evaluate specific stick angle")
    ap.add_argument("--power", type=float, default=600.0, help="cue power")
    ap.add_argument("--web", nargs="?", const=8080, type=int, default=None,
                    help="also serve the web canvas dashboard on this port")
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

    run_interactive_dashboard(web_port=args.web)


if __name__ == "__main__":
    main()
