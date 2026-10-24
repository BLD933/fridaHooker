#!/usr/bin/env python3
"""Live Omni-Directional & Multi-Power Pool Simulator Dashboard.

Provides REAL-TIME PRE-SHOT PREDICTION:
  - Continuously tracks stick direction (0°-360°) and power level (100-1000)
    as player aims and pulls the stick back on the phone screen.
  - Computes instant (<0.05ms) physics trajectory: target ball, cut angle,
    pocket alignment, pot score, and scratch warnings BEFORE releasing the shot.
  - Interactive terminal controls (Arrow keys / WASD) to test any angle and power.
  - On-demand zero-write ground-truth verification (Spacebar / 'v').

Usage:
  python3 game/live_radar.py                 # Live pre-shot tracking dashboard
  python3 game/live_radar.py --sweep         # Instant 360-deg sweep table
  python3 game/live_radar.py --angle 46.0    # Evaluate specific angle
"""
import argparse
import math
import os
import re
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
import hooker
from game.aim_solver import (
    solve_polar_sweep, evaluate_shot, POCKETS, POWERS, R_BALL, HL, HW
)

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


def load_live_rack(pid=None, dev=None):
    """Read 16 ball structs from target game process without writing memory."""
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

    if dev is None:
        dev = hooker.Device(check_device=False, transport_mode="auto")

    array = P.cached_array(pid, step)
    if not array:
        from probes.call_step import discover_array
        array = discover_array(pid, tid, step, fetch)
        if array:
            P.cache_array(pid, step, array)
    if not array:
        return None, None, None, None, None

    raw = P.read_mem(pid, array, 16 * 8)
    if not raw:
        return None, None, None, None, None
    ptrs = struct.unpack("<16Q", raw)
    blobs = ST.fresh_read_many(pid, dev, list(ptrs), ST.BALL)
    rack = {}
    for blob in blobs:
        if not blob:
            continue
        b = ST.parse_ball(blob)
        if ST.sane(b):
            rack[b["id"]] = b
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


class LiveHUD:
    def __init__(self):
        self.dev = hooker.Device(check_device=False, transport_mode="auto")
        self.rack, self.pid, self.tid, self.step, self.fetch = load_live_rack(dev=self.dev)
        self.angle = 0.0
        self.power = 600.0
        self.verified_gt = None
        self.verifying = False
        self.lock = threading.Lock()
        self.last_touch_time = 0.0

    def on_touch(self, sx, sy):
        with self.lock:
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

    def trigger_zero_write_verify(self, target_ball, pocket):
        if self.verifying or target_ball is None or pocket is None:
            return
        self.verifying = True
        self.verified_gt = "Verifying natively with pt_call..."

        def worker():
            out_path = f"/tmp/verify_{target_ball}_{pocket}.json"
            cmd = [
                sys.executable, os.path.join(HERE, "aim_predict.py"),
                "--target", str(target_ball), "--pocket", pocket,
                "--power", str(self.power), "--out", out_path, "--zero-write"
            ]
            r = subprocess.run(cmd, capture_output=True, text=True)
            res = "CONFIRMED POT" if "target potted: yes" in r.stdout else "MISS"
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

        eval_res = evaluate_shot(rack, angle, power)
        cue = rack.get(0, {})

        # Power meter ASCII bar
        p_bars = int(power / 1000.0 * 25)
        p_bar_str = "[" + "█" * p_bars + "░" * (25 - p_bars) + f"] {power:4.0f}/1000"

        # Trajectory status display
        if eval_res.get("hit_type") == "ball":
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

        gt_line = f"Engine Zero-Write Ground Truth: \033[1;36m{gt}\033[0m" if gt else "Press [SPACE] to verify shot with Zero-Write Engine"

        # Render Terminal HUD
        sys.stdout.write("\033[H\033[J")  # Clear screen and move cursor to home
        sys.stdout.write(
            f"╔══════════════════════════════════════════════════════════════════════════════╗\n"
            f"║          LIVE PRE-SHOT POOL SIMULATOR (OMNI-DIRECTION & POWER)               ║\n"
            f"╚══════════════════════════════════════════════════════════════════════════════╝\n"
            f" Target PID: {self.pid} | Cue Position: ({cue.get('x', 0):.2f}, {cue.get('y', 0):.2f})\n"
            f" ─────────────────────────────────────────────────────────────────────────────\n"
            f"  STICK DIRECTION : \033[1;32m{angle:5.1f}°\033[0m  (Touch Table / Drag / [←] [→])\n"
            f"  PULL-BACK POWER : \033[1;33m{p_bar_str}\033[0m  (Pull Cue / [↑] [↓])\n"
            f" ─────────────────────────────────────────────────────────────────────────────\n"
            f"  PREDICTED IMPACT: {hit_line}\n"
            f"  TRAJECTORY DATA : {detail_line}\n"
            f"  GROUND TRUTH    : {gt_line}\n"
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

    touch = TouchListener(hud.on_touch)
    touch.start()

    # Configure non-blocking raw terminal stdin for keyboard control
    old_term = termios.tcgetattr(sys.stdin)
    tty.setcbreak(sys.stdin.fileno())

    try:
        last_rack_update = time.time()
        angles, heatmap, candidates = solve_polar_sweep(hud.rack, powers=POWERS)

        while True:
            # Refresh live rack every 2.0s
            if time.time() - last_rack_update > 2.0:
                new_rack, _, _, _, _ = load_live_rack(hud.pid, hud.dev)
                if new_rack:
                    with hud.lock:
                        hud.rack = new_rack
                    angles, heatmap, candidates = solve_polar_sweep(hud.rack, powers=POWERS)
                last_rack_update = time.time()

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
                        hud.trigger_zero_write_verify(cur_eval["target_ball"], cur_eval["pocket"])
                elif ch == "\x1b":  # Escape sequence for arrow keys
                    seq = sys.stdin.read(2)
                    with hud.lock:
                        if seq == "[C":  # Right arrow
                            hud.angle = (hud.angle + 1.0) % 360.0
                            hud.verified_gt = None
                        elif seq == "[D":  # Left arrow
                            hud.angle = (hud.angle - 1.0) % 360.0
                            hud.verified_gt = None
                        elif seq == "[A":  # Up arrow (Increase power)
                            hud.power = min(1000.0, hud.power + 50.0)
                            hud.verified_gt = None
                        elif seq == "[B":  # Down arrow (Decrease power)
                            hud.power = max(100.0, hud.power - 50.0)
                            hud.verified_gt = None
                elif ch in ("d", "D"):
                    with hud.lock:
                        hud.angle = (hud.angle + 1.0) % 360.0
                        hud.verified_gt = None
                elif ch in ("a", "A"):
                    with hud.lock:
                        hud.angle = (hud.angle - 1.0) % 360.0
                        hud.verified_gt = None
                elif ch in ("w", "W"):
                    with hud.lock:
                        hud.power = min(1000.0, hud.power + 50.0)
                        hud.verified_gt = None
                elif ch in ("s", "S"):
                    with hud.lock:
                        hud.power = max(100.0, hud.power - 50.0)
                        hud.verified_gt = None

    finally:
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
