#!/usr/bin/env python3
"""Live Omni-Directional & Multi-Power Simulator Dashboard.

Provides:
  1. Instant 360-degree polar sweep (<10ms) across 5 power levels.
  2. Terminal ASCII polar radar dial and pot candidate table.
  3. Interactive stick direction & power tracking with async zero-write engine verification.

Usage:
  python3 game/live_radar.py --sweep             # One 360-deg sweep on live table
  python3 game/live_radar.py --watch             # Continuous live radar stream
  python3 game/live_radar.py --angle 46.0 --verify # Evaluate & verify angle 46.0 deg
"""
import argparse
import json
import math
import os
import struct
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import predict_shot as P
import sample_traj as ST
import hooker
from game.aim_solver import solve_polar_sweep, POCKETS, POWERS, R_BALL


def load_live_rack(pid=None, dev=None):
    """Read the 16 balls from the running game process without writing memory."""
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
        try:
            from probes.call_step import discover_array
            array = discover_array(pid, tid, step, fetch)
            if array:
                P.cache_array(pid, step, array)
        except Exception:
            array = None
    if not array:
        return None, None, None, None, None

    raw = P.read_mem(pid, array, 16 * 8)
    if not raw:
        return None, None, None, None, None
    ptrs = struct.unpack("<16Q", raw)
    blobs = ST.fresh_read_many(pid, dev, list(ptrs), ST.BALL)
    rack = {}
    for i, blob in enumerate(blobs):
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
    n_bins = 360 // step_deg  # 72 bins
    band = []
    for bi in range(n_bins):
        deg = bi * step_deg
        idx = int(deg) % 360
        max_p = float(heatmap[idx].max())
        ci = min(int(max_p * (len(chars) - 1)), len(chars) - 1)
        ch = chars[ci]
        if current_angle is not None and abs(deg - current_angle) < 2.5:
            ch = "▲"  # Marker for active stick aim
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


class LiveRadar:
    def __init__(self, pid=None):
        self.dev = hooker.Device(check_device=False, transport_mode="auto")
        self.rack, self.pid, self.tid, self.step, self.fetch = load_live_rack(pid, self.dev)
        self.gt_cache = {}
        self.lock = threading.Lock()

    def sweep(self, powers=POWERS):
        """Run instant 360-degree sweep."""
        if not self.rack:
            self.rack, self.pid, self.tid, self.step, self.fetch = load_live_rack(self.pid, self.dev)
        if not self.rack:
            print("Cannot read table rack from game memory.")
            return None, None, []
        t0 = time.time()
        angles, heatmap, candidates = solve_polar_sweep(self.rack, powers=powers)
        elapsed_ms = (time.time() - t0) * 1000.0
        return angles, heatmap, candidates, elapsed_ms

    def verify_candidate_async(self, target_ball, pocket, power=600.0):
        """Async invocation of zero-write ptrace simulator for ground truth."""
        key = (target_ball, pocket, round(power, 0))
        with self.lock:
            if key in self.gt_cache:
                return self.gt_cache[key]
            self.gt_cache[key] = "running..."

        def worker():
            out_path = f"/tmp/verify_{target_ball}_{pocket}.json"
            cmd = [
                sys.executable, os.path.join(HERE, "aim_predict.py"),
                "--target", str(target_ball), "--pocket", pocket,
                "--power", str(power), "--out", out_path, "--zero-write"
            ]
            r = subprocess.run(cmd, capture_output=True, text=True)
            res = "potted" if "target potted: yes" in r.stdout else "missed"
            with self.lock:
                self.gt_cache[key] = res

        threading.Thread(target=worker, daemon=True).start()
        return "running..."


def main():
    ap = argparse.ArgumentParser(description="Live 360-degree Pool Radar & Simulator")
    ap.add_argument("--sweep", action="store_true", help="run single 360-degree polar sweep")
    ap.add_argument("--watch", action="store_true", help="continuous live radar feed")
    ap.add_argument("--angle", type=float, default=None, help="query specific stick direction")
    ap.add_argument("--power", type=float, default=600.0, help="cue power level")
    ap.add_argument("--verify", action="store_true", help="run zero-write ptrace ground-truth verification")
    args = ap.parse_args()

    radar = LiveRadar()
    if not radar.rack:
        print("Error: Could not connect to eightballpool physics table. Is a game in progress?")
        sys.exit(1)

    cue = radar.rack.get(0, {})
    print(f"\n==================== LIVE 360° POOL SIMULATOR RADAR ====================")
    print(f"Target PID: {radar.pid} | Physics TID: {radar.tid}")
    print(f"Cue Position: ({cue.get('x', 0):.2f}, {cue.get('y', 0):.2f}) | Mode: Zero-Write Ground Truth")

    if args.angle is not None:
        angles, heatmap, candidates, elapsed = radar.sweep()
        idx = int(round(args.angle)) % 360
        match = next((c for c in candidates if abs(c["angle"] - args.angle) < 2.5), None)
        print(f"\nQueried Angle: {args.angle:.1f}° at Power {args.power:.0f}")
        if match:
            print(f"  Target: Ball {match['ball']} -> Pocket {match['pocket']}")
            print(f"  Cut Angle: {match['cut_deg']}° | Score: {match['score']:.2f} | Hazard: {'Scratch' if match['scratch'] else 'None'}")
            if args.verify:
                print("  Triggering Tier 2 zero-write ptrace engine...")
                res = radar.verify_candidate_async(match['ball'], match['pocket'], args.power)
                while True:
                    with radar.lock:
                        status = radar.gt_cache.get((match['ball'], match['pocket'], round(args.power, 0)))
                    if status != "running...":
                        print(f"  Ground-Truth Native Engine Verdict: {status.upper()}")
                        break
                    time.sleep(0.5)
        else:
            print("  No legal pocket line-of-sight in this direction.")
        return

    if args.sweep or not args.watch:
        angles, heatmap, candidates, elapsed = radar.sweep()
        print(f"\n[360° Polar Pot Heatmap (Computed in {elapsed:.2f} ms)]\n")
        print(render_ascii_radar(heatmap))
        print_candidates_table(candidates)
        if args.verify and candidates:
            best = candidates[0]
            print(f"\nVerifying best candidate (Ball {best['ball']} -> {best['pocket']}) with zero-write engine...")
            radar.verify_candidate_async(best['ball'], best['pocket'], args.power)
            while True:
                with radar.lock:
                    st = radar.gt_cache.get((best['ball'], best['pocket'], round(args.power, 0)))
                if st != "running...":
                    print(f"Ground-Truth Verdict: {st.upper()} (Zero game memory writes)")
                    break
                time.sleep(0.5)
        return

    if args.watch:
        print("\nEntering Live Stream Mode (Press Ctrl+C to stop)...")
        try:
            while True:
                radar.rack, _, _, _, _ = load_live_rack(radar.pid, radar.dev)
                angles, heatmap, candidates, elapsed = radar.sweep()
                sys.stdout.write("\033[H\033[J")  # Clear terminal screen
                print(f"=== LIVE 360° RADAR (Scan: {elapsed:.1f}ms) ===")
                cue = radar.rack.get(0, {})
                print(f"Cue: ({cue.get('x', 0):.2f}, {cue.get('y', 0):.2f})\n")
                print(render_ascii_radar(heatmap))
                print_candidates_table(candidates)
                time.sleep(1.0)
        except KeyboardInterrupt:
            print("\nStopped.")


if __name__ == "__main__":
    main()
