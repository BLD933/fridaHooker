#!/usr/bin/env python3
"""Offline harness: drive the REAL web radar UI with no phone attached.

    python3 tools/offline_servo.py [--port 8099]

WHY THIS EXISTS.  The radar's UI, the trajectory maths and the shot-state
plumbing are all testable without the game; only the engine fork needs a device.
Running the real server against a scripted rack means the picture, the paths and
the spin widget can be exercised (and screenshotted) on a laptop, and it is the
same code path the live HUD uses -- the only thing swapped is the rack source.

The serve loop is uvicorn, as asked, so this is also the fastest way to see the
front end after a change.

WHAT IS REAL HERE:  game.aim_solver (all trajectory maths), game.web_radar
(server, snapshot shape, UI), game.shot_state's power/spin conversions.
WHAT IS FAKE:  the rack (a scripted table), the cue stats (taken from the
DEFAULT_ constants), and the engine verdict (absent -- the UI shows the
analytic prediction, which is the pre-verification path).
"""
import argparse
import os
import sys
import threading
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from game.web_radar import WebRadarServer      # noqa: E402


class OfflineHUD:
    """The minimum a WebRadarServer needs, filled from a scripted table.

    Every attribute mirrors one LiveHUD exposes, so the server code is unchanged
    between online and offline.  `english` is mutable and routes through the same
    clamp the live HUD uses.
    """

    def __init__(self, rack, angle=0.0, power=550.0):
        self.lock = threading.Lock()
        self.rack = rack
        self.angle = angle
        self.power = power
        self.english = (0.0, 0.0)
        self.engine_state = {
            "power_raw": (power - 100.0) / 900.0,
            "angle_deg": angle,
            "power_hud": power,
            "pulling": False,
            "power_percent": (power - 100.0) / 900.0 * 100.0,
            "cue_stats": {"k_base": 666.0, "k_spin": 0.3793103530489165,
                          "aim": 18.6},
        }
        self.manual_until = 0.0
        self.exact_result = None
        self.exact_key = None
        self.revision = 0

    def nudge_english(self, d_ex=0.0, d_ey=0.0, reset=False):
        with self.lock:
            self.manual_until = time.time() + 3.0
            if reset:
                self.english = (0.0, 0.0)
                return
            ex, ey = self.english
            self.english = (round(max(-1.0, min(1.0, ex + d_ex)), 2),
                            round(max(-1.0, min(1.0, ey + d_ey)), 2))

    def nudge(self, d_angle=0.0, d_power=0.0):
        with self.lock:
            self.manual_until = time.time() + 3.0
            self.angle = (self.angle + d_angle) % 360.0
            self.power = max(100.0, min(1000.0, self.power + d_power))


# A rack with a clean ghost-ball pot available, so the UI has something to show.
DEMO_RACK = {
    0: {"x": -63.5, "y": 0.0, "state": 1},      # cue, head spot
    1: {"x": 20.0, "y": 6.0, "state": 1},
    2: {"x": 55.0, "y": -30.0, "state": 1},
    3: {"x": 70.0, "y": 22.0, "state": 1},
    8: {"x": 95.0, "y": 0.0, "state": 1},
    9: {"x": -20.0, "y": 40.0, "state": 1},
    10: {"x": 40.0, "y": 48.0, "state": 1},
    11: {"x": -90.0, "y": -35.0, "state": 1},
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8099)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--angle", type=float, default=6.0)
    ap.add_argument("--power", type=float, default=550.0)
    args = ap.parse_args()

    hud = OfflineHUD(DEMO_RACK, angle=args.angle, power=args.power)
    # get_snapshot recomputes the derived fields each call, so keep the raw
    # power in step with the HUD power when it is nudged.
    srv = WebRadarServer(hud, host=args.host, port=args.port)

    snap = srv.get_snapshot()
    ev = snap["eval"]
    print("offline rack: %d balls" % len(snap["rack"]))
    print("angle %.1f  power %.0f  launch %.1f u/s"
          % (snap["angle"], snap["power"], snap["launch_speed"]))
    print("impact: %s  target=%s pocket=%s potted=%s"
          % (ev.get("hit_type"), ev.get("target_ball"),
             ev.get("pocket"), ev.get("potted")))
    print("cue_stop=%s target_stop=%s"
          % (ev.get("cue_stop"), ev.get("target_stop")))

    print("\nOpen http://%s:%d  (Ctrl+C to stop)" % (args.host, args.port))
    srv.serve_uvicorn()


if __name__ == "__main__":
    main()
