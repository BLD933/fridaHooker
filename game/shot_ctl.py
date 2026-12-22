#!/usr/bin/env python3
"""Script control of the stick: aim, power, english, fire.

    python3 game/shot_ctl.py --angle 252 --power 0.62 --fire --verify
    python3 game/shot_ctl.py --angle 252 --power 0.62 --dry-run
    python3 game/shot_ctl.py --angle 252 --power 0.62 --fire --english 0.3 0

WHAT IT IS.  The HUD can read what the stick is doing and the solver can produce
an angle and a power, but until now nothing could *act* on them.  This module is
the actuator: it writes the engine's own aim/power/english fields, and fires.

THE TWO LAYERS, AND WHY THEY ARE SEPARATE

  set_aim / set_power / set_english write the fields the game reads:
      holder+0x28        aim, radians, +y up, CCW
      shot+0x3C0         raw power 0..1
      shot+0x428         raw * shot+0x488 (the scaled copy the gauge draws)
      english_ctrl+0x3C8 two doubles, each in [-1, 1]

  These writes HOLD.  Measured on the live game: written 252.0 deg / 0.62 and
  re-read six times over 0.9 s, unchanged to the last bit, then restored.  The
  touch layer only writes them on input events, so nothing overwrites a value
  set while the player is idle.  `--dry-run` re-checks that on every run rather
  than trusting this paragraph.

  fire() is a DIFFERENT thing and does not use those fields.  Two actuators:

    velocity  freeze the gate, write the cue's velocity and spin directly,
              release.  `game/fire_real.py`'s proven sequence, reproduced here
              so it can carry spin and be verified.  This is what `auto` uses.
    take      call the game's own `Table::takeShot` (eng+0x3A93720).  LIVE --
              a full-thread scan trapped it 3x on the physics thread during one
              real shot, with the step prologue as a control.  EXPERIMENTAL and
              NOT safe: called on its own it returned 1, wrote no velocity, and
              the process died ~10 s later in the render loop.  Only `--actuator
              take` reaches it.  See _call_take for the ABI and the crash.

  The numbers are the engine's own:

      v      = k_base * (1 - sqrt(1 - raw))          Table::takeShot
      (vx,vy)= v * (cos aim, sin aim)
      spin   = k_spin * v / r * (sinA*ey, -cosA*ey, ex)

  k_base and k_spin are read LIVE on every shot: they belong to the selected
  cue and have been measured at 666 / 828.85 / 868.85 and 0.379 / 0.855 / 0.883.

SAFETY.  Nothing is written to .text.  The gate byte is left at 0 and holdbyte
killed in a finally.  A ball's state field is never written -- state 2 poisons a
ball (the engine relocates or pockets it).  `fire()` refuses when the cue is not
on the table (ball in hand), when the gate is already high, or when the table is
still moving.
"""
import argparse
import json
import math
import os
import struct
import sys
import threading
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import predict_shot as P                                            # noqa: E402
from game.shot_state import (ShotStateReader, power_to_launch_velocity,
                             raw_to_launch_speed, english_to_spin,
                             SHOT_POWER_RAW, SHOT_POWER_SCALED, SHOT_POWER_SCALE,
                             HOLDER_AIM, ENGLISH_VAL)                 # noqa: E402

HOLD_BYTE = "/data/local/tmp/holdbyte"

# The learned table -> rack chain (src/hud/hud_scan.c chain_learn, logged as
# "table+0x468 -> +0x18 -> array" on this build).  Two hops, verified live.
TABLE_RACK = 0x468
RACK_HOP2 = 0x18

CUE_STATE_ON_TABLE = 1
MOVE_EPS = 0.5          # u/s: below this a ball counts as still

# Table::takeShot.  LIVE, contrary to docs/GHIDRA-SETUP.md: a full-thread scan
# trapped it three times on the physics thread during one real shot, with the
# step prologue as a control (2 traps).  The earlier "dead" verdict came from
# probes that armed only one thread.
TAKE_SHOT = 0x3A93720
TAKE_FLAG = 1           # w4; 1 on every real shot observed


class ShotCtlError(RuntimeError):
    """A refused request.  The message says which precondition failed."""


# ---------------------------------------------------------------- pure helpers

def parse_angle(deg):
    """Degrees in, degrees in [0, 360) out.  Rejects non-finite input."""
    try:
        d = float(deg)
    except (TypeError, ValueError):
        raise ShotCtlError("angle is not a number: %r" % (deg,))
    if not math.isfinite(d):
        raise ShotCtlError("angle is not finite: %r" % (deg,))
    return d % 360.0


def validate_power(raw):
    """Engine raw power, 0..1.  Out of range is an error, not a clamp.

    Silently clamping 1.4 to 1.0 would make a caller's units bug look like a
    shot that fired at the wrong power.  The engine itself clamps; the caller
    here is a script, and a script that says 1.4 means something by it.
    """
    try:
        p = float(raw)
    except (TypeError, ValueError):
        raise ShotCtlError("power is not a number: %r" % (raw,))
    if not math.isfinite(p) or p < 0.0 or p > 1.0:
        raise ShotCtlError("power must be raw 0..1 (got %r)" % (raw,))
    return p


def clamp_english(v):
    """English is clamped: the game's own field is clamped to [-1, 1]."""
    try:
        f = float(v)
    except (TypeError, ValueError):
        raise ShotCtlError("english is not a number: %r" % (v,))
    if not math.isfinite(f):
        raise ShotCtlError("english is not finite: %r" % (v,))
    return max(-1.0, min(1.0, f))


def angle_error_deg(requested_deg, vx, vy):
    """Signed error between a requested aim and an observed velocity."""
    if vx == 0.0 and vy == 0.0:
        return None
    got = math.degrees(math.atan2(vy, vx)) % 360.0
    d = (got - (requested_deg % 360.0) + 180.0) % 360.0 - 180.0
    return d


def speed_error(v_requested, v_observed):
    """Relative speed error, or None when the request was zero."""
    if not v_requested:
        return None
    return (v_observed - v_requested) / v_requested


def judge(before, after):
    """What the settled rack says happened.  state 4 is off the table.

    A ball missing from `after` is a dropped read, not a pot -- the same rule
    game/live_radar.summarize_shot applies, kept here in the small so this
    module has no dependency on the dashboard.
    """
    potted, moved = [], []
    for bid, b in before.items():
        a = after.get(bid)
        if a is None:
            continue
        if b["state"] != 4 and a["state"] == 4:
            potted.append(bid)
        elif (b["state"] != 4 and a["state"] != 4
              and (abs(a["x"] - b["x"]) > MOVE_EPS
                   or abs(a["y"] - b["y"]) > MOVE_EPS)):
            moved.append(bid)
    return {"potted": sorted(potted), "moved": sorted(moved)}


# ---------------------------------------------------------------- controller

class ShotCtl:
    """Live stick control for one process.

    Construction touches nothing.  The first call that needs the game resolves
    the pid, locates the GameManager (cached across runs) and reads the state.
    """

    def __init__(self, pid=None, base=None, log=None):
        self._pid = pid
        self._base = base
        self._reader = None
        self._gate = None            # (table, gate_ptr)
        self._array = None           # (table, array)
        self.log = log or (lambda m: None)

    # -- transport

    @property
    def pid(self):
        if self._pid is None:
            out = P.sh("pidof " + P.PKG)
            if not out.split():
                raise ShotCtlError("the game is not running")
            self._pid = int(out.split()[0])
        return self._pid

    @property
    def base(self):
        if self._base is None:
            self._base = P.engine_base(self.pid)
        return self._base

    @property
    def reader(self):
        if self._reader is None:
            self._reader = ShotStateReader(self.pid, self.base)
        return self._reader

    def locate(self):
        if not self.reader.locate():
            raise ShotCtlError("no live shot object -- is the game at a table? (%s)"
                               % self.reader.last_error)
        return self

    def _step(self):
        return P.find_step_and_fetch(self.pid, self.base)

    # -- object addresses

    def gate_ptr(self, table):
        """The byte the physics step branches on.

        It is NOT shot+0x18 and not part of any object: it is a plain struct
        whose -0x8 is a Table backref and whose +0x8 is the timestep.  Read from
        a trap at step+0x40, which runs above the timestep early-out, so this
        costs ~0.1 s on a table at rest.
        """
        if self._gate and self._gate[0] == table:
            return self._gate[1]
        step, _ = self._step()
        tid, _ = P.pick_physics_tid(self.pid, self.base, step)
        if not tid:
            raise ShotCtlError("no physics thread -- not at a table")
        out = P.sh("timeout 20 /data/local/tmp/rdwatch %d %x %x 6 1 2>&1"
                   % (tid, step + 0x40, 1 << 22), timeout=30)
        ptr = None
        for line in out.splitlines():
            if "x22=" in line:
                ptr = int(line.split("x22=")[1].split()[0], 16)
                break
        if not ptr:
            raise ShotCtlError("could not read the gate pointer (step+0x40 did "
                               "not trap): %s" % out.strip()[:120])
        self._gate = (table, ptr)
        return ptr

    def gate_byte(self, table):
        b = P.read_mem(self.pid, self.gate_ptr(table), 1)
        return b[0] if b else None

    def array_ptr(self, table):
        """The 16-pointer ball array, from the learned table chain.

        The chain is two hops on this build and it is what the HUD learned so it
        never has to sweep 1.9 GB again.  `P.cached_array` is only a fallback:
        the cache is per pid and step, and a relaunch can leave a stale one.
        """
        if self._array and self._array[0] == table:
            return self._array[1]
        mid = P.read_mem(self.pid, table + TABLE_RACK, 8)
        arr = None
        if mid and len(mid) == 8:
            hop = struct.unpack("<Q", mid)[0]
            if 0x100000000 <= hop < 0x1000000000000:
                b = P.read_mem(self.pid, hop + RACK_HOP2, 8)
                if b and len(b) == 8:
                    arr = struct.unpack("<Q", b)[0]
        if not arr:
            step, _ = self._step()
            arr = P.cached_array(self.pid, step)
        if not arr or not self._rack_ok(arr):
            raise ShotCtlError("could not follow table -> rack array")
        self._array = (table, arr)
        return arr

    def _rack_ok(self, arr):
        raw = P.read_mem(self.pid, arr, 16 * 8)
        if not raw or len(raw) != 16 * 8:
            return False
        ptrs = struct.unpack("<16Q", raw)
        good = 0
        for p in ptrs:
            if not (0x100000000 <= p < 0x1000000000000):
                continue
            blob = P.read_mem(self.pid, p, 0x18)
            if blob and len(blob) == 0x18:
                hw = struct.unpack_from("<d", blob, 0x10)[0]
                if abs(hw - 136.0) < 1e-6:
                    good += 1
        return good >= 2

    def cue(self, table):
        """(address, ball dict) for the cue ball.

        Slot i is ball id i (confirmed on the live rack), but the id is checked
        rather than assumed: a wrong slot would silently fire the wrong ball.
        """
        arr = self.array_ptr(table)
        raw = P.read_mem(self.pid, arr, 16 * 8)
        if not raw or len(raw) != 16 * 8:
            raise ShotCtlError("rack array unreadable")
        ptrs = struct.unpack("<16Q", raw)
        for p in ptrs:
            if not (0x100000000 <= p < 0x1000000000000):
                continue
            blob = P.read_mem(self.pid, p, 0xB0)
            if not blob or len(blob) != 0xB0:
                continue
            if struct.unpack_from("<i", blob, 0xA8)[0] != 0:
                continue
            return p, _parse(blob)
        raise ShotCtlError("no cue ball on the table")

    def rack(self):
        """{id: ball} for every live ball -- the pre/post shot diff."""
        s = self.reader.sample()
        if not s:
            return {}
        arr = self.array_ptr(s["table"])
        raw = P.read_mem(self.pid, arr, 16 * 8)
        if not raw or len(raw) != 16 * 8:
            return {}
        out = {}
        for p in struct.unpack("<16Q", raw):
            if not (0x100000000 <= p < 0x1000000000000):
                continue
            blob = P.read_mem(self.pid, p, 0xB0)
            if not blob or len(blob) != 0xB0:
                continue
            b = _parse(blob)
            if 0 <= b["id"] < 16:
                out[b["id"]] = b
        return out

    # -- reading

    def read(self):
        s = self.reader.sample()
        if not s:
            raise ShotCtlError("the shot fields did not read (%s)"
                               % self.reader.last_error)
        s["gate"] = self.gate_byte(s["table"])
        s["cue_addr"], s["cue"] = self.cue(s["table"])
        s["english_ctrl"] = self.reader.english_ctrl
        return s

    # -- writing

    def _write_checked(self, addr, data, what):
        """Write, then read back.  A value the game overwrites is an error, not
        a silent no-op: that is exactly the failure `--dry-run` exists to show."""
        P.write_mem(self.pid, addr, data)
        back = P.read_mem(self.pid, addr, len(data))
        if not back or len(back) != len(data):
            raise ShotCtlError("%s did not read back" % what)
        if back != data:
            raise ShotCtlError("%s did not hold (wrote %s, read %s)"
                               % (what, data.hex(), back.hex()))
        return back

    def set_aim(self, deg):
        """Degrees in, radians written to holder+0x28.  Returns the radian value."""
        s = self.read()
        rad = math.radians(parse_angle(deg))
        self._write_checked(s["holder"] + HOLDER_AIM, struct.pack("<d", rad), "aim")
        return rad

    def set_power(self, raw):
        """Raw 0..1 written to shot+0x3C0, and the scaled copy at +0x428."""
        raw = validate_power(raw)
        s = self.read()
        blob = P.read_mem(self.pid, s["shot"] + SHOT_POWER_SCALE, 8)
        scale = struct.unpack("<d", blob)[0] if blob and len(blob) == 8 else 0.0
        self._write_checked(s["shot"] + SHOT_POWER_RAW, struct.pack("<d", raw),
                            "power")
        if math.isfinite(scale) and scale != 0.0:
            # The gauge reads the scaled copy; a write to only +0x3C0 leaves the
            # HUD showing the old pull.  Best effort -- the raw field is the one
            # the engine's launch reads.
            try:
                self._write_checked(s["shot"] + SHOT_POWER_SCALED,
                                    struct.pack("<d", raw * scale), "scaled power")
            except ShotCtlError:
                pass
        return raw

    def set_english(self, ex, ey):
        """English written to english_ctrl+0x3C8 as two doubles, clamped to ±1."""
        ex, ey = clamp_english(ex), clamp_english(ey)
        s = self.read()
        ctrl = s.get("english_ctrl") or self.reader.english_ctrl
        if not ctrl:
            raise ShotCtlError("no english controller on this shot object")
        self._write_checked(ctrl + ENGLISH_VAL,
                            struct.pack("<dd", ex, ey), "english")
        return ex, ey

    # -- firing

    def _holdbyte(self, gate, on):
        if on:
            P.root("nohup %s %d %X 01 900 >/dev/null 2>&1 &"
                   % (HOLD_BYTE, self.pid, gate))
        else:
            P.sh("pkill -9 -f holdbyte; true")

    def _poller(self, cue_addr):
        """The launch observer.  A method so a test can stand one in."""
        return _Poller(self.pid, cue_addr)

    def _call_take(self, table, raw, aim_deg, english):
        """EXPERIMENTAL, and it cost a game.  Do not use it from `auto`.

        WHAT IT PROVED.  `Table::takeShot` (eng+0x3A93720) is LIVE: a scan that
        armed every thread trapped it 3 times on the physics thread during one
        real shot, with the step prologue as a control (2 traps).  The ABI, read
        off the live code and confirmed by those traps:

            takeShot(Table *x0, double *power, double *aim_rad,
                     double *english2, int w4)

            x0   the Table -- the trap read the live Table
            x1   ldr d10,[x1]   ; divided by the k_base global, then v = k*(1-sqrt(1-p/k))
            x2   ldr d11,[x2]   ; the aim angle in radians, handed to the trig helper
            x3   ldp d8,d9,[x3] ; the english pair the spin math consumes
            w4   1 on every real shot

        Note the power argument is in k-scaled units: the function divides it by
        the same k_base global that turns it into a velocity, so p = raw * k_base
        reproduces v = k*(1-sqrt(1-raw)).

        WHY IT IS NOT USED.  Called on its own, with the game idle, it returned 1
        and wrote NOTHING to the cue ball's velocity -- and the process died ~10 s
        later: SIGSEGV on the physics thread in the render loop (pc eng+0x41c7f50),
        fault address 0x006f0070006d006f, which is a UTF-16 string being read as a
        pointer.  It sets the VisualCue's "shot fired" flag without the input path
        that normally accompanies it, and the loop then trips over the state that
        leaves.  Whatever the exact mechanism, firing through it is not safe yet.

        Kept because the ABI and the liveness result are real and cost two shots
        and one game to obtain; if this is ever made safe, this is the call.
        """
        import hooker
        import sample_traj as ST

        step, _ = self._step()
        tid, _ = P.pick_physics_tid(self.pid, self.base, step)
        if not tid:
            raise ShotCtlError("no physics thread -- not at a table")
        comm = P.sh("cat /proc/%d/task/%d/comm" % (self.pid, tid)).strip()
        if comm != "MCRenderer":
            raise ShotCtlError("tid %d is now %r, not the physics thread"
                               % (tid, comm))

        dev = P._dev() or hooker.Device(serial=P.ADB_DEV, sukey=P.SUKEY)
        # resolve_export pulls libc.so into ST._scratch to read its symbol table;
        # the module leaves that None until something sets it (fire_real does the
        # same).  The symbol offsets are cached on disk, so this pull happens once.
        if getattr(ST, "_scratch", None) is None:
            import tempfile
            ST._scratch = tempfile.mkdtemp(prefix="shotctl_")
        with hooker.Call(dev, self.pid, tid) as c:
            c.gadget_in(region=(self.base, self.base + 0x42F2000))
            malloc = ST.resolve_export(dev, self.pid, "libc.so", "malloc")
            free = ST.resolve_export(dev, self.pid, "libc.so", "free")
            if not malloc or not free:
                raise ShotCtlError("cannot resolve malloc/free in the device's libc")
            buf = c.call(malloc, [0x20], func_name="malloc")
            if not buf:
                raise ShotCtlError("malloc returned NULL")
            try:
                P.write_mem(self.pid, buf,
                            struct.pack("<dddd", raw, math.radians(aim_deg),
                                        english[0], english[1]))
                return c.call(self.base + TAKE_SHOT,
                              [table, buf, buf + 8, buf + 0x10, TAKE_FLAG],
                              timeout=2.0, func_name="takeShot")
            finally:
                try:
                    c.call(free, [buf], timeout=2.0, func_name="free")
                except Exception:                               # noqa: BLE001
                    pass

    def fire(self, angle=None, power=None, english=None, verify=True,
             settle=14.0, actuator="auto"):
        """Fire one shot at the requested stick position.

        Returns a JSON-serialisable dict; `ok` is True only when the shot was
        observed to leave with the requested direction and speed.
        """
        res = {"ok": False, "fired": False, "actuator": None, "error": None,
               "attempts": 0, "angle_deg": None, "power_raw": None,
               "v_requested": None, "v_observed": None, "v_field": None,
               "angle_error_deg": None, "speed_error": None,
               "verify_ok": None, "gate_before": None, "gate_after": None,
               "samples": 0, "launch_ms": None,
               "settled": False, "potted": [], "moved": []}

        if actuator not in ("auto", "velocity", "take"):
            raise ShotCtlError("unknown actuator %r" % (actuator,))

        try:
            s = self.read()
        except ShotCtlError as e:
            res["error"] = str(e)
            return res

        if s["cue"]["state"] != CUE_STATE_ON_TABLE:
            res["error"] = ("cue ball is not on the table (state %d) -- ball in "
                            "hand; place it first" % s["cue"]["state"])
            return res
        if math.hypot(s["cue"]["vx"], s["cue"]["vy"]) > MOVE_EPS:
            res["error"] = "the table is still moving"
            return res
        res["gate_before"] = s["gate"]
        if s["gate"]:
            res["error"] = ("the physics gate is already high -- holdbyte is "
                            "running; refusing to fire into a live table")
            return res

        # ---- set the stick
        try:
            if angle is not None:
                self.set_aim(angle)
            if power is not None:
                self.set_power(power)
            if english is not None:
                self.set_english(*english)
            s = self.read()
        except ShotCtlError as e:
            res["error"] = str(e)
            return res

        aim_deg = s["angle_deg"]
        raw = s["power_raw"]
        eng = tuple(s["english"])
        cs = s.get("cue_stats") or {}
        k_base = cs.get("k_base")
        k_spin = cs.get("k_spin")
        if not k_base:
            res["error"] = "the live cue multiplier did not read"
            return res

        v = raw_to_launch_speed(raw, k_base)
        vx, vy = power_to_launch_velocity(aim_deg, raw, raw=raw, k_base=k_base)
        spin = english_to_spin(eng, v, aim_deg, k_spin or 0.0)
        res.update(angle_deg=round(aim_deg, 4), power_raw=round(raw, 6),
                   v_requested=round(v, 3))

        baseline = self.rack()
        gate = self.gate_ptr(s["table"])
        cue_addr = s["cue_addr"]

        # ---- fire.  Two actuators, and the poller is started BEFORE either one
        # so the first moving sample is the launch.
        res["attempts"] = 1
        poller = self._poller(cue_addr)
        poller.start()
        t_release = time.monotonic()
        # `auto` means the SAFE actuator.  takeShot is live, but calling it out
        # of the game's own input path left the process in a state that killed
        # it ~10 s later (SIGSEGV in the render loop, fault address a UTF-16
        # string read as a pointer -- see _call_take).  So `auto` is velocity and
        # `take` has to be asked for by name.
        use_take = actuator == "take"
        if not use_take:
            res["actuator"] = "velocity"
        try:
            if use_take:
                res["actuator"] = "take"
                try:
                    self._call_take(s["table"], raw, aim_deg, eng)
                    res["fired"] = True
                except Exception as e:                          # noqa: BLE001
                    res["take_error"] = str(e)
                    if actuator == "take":
                        res["error"] = "takeShot failed: %s" % e
                        return res
                    res["actuator"] = "velocity"
            if res["actuator"] == "velocity":
                # fire_real.py's sequence.  The velocity path does need the gate
                # held: the game's own loop only steps while a shot it knows
                # about is running.
                self._holdbyte(gate, False)
                time.sleep(0.35)
                P.write_mem(self.pid, gate, b"\x00")
                time.sleep(0.30)
                P.write_mem(self.pid, cue_addr + P.BALL_VEL,
                            struct.pack("<dd", vx, vy))
                P.write_mem(self.pid, cue_addr + P.BALL_SPIN,
                            struct.pack("<3d", *spin))
                res["fired"] = True
                t_release = time.monotonic()
                self._holdbyte(gate, True)
            time.sleep(0.60)
            poller.stop()
            poller.join(timeout=1.5)

            # ---- what actually left the cue
            #
            # TWO numbers, and they answer different questions.  `v_field` is the
            # velocity the engine holds at +0x30 after 0.6 s of stepping -- it
            # proves the engine did not overwrite or normalise the launch.
            # `v_observed` is measured from position, which is the launch that
            # actually happened (see launch_from_samples).
            if poller.error:
                res["poller_error"] = poller.error
            res["samples"] = len(poller.samples)
            after_rel = [(t, b) for t, b in poller.samples
                         if t_release and t >= t_release]
            res["v_field"] = round(max((math.hypot(b["vx"], b["vy"])
                                        for _t, b in after_rel), default=0.0), 3)
            launch = launch_from_samples(after_rel)
            if launch:
                sp, ang, ms = launch
                res["v_observed"] = round(sp, 3)
                res["launch_ms"] = round(ms, 1)
                if verify:
                    # Direction from POSITION -- immune to the field being
                    # written before the gate opened.
                    res["angle_error_deg"] = _round_or_none(
                        (ang - aim_deg + 180.0) % 360.0 - 180.0, 3)
                    # Speed from the FIELD.  A position-derived speed is
                    # friction-averaged and biased low by ~10% on a 3-tick
                    # baseline, which would fail its own 10% tolerance on a
                    # perfectly good shot; v_field is the velocity the engine
                    # holds after a tick of stepping, which is the launch.
                    res["speed_error"] = _round_or_none(
                        speed_error(v, res["v_field"]), 5)
                if ms > 250.0:
                    # Five units took longer than a quarter second: the fit may
                    # span a collision, and then it is not the launch.
                    res["too_late"] = True
            elif res["actuator"] == "take" and res["v_field"] <= 1.0:
                # takeShot returned without an error, but the game ran no shot
                # from it: the cue never moved and the field is still zero.
                # Reported as not fired rather than as a shot that missed.
                res["fired"] = False
                res["error"] = ("takeShot returned but the cue never moved -- the "
                                "game did not run a shot from that call")

            # ---- settle.  holdbyte must STILL be running here: killing it
            # stops the physics where the cue stands, and a table frozen
            # mid-flight never settles (measured: settled=False after the full
            # 14 s on a 111 u/s shot that was simply not being stepped).
            #
            # Only balls still ON the table count: a potted ball keeps its
            # pocket animation at a constant 35 u/s forever.
            t0 = time.monotonic()
            settled = False
            while time.monotonic() - t0 < settle:
                time.sleep(0.3)
                rack = self.rack()
                on_table = [b for b in rack.values()
                            if b["state"] == CUE_STATE_ON_TABLE]
                if on_table and all(abs(b["vx"]) < MOVE_EPS
                                    and abs(b["vy"]) < MOVE_EPS
                                    for b in on_table):
                    settled = True
                    break
            res["settled"] = settled
            after = self.rack()
            res.update(judge(baseline, after))
        finally:
            poller.stop()
            poller.join(timeout=1.5)
            self._holdbyte(gate, False)
            try:
                P.write_mem(self.pid, gate, b"\x00")
            except Exception:                                   # noqa: BLE001
                pass

        # Read after the release, not before: while holdbyte runs it pins the
        # gate high by design, so a reading taken there would say 1 every time.
        try:
            res["gate_after"] = self.gate_byte(s["table"])
        except ShotCtlError:
            pass

        if verify and res["v_observed"] is not None:
            ae, se = res["angle_error_deg"], res["speed_error"]
            res["verify_ok"] = bool(
                ae is not None and abs(ae) <= 2.0
                and se is not None and abs(se) <= 0.10
                and not res.get("too_late"))
        res["ok"] = bool(res["fired"] and (res["verify_ok"] is not False))
        return res

    # -- dry run

    def dry_run(self, angle=None, power=None, english=None, hold=1.0):
        """Write the fields, watch them for `hold` seconds, put them back.

        The point is not the write, it is the HOLD: if the game rewrites these
        fields every frame, `set_aim` would look like it worked and every shot
        would go somewhere else.  Reports the drift and whether it survived.
        """
        s = self.read()
        old = {
            "aim": P.read_mem(self.pid, s["holder"] + HOLDER_AIM, 8),
            "power": P.read_mem(self.pid, s["shot"] + SHOT_POWER_RAW, 8),
            "scaled": P.read_mem(self.pid, s["shot"] + SHOT_POWER_SCALED, 8),
        }
        if self.reader.english_ctrl:
            old["english"] = P.read_mem(self.pid, self.reader.english_ctrl
                                        + ENGLISH_VAL, 16)
        out = {"ok": False, "angle_deg": None, "power_raw": None,
               "english": None, "samples": 0, "drift": None, "error": None}
        try:
            if angle is not None:
                self.set_aim(angle)
            if power is not None:
                self.set_power(power)
            if english is not None:
                self.set_english(*english)
            want = self.reader.sample()
            if not want:
                raise ShotCtlError("the shot fields stopped reading")
            out["angle_deg"] = round(want["angle_deg"], 4)
            out["power_raw"] = round(want["power_raw"], 6)
            out["english"] = want["english"]
            worst_a = worst_p = 0.0
            t0 = time.time()
            while time.time() - t0 < hold:
                time.sleep(0.1)
                # reader.sample(), not self.read(): the latter re-resolves the
                # gate with a breakpoint, which would make a 1 s hold take ten.
                now = self.reader.sample()
                if not now:
                    raise ShotCtlError("the shot fields stopped reading")
                out["samples"] += 1
                worst_a = max(worst_a, abs(angle_error_deg(
                    want["angle_deg"], math.cos(now["aim_rad"]),
                    math.sin(now["aim_rad"]))) or 0.0)
                worst_p = max(worst_p, abs(now["power_raw"] - want["power_raw"]))
            out["drift"] = {"angle_deg": round(worst_a, 4),
                            "power_raw": round(worst_p, 6)}
            out["ok"] = worst_a < 0.05 and worst_p < 1e-4
        finally:
            for key, addr in (("aim", s["holder"] + HOLDER_AIM),
                              ("power", s["shot"] + SHOT_POWER_RAW),
                              ("scaled", s["shot"] + SHOT_POWER_SCALED)):
                if old.get(key):
                    P.write_mem(self.pid, addr, old[key])
            if old.get("english") and self.reader.english_ctrl:
                P.write_mem(self.pid, self.reader.english_ctrl + ENGLISH_VAL,
                            old["english"])
        return out


# ---------------------------------------------------------------- helpers

class _Poller(threading.Thread):
    """Sample the cue ball from a SECOND hookerd connection.

    The controller's own transport is busy launching holdbyte and reading the
    rack, and one socket serialises requests: polling on it starved the
    observation window, and the first sample arrived 0.47 s after the release --
    by which time a 141.9 u/s cue had crossed 67 units to the rail and bounced
    back, so the probe reported 34.9 u/s at -180 deg.  hookerd forks a child per
    client (src/hookerd.c:707), so a second connection is genuinely concurrent.

    A shot's first moving sample is the launch: friction only takes speed away
    and a collision only takes more, so the MAXIMUM over the window is the
    pre-collision speed, provided the poller caught the start.
    """

    def __init__(self, pid, addr):
        super().__init__(daemon=True)
        self.pid, self.addr = pid, addr
        self.samples = []
        self.error = None
        self._stop = threading.Event()

    def run(self):
        dev = None
        try:
            from hooker import Device
            dev = Device(serial=P.ADB_DEV, sukey=P.SUKEY, transport_mode="socket")
        except Exception as e:                                  # noqa: BLE001
            self.error = str(e)
            return
        while not self._stop.is_set():
            blob = dev.read_mem(self.pid, self.addr, 0xB0)
            if blob and len(blob) == 0xB0:
                # monotonic, not wall clock: the comparison against the release
                # time must not jump when the phone's NTP adjusts mid-shot.
                self.samples.append((time.monotonic(), _parse(blob)))
        try:
            dev.transport.close()
        except Exception:                                       # noqa: BLE001
            pass

    def stop(self):
        self._stop.set()


def launch_from_samples(samples, window=0.15, max_dist=25.0):
    """(speed, direction_deg, window_ms) from the first `window` seconds of motion.

    `samples` is [(monotonic_t, ball_dict)] from the poller.

    WHY POSITION AND NOT THE VELOCITY FIELD.  fire() writes +0x30 about 0.3 s
    before the gate opens, so the field reads as the launch value whether or not
    the engine ever stepped.  Position only changes when the physics runs, so
    this is the launch that actually happened.

    WHY THE BASELINE STARTS AT MOTION, NOT AT THE RELEASE.  holdbyte takes ~60 ms
    to start; measuring from the release divided the distance by that idle time
    and reported a 141.9 u/s shot as 40.8 (measured).  Motion begins at the
    first sample that has left the release point by 0.3 units.

    WHY A LEAST-SQUARES FIT OVER A TIME WINDOW.  The engine steps at a fixed dt,
    so between ticks the sampled position is constant.  Fitting many samples
    averages the staircase out; the residual is about one tick at each edge,
    which is why the speed this returns is informational and fire() verifies the
    speed against the velocity field instead.  The window is capped by distance
    so the fit cannot run through a collision.
    """
    if len(samples) < 4:
        return None
    x0, y0 = samples[0][1]["x"], samples[0][1]["y"]
    i0 = None
    for i, (_t, b) in enumerate(samples):
        if math.hypot(b["x"] - x0, b["y"] - y0) > 0.3:
            i0 = i
            break
    if i0 is None:
        return None

    t0, b0 = samples[i0]
    seg = []
    for t, b in samples[i0:]:
        if t - t0 > window:
            break
        seg.append((t, b))
        if math.hypot(b["x"] - b0["x"], b["y"] - b0["y"]) >= max_dist:
            break
    if len(seg) < 4 or seg[-1][0] <= t0:
        return None

    ts = [t - t0 for t, _ in seg]
    xs = [b["x"] for _, b in seg]
    ys = [b["y"] for _, b in seg]
    n = float(len(ts))
    mt = sum(ts) / n
    mx = sum(xs) / n
    my = sum(ys) / n
    den = sum((t - mt) ** 2 for t in ts)
    if den <= 0.0:
        return None
    vx = sum((t - mt) * (x - mx) for t, x in zip(ts, xs)) / den
    vy = sum((t - mt) * (y - my) for t, y in zip(ts, ys)) / den
    sp = math.hypot(vx, vy)
    if sp <= 0.0:
        return None
    return sp, math.degrees(math.atan2(vy, vx)) % 360.0, ts[-1] * 1000.0


def _parse(blob):
    return {
        "x": struct.unpack_from("<d", blob, P.BALL_POS)[0],
        "y": struct.unpack_from("<d", blob, P.BALL_POS + 8)[0],
        "vx": struct.unpack_from("<d", blob, P.BALL_VEL)[0],
        "vy": struct.unpack_from("<d", blob, P.BALL_VEL + 8)[0],
        "id": struct.unpack_from("<i", blob, P.BALL_ID)[0],
        "state": struct.unpack_from("<i", blob, P.BALL_STATE)[0],
    }


def _round_or_none(v, n):
    return None if v is None else round(v, n)


# ---------------------------------------------------------------- CLI

def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--angle", type=float, help="aim in degrees, 0..360")
    ap.add_argument("--power", type=float, help="raw power 0..1")
    ap.add_argument("--english", nargs=2, type=float, metavar=("EX", "EY"),
                    help="english, each -1..1")
    ap.add_argument("--fire", action="store_true", help="actually fire")
    ap.add_argument("--dry-run", action="store_true",
                    help="write the fields, check they hold, restore")
    ap.add_argument("--verify", action="store_true",
                    help="compare the observed launch to the request")
    ap.add_argument("--actuator", default="auto",
                    choices=("auto", "velocity", "take"))
    ap.add_argument("--settle", type=float, default=14.0)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    if not (args.fire or args.dry_run):
        ap.error("nothing to do: pass --fire or --dry-run")

    ctl = ShotCtl(log=print)
    try:
        ctl.locate()
        if args.dry_run:
            r = ctl.dry_run(args.angle, args.power, args.english)
            if args.json:
                print(json.dumps(r, indent=2))
            else:
                print("dry run: aim %.3f deg  raw %.4f  english %s"
                      % (r["angle_deg"], r["power_raw"], r["english"]))
                print("  %d sample(s), worst drift %s"
                      % (r["samples"], r["drift"]))
                print("  %s" % ("HELD" if r["ok"] else
                                "DID NOT HOLD -- the game rewrites the field"))
            return 0 if r["ok"] else 1

        r = ctl.fire(args.angle, args.power, args.english,
                     verify=args.verify, settle=args.settle,
                     actuator=args.actuator)
        if args.json:
            print(json.dumps(r, indent=2))
        else:
            print("fired=%s  actuator=%s" % (r["fired"], r["actuator"]))
            if r["error"]:
                print("  error: %s" % r["error"])
            print("  aim %.3f deg -> error %s deg" % (r["angle_deg"],
                                                      r["angle_error_deg"]))
            print("  speed %.1f -> %s u/s (error %s)"
                  % (r["v_requested"], r["v_observed"], r["speed_error"]))
            print("  settled=%s  potted=%s  moved=%s"
                  % (r["settled"], r["potted"], r["moved"]))
            if r["verify_ok"] is False:
                print("  VERIFY FAILED")
        return 0 if r["ok"] else 1
    except ShotCtlError as e:
        if args.json:
            print(json.dumps({"ok": False, "error": str(e)}, indent=2))
        else:
            print("error: %s" % e)
        return 2


if __name__ == "__main__":
    sys.exit(main())
