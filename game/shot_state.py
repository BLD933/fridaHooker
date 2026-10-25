"""The game's OWN aim and power -- the stick as the engine sees it.

READ-ONLY.  No writes, no breakpoints, no tracers: only /proc reads through
hookerd.  The game cannot tell this module exists.

THE CHAIN, every link measured live (probes/live_shot_read.py,
probes/compare_controllers.py):

    GameManager  + 0x400 -> Table        the object the physics step gets in x0
    GameManager  + 0x4d0 -> VisualCue    the shot object (setAimAngle:/setPower:)
    VisualCue    + 0x3b8 -> aim holder   holder + 0x00 is the Table backref
                                         holder + 0x28 is the aim, in radians
    VisualCue    + 0x3c0 -> power, 0..1  setPower: clamps to [0,1]; the scaled
                                         copy at +0x428 is raw * [+0x488]

The aim at holder + 0x28 is radians, +y up, counter-clockwise -- the same
convention as game.aim_solver's degrees, so the conversion is degrees() and a
mod 360.  It was verified by pointing the stick at the table centre: with the
cue ball at (17.494, 33.937) the aim read 4.236392653589793 rad = 242.7274 deg,
which is exactly the direction of (0,0).

WHY THE PHYSICS STEP'S x0 IS NOT THE CONTROLLER: the step's x0 is the Table,
and Table+0x4d0 is not a shot object.  The object that implements
simulateShot:time: and owns the VisualCue is the GameManager, reached from the
Table at +0x2e0 (or from its own +0x400 backref).  Older probes assumed the
step's x0 was the controller and read garbage through it.

POWER SCALE.  The engine's raw power is a normalised pull.  The solver's power
numbers (see game/aim_solver.py) are its own HUD scale, so raw is mapped to
100..1000 linearly here.  That mapping is the one remaining guess; it will be
calibrated against real shots (launch velocity vs raw) rather than assumed.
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

import predict_shot as P  # noqa: E402

# Class descriptors, as offsets from the engine base (Ghidra - 0x100000).
# Named from the live descriptors' +0x10 string pointers.
GM_CLASS_OFF = 0x47375C0        # GameManager
TABLE_CLASS_OFF = 0x4CC5AF8     # Table
CUE_CLASS_OFF = 0x4E66670       # VisualCue

# The object graph and fields, from the live game (see the module docstring).
GM_TABLE = 0x400
GM_SHOT = 0x4D0
SHOT_AIM_HOLDER = 0x3B8
SHOT_POWER_RAW = 0x3C0
SHOT_POWER_SCALED = 0x428
SHOT_POWER_SCALE = 0x488
HOLDER_BACKREF = 0x00
HOLDER_AIM = 0x28

PULL_EPS = 0.02                 # raw power above this means "the stick is back"
HUD_POWER_MIN = 100.0
HUD_POWER_MAX = 1000.0

_CACHE_FILE = "/tmp/shot_state_cache.json"
_BAD_LIMIT = 20                 # ~5 s at 4 Hz before a relocation is attempted


def log(msg):
    print(msg, flush=True)


def _u64(blob, off):
    return struct.unpack_from("<Q", blob, off)[0]


def _f64(blob, off):
    return struct.unpack_from("<d", blob, off)[0]


def _ptr(w):
    """A plausible user-space, 8-aligned pointer."""
    return 0x100000000 <= w < 0x1000000000000 and (w & 7) == 0


def power_to_hud(raw):
    """Engine raw power (0..1) -> the solver/HUD scale (100..1000)."""
    raw = max(0.0, min(1.0, float(raw)))
    return HUD_POWER_MIN + (HUD_POWER_MAX - HUD_POWER_MIN) * raw


def aim_to_deg(aim_rad):
    """Radians, CCW, +y up -> degrees in [0, 360), the solver's convention."""
    return math.degrees(aim_rad) % 360.0


def _cache_read(pid, base):
    try:
        d = json.load(open(_CACHE_FILE))
    except (OSError, ValueError):
        return None
    v = d.get("%d:%x" % (pid, base))
    return int(v, 16) if v else None


def _cache_write(pid, base, gm):
    try:
        d = json.load(open(_CACHE_FILE))
    except (OSError, ValueError):
        d = {}
    d["%d:%x" % (pid, base)] = "%x" % gm
    try:
        with open(_CACHE_FILE, "w") as f:
            json.dump(d, f)
    except OSError:
        pass


def _derives_from(pid, cls, want, limit=8):
    """Is `cls`, or one of its parents, the class descriptor `want`?"""
    seen = set()
    while cls and _ptr(cls) and cls not in seen and len(seen) < limit:
        if cls == want:
            return True
        seen.add(cls)
        blob = P.read_mem(pid, cls + 0x08, 8)       # parent descriptor
        cls = _u64(blob, 0) if blob else 0
    return False


def _malloc_regions(pid):
    """Writable non-file mappings where malloc'd objects live.

    The engine's main arenas carry "libc_malloc" in the maps pathname; that is
    the same filter that made the live-game scan find exactly one valid
    GameManager and one stale shape at the end of the heap.
    """
    out = []
    for line in P.sh("cat /proc/%d/maps" % pid).splitlines():
        p = line.split()
        if len(p) < 6 or "rw" not in p[1] or "libc_malloc" not in p[5]:
            continue
        lo, hi = (int(x, 16) for x in p[0].split("-"))
        out.append((lo, hi))
    return out


class ShotStateReader:
    """Locate the GameManager once, then sample aim/power in three reads.

    Discovery order:
      1. the cache entry for THIS pid and engine base, validated cheaply;
      2. a scan of the malloc arenas for the GameManager class pointer, with
         every candidate validated against its Table and VisualCue.
    The scan measured ~22 s over ~800 MB on the live game, so it runs on a
    background thread; sample() returns None until the reader is ready.
    """

    def __init__(self, pid, base=None):
        self.pid = pid
        self.base = base or P.engine_base(pid)
        self.gm = None
        self.table = None
        self.shot = None
        self.holder = None
        self.ready = False
        self.last_error = None
        self._started = False
        self._locating = False
        self._bad = 0
        self._lock = threading.Lock()

    # ------------------------------------------------------------- discovery

    def start(self):
        if self._started:
            return
        self._started = True
        threading.Thread(target=self._locate_worker, daemon=True).start()

    def _locate_worker(self):
        while not self.ready:
            v = self.locate()
            if v:
                return
            time.sleep(10.0)

    def locate(self):
        cached = _cache_read(self.pid, self.base)
        if cached:
            # A dropped read must not cost a 10-20 s heap scan: retry the
            # cached address before concluding it is stale.
            for attempt in range(3):
                v = self._validate(cached)
                if v:
                    self._install(v)
                    return v
                if attempt < 2:
                    time.sleep(0.2)
        v = self._scan()
        if v:
            _cache_write(self.pid, self.base, v["gm"])
            self._install(v)
        return v

    def _install(self, v):
        with self._lock:
            self.gm = v["gm"]
            self.table = v["table"]
            self.shot = v["shot"]
            self.holder = v.get("holder")
            self.ready = True
            self.last_error = None
            self._bad = 0

    def _validate(self, gm):
        pid = self.pid
        gm_cls = P.read_mem(pid, gm, 8)
        if not gm_cls or not _derives_from(pid, _u64(gm_cls, 0),
                                           self.base + GM_CLASS_OFF):
            return None
        table_blob = P.read_mem(pid, gm + GM_TABLE, 8)
        table = _u64(table_blob, 0) if table_blob else 0
        if not _ptr(table) or not _derives_from(
                pid, self._class_of(table), self.base + TABLE_CLASS_OFF):
            return None
        shot_blob = P.read_mem(pid, gm + GM_SHOT, 8)
        shot = _u64(shot_blob, 0) if shot_blob else 0
        if not _ptr(shot) or not _derives_from(
                pid, self._class_of(shot), self.base + CUE_CLASS_OFF):
            return None
        holder_blob = P.read_mem(pid, shot + SHOT_AIM_HOLDER, 8)
        holder = _u64(holder_blob, 0) if holder_blob else 0
        return {"gm": gm, "table": table, "shot": shot,
                "holder": holder if _ptr(holder) else None}

    def _class_of(self, obj):
        blob = P.read_mem(self.pid, obj, 8)
        return _u64(blob, 0) if blob else 0

    def _scan(self):
        """Find the GameManager by its class pointer in the malloc arenas."""
        dev = P._dev()
        if dev is None:
            self.last_error = "no hookerd transport for a heap scan"
            return None
        regions = _malloc_regions(self.pid)
        if not regions:
            self.last_error = "no malloc regions in /proc/%d/maps" % self.pid
            return None
        pat = struct.pack("<Q", self.base + GM_CLASS_OFF)
        total = sum(hi - lo for lo, hi in regions)
        log("shot_state: scanning %.0f MB for the GameManager class..."
            % (total / 1e6))
        t0 = time.time()
        seen = 0
        for lo, hi in regions:
            for addr in dev.mem_scan(self.pid, pattern=pat, lo=lo, hi=hi,
                                     max_hits=64):
                seen += 1
                v = self._validate(addr)
                if v:
                    log("shot_state: GameManager %#x (%.1f s, %d candidate(s))"
                        % (addr, time.time() - t0, seen))
                    return v
        self.last_error = ("no GameManager among %d class-pointer candidate(s) "
                           "in %.0f MB" % (seen, total / 1e6))
        log("shot_state: " + self.last_error)
        return None

    def _kick_relocate(self):
        """The live object stopped matching: re-run discovery in the background."""
        with self._lock:
            if self._locating:
                return
            self._locating = True
            self.ready = False
        log("shot_state: live object stopped matching -- relocating")

        def worker():
            try:
                v = self._scan()
                if v:
                    _cache_write(self.pid, self.base, v["gm"])
                    self._install(v)
            finally:
                with self._lock:
                    self._locating = False

        threading.Thread(target=worker, daemon=True).start()

    # --------------------------------------------------------------- sampling

    def sample(self):
        """One live sample, or None if the shot object is not readable now.

        Three reads: the GameManager's Table/shot pointers, the VisualCue's
        aim-holder/power/scale fields, and the holder's backref/aim.  Measured
        at 4.1 ms per sample on the live game, so 20 Hz is comfortable.
        """
        with self._lock:
            if not self.ready:
                return None
            gm, table, shot = self.gm, self.table, self.shot

        pid = self.pid
        n = GM_SHOT - GM_TABLE + 8
        gm_blob = P.read_mem(pid, gm + GM_TABLE, n)
        if not gm_blob or len(gm_blob) != n:
            return self._fail("GameManager read failed")
        if _u64(gm_blob, 0) != table or _u64(gm_blob, GM_SHOT - GM_TABLE) != shot:
            return self._fail("Table/VisualCue pointers changed")

        n = SHOT_POWER_SCALE - SHOT_AIM_HOLDER + 8
        shot_blob = P.read_mem(pid, shot + SHOT_AIM_HOLDER, n)
        if not shot_blob or len(shot_blob) != n:
            return self._fail("VisualCue read failed")
        holder = _u64(shot_blob, 0)
        raw = _f64(shot_blob, SHOT_POWER_RAW - SHOT_AIM_HOLDER)
        scale = _f64(shot_blob, SHOT_POWER_SCALE - SHOT_AIM_HOLDER)
        if not _ptr(holder):
            return self._fail("aim holder is not a pointer")
        if not (math.isfinite(raw) and -0.05 <= raw <= 1.05):
            return self._fail("raw power out of range: %r" % raw)

        holder_blob = P.read_mem(pid, holder, HOLDER_AIM + 8)
        if not holder_blob or len(holder_blob) != HOLDER_AIM + 8:
            return self._fail("aim holder read failed")
        backref = _u64(holder_blob, HOLDER_BACKREF)
        aim = _f64(holder_blob, HOLDER_AIM)
        if backref != table:
            return self._fail("aim holder no longer belongs to this Table")
        if not (math.isfinite(aim) and abs(aim) < 1e4):
            return self._fail("aim out of range: %r" % aim)

        with self._lock:
            self.holder = holder
            self._bad = 0
            self.last_error = None
        return {
            "angle_deg": aim_to_deg(aim),
            "aim_rad": aim,
            "power_raw": raw,
            "power_scaled": raw * scale if math.isfinite(scale) else None,
            "power_hud": power_to_hud(raw),
            "power_percent": raw * 100.0,
            "pulling": raw > PULL_EPS,
            "gm": gm,
            "table": table,
            "shot": shot,
            "holder": holder,
            "ts": time.time(),
        }

    def _fail(self, msg):
        with self._lock:
            self.last_error = msg
            self._bad += 1
            bad = self._bad
        if bad >= _BAD_LIMIT:
            self._kick_relocate()
        return None


def read_once(pid=None):
    """Locate and sample once -- for a probe or a CLI check."""
    pid = pid or int(P.sh("pidof %s" % P.PKG).split()[0])
    r = ShotStateReader(pid)
    v = r.locate()
    if not v:
        return None
    return r.sample()


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--secs", type=float, default=0.0,
                    help="keep sampling for this long (default: one sample)")
    args = ap.parse_args()
    pid = int(P.sh("pidof %s" % P.PKG).split()[0])
    reader = ShotStateReader(pid)
    if not reader.locate():
        print("shot object not found -- is the game on a table?")
        return 1
    first = reader.sample()
    if not first:
        print("located the GameManager but the shot fields did not read")
        return 1
    last = first
    t0 = time.time()
    n = 1
    while args.secs and time.time() - t0 < args.secs:
        time.sleep(0.05)
        s = reader.sample()
        if s:
            last = s
            n += 1
    print("%d sample(s); first: aim %.4f deg  raw %.4f  hud %.0f  pulling %s"
          % (n, first["angle_deg"], first["power_raw"], first["power_hud"],
             first["pulling"]))
    print("last:  aim %.4f deg  raw %.4f  hud %.0f  pulling %s"
          % (last["angle_deg"], last["power_raw"], last["power_hud"],
             last["pulling"]))
    print("gm %#x  table %#x  shot %#x  holder %#x"
          % (first["gm"], first["table"], first["shot"], first["holder"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
