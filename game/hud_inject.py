#!/usr/bin/env python3
"""Inject the in-process GLES2 HUD into a running 8 Ball Pool.

Loads the payload with the real linker (dlopen) from the app's own data dir.
hooker.call.Call.load_so is NOT used: it leaves an anonymous RWX page behind and
AppDome kills the process about 12 s later (measured). A dlopen'd library maps
r--/r-x/rw like any normal .so and survives.

The ball array is per match, so it is captured with the existing rdwatch
hardware breakpoint on the physics ball-fetch. If that fails (nothing moving),
the payload's own scan takes over and the HUD comes up cue-only until it finds
the rack.

    python3 game/hud_inject.py
    python3 game/hud_inject.py --no-capture
"""
import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import predict_shot as P  # noqa: E402
from hooker import Call, Device  # noqa: E402

PKG = "com.miniclip.eightballpool"
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SO_LOCAL = os.path.join(HERE, "bin", "hud_arm64.so")
CACHE = "/tmp/shot_state_cache.json"
AFFINE = (799.808, 3.86762, 413.066, 3.90276)
REMOTE_DIR = "/data/data/%s" % PKG
REMOTE_SO = REMOTE_DIR + "/libhud.so"


def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout.strip()


def cached_gm(pid, base):
    try:
        with open(CACHE) as f:
            v = json.load(f).get("%d:%x" % (pid, base))
        return int(v, 16) if v else 0
    except (OSError, ValueError):
        return 0


def push_lib(serial, remote=REMOTE_SO):
    adb = ["adb"] + (["-s", serial] if serial else [])
    subprocess.run(adb + ["push", SO_LOCAL, "/data/local/tmp/libhud.so"],
                   check=True, capture_output=True)
    uid = sh("adb %s shell su -c 'stat -c %%u:%%g %s'" % (
        ("-s " + serial) if serial else "", REMOTE_DIR))
    # REPLACE BY RENAME, NEVER IN PLACE.  `cp` truncates the target inode, and
    # this file is already mapped executable by the running game: the kernel
    # faults the truncated tail and the app dies in the old copy's pages.
    # Measured twice on 2026-11-07 -- SEGV_ACCERR executing libhud+0x11200, and
    # a jump to pc=0x16020 from hud_snapshot_read -- both immediately after a
    # re-inject.  The same 0x16xxx fault family appears in tombstones from
    # 2026-10-31 and 2026-11-06, so this predates the code that was being
    # blamed for it.  Writing a fresh inode and renaming it over the name
    # leaves the mapped copy untouched.
    tmp = remote + ".new"
    cmd = ("cp /data/local/tmp/libhud.so %s && chmod 644 %s && mv -f %s %s"
           % (tmp, tmp, tmp, remote))
    if uid and ":" in uid:
        cmd += " && chown %s %s" % (uid, remote)
    subprocess.run(adb + ["shell", "su -c '%s'" % cmd], check=True, capture_output=True)
    print("pushed %s" % remote)


def build_tag():
    """A short, stable name for the payload currently in bin/.

    dlopen() caches by the path STRING, so re-injecting the same path returns
    the handle of the copy already mapped and calls hud_boot in the OLD build --
    a rebuild would appear to do nothing, and every "verified" run after a
    rebuild would have been testing the previous binary.  Naming the file after
    its own bytes makes a changed build load fresh and an unchanged one reuse
    the mapping it already has.
    """
    h = hashlib.sha256()
    with open(SO_LOCAL, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()[:8]


def capture_array(pid, base, secs):
    """x8 of the ball fetch: the ball-pointer array. 0 when nothing moved."""
    try:
        step, fetch = P.find_step_and_fetch(pid, base)
    except Exception as exc:  # noqa: BLE001
        print("capture: cannot find the step/fetch: %s" % exc)
        return 0
    tid, hits = P.pick_physics_tid(pid, base, step)
    if tid is None:
        print("capture: no physics thread (%d hits)" % hits)
        return 0
    P.PHYS_TID = tid
    print("capture: tid=%d fetch=%#x -- take a shot now (%ds)" % (tid, fetch, secs))
    out = P.capture_array(pid, fetch, secs, True)
    array, _dt, traps = P.parse_probe(out)
    print("capture: traps=%d array=%s" % (traps, hex(array) if array else "none"))
    return array or 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pid", type=int)
    ap.add_argument("--serial")
    ap.add_argument("--transport", choices=("adb", "socket", "auto"), default="adb",
                    help="device I/O transport. adb (the default here) pushes "
                         "pt_call and runs it once; the hookerd daemon is faster "
                         "but its execute path failing leaves the thread traced, "
                         "and the app exits -- measured 2026-10-27, pid 27108")
    ap.add_argument("--no-capture", action="store_true",
                    help="skip the rdwatch capture; the payload scans for the rack")
    ap.add_argument("--array", type=lambda s: int(s, 16), default=0)
    ap.add_argument("--gm", type=lambda s: int(s, 16), default=0)
    ap.add_argument("--k", type=float, default=0.0)
    ap.add_argument("--wait", type=int, default=20, help="capture window seconds")
    ap.add_argument("--flags", type=lambda s: int(s, 0), default=0,
                    help="bit0 = allow engine GOT fallback, bit1 = GL self-test, "
                         "bit2 = run the fork probe at boot")
    ap.add_argument("--remote", default=REMOTE_SO,
                    help="remote .so path; a second name loads a second copy "
                         "into a process that already has the first")
    ap.add_argument("--hunt", metavar="LO,HI",
                    help="value scan the heap for a number in [LO,HI] instead of "
                         "booting; the payload logs every hit to hud.log")
    ap.add_argument("--hunt-mode", type=int, default=0,
                    help="0 = double, 1 = float, 2 = int32")
    ap.add_argument("--hunt-max", type=int, default=256)
    ap.add_argument("--group", choices=("auto", "solids", "stripes", "all"),
                    default="auto",
                    help="whose balls the ghost line may target; auto = infer "
                         "from the table (fewer balls left), all = open table")
    ap.add_argument("--mode", choices=("off", "solver", "path", "verdict",
                                       "both", "all"), default="solver",
                    help="what the overlay draws: solver=ghost line only, "
                         "path=engine trajectory for your aim, verdict=engine "
                         "verdict on the solver shots, both=path+verdict, "
                         "all=solver+path+verdict, off=rings only")
    ap.add_argument("--step", type=lambda s: int(s, 0), default=0,
                    help="absolute step(table,ctx,int) address; auto-discovered "
                         "when the mode needs it and omitted")
    args = ap.parse_args()

    if not os.path.exists(SO_LOCAL):
        print("missing %s -- run: make hud_arm64.so" % SO_LOCAL)
        return 1

    dev = Device(serial=args.serial, transport_mode=args.transport)
    pid = args.pid or int(dev.pid_of(PKG))
    base = P.engine_base(pid)
    print("pid=%d engine=%#x" % (pid, base))

    gm = args.gm or cached_gm(pid, base)
    array = args.array
    if not args.no_capture and not array:
        array = capture_array(pid, base, args.wait)

    k_base = args.k
    if not k_base:
        blob = P.read_mem(pid, base + 0x4389170, 8)
        if blob:
            k_base = struct.unpack("<d", blob)[0]
    if not (100.0 < k_base < 5000.0):
        k_base = 666.0
    print("gm=%s array=%s k=%.1f group=%s" % (hex(gm) if gm else "scan",
                                              hex(array) if array else "scan",
                                              k_base, args.group))

    # Load each distinct build under its own name.  dlopen caches by path, so a
    # fixed name silently re-boots the previously mapped copy after a rebuild.
    if args.remote == REMOTE_SO:
        remote = "%s-%s.so" % (os.path.join(REMOTE_DIR, "libhud"), build_tag())
    else:
        remote = args.remote
    print("remote=%s" % remote)
    push_lib(args.serial, remote)

    c = Call(dev, pid=pid, allow_main=True)
    c.gadget_in(region=(base, base + 0x42F2000))
    dlopen = c._symbol_in("libdl.so", "dlopen")
    dlsym = c._symbol_in("libdl.so", "dlsym")
    mprotect = c._symbol_in("libc.so", "mprotect")
    if not (dlopen and dlsym and mprotect):
        print("could not resolve dlopen/dlsym/mprotect")
        return 1

    GROUPS = {"auto": 0, "solids": 1, "stripes": 2, "all": 3}
    MODES = {"off": 0, "solver": 1, "path": 2, "verdict": 4, "both": 6, "all": 7}
    mode = MODES[args.mode]
    step = args.step or 0
    if not step:
        # Always discover step so a runtime switch to path/verdict works even
        # when the HUD was injected in plain solver mode.
        try:
            step, _fetch = P.find_step_and_fetch(pid, base)
            print("step=%#x (auto-discovered)" % step)
        except Exception as exc:
            print("warn: cannot find step: %s -- engine modes will not simulate" % exc)
    cfg = struct.pack("<IIQQQd4dIIQII", 0x48554443, 2, base, gm, array, k_base,
                      *AFFINE, args.flags, GROUPS[args.group], step, mode, 0)
    page = c._map_rwx(0x1000)
    if not page:
        print("could not map a scratch page in the target")
        return 1
    dev.write_mem(pid, page, remote.encode() + b"\x00")
    dev.write_mem(pid, page + 0x800, cfg)
    c.call(mprotect, [page, 0x1000, 3])          # RW, no X: nothing to scan for
    handle = c.call(dlopen, [page, 2])           # RTLD_NOW
    if not handle:
        print("dlopen failed")
        return 1
    print("dlopen -> %#x" % handle)

    dev.write_mem(pid, page + 0x400, b"hud_boot\x00")
    boot = c.call(dlsym, [handle, page + 0x400])
    if not boot:
        print("dlsym(hud_boot) failed")
        return 1
    print("hud_boot @ %#x" % boot)
    print("hud_boot -> %s" % c.call(boot, [page + 0x800], allow_main=True))

    if args.hunt:
        lo, hi = [float(x) for x in args.hunt.split(",")]
        dev.write_mem(pid, page + 0x400, b"hud_hunt\x00")
        fn = c.call(dlsym, [handle, page + 0x400])
        if not fn:
            print("dlsym(hud_hunt) failed")
            return 1
        dev.write_mem(pid, page + 0x900,
                      struct.pack("<IIddII", 0x48554E54, args.hunt_mode, lo, hi,
                                  args.hunt_max, 0))
        print("hunt %s..%s mode=%d -> %s" % (lo, hi, args.hunt_mode,
                                             c.call(fn, [page + 0x900])))
    time.sleep(1.5)
    print("log: adb shell su -c 'cat %s/hud.log'" % REMOTE_DIR)
    return 0


if __name__ == "__main__":
    sys.exit(main())
