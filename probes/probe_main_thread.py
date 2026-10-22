"""Which thread dispatches `setAimAngle:`?  Count, do not stop.

    python3 probe_main_thread.py

WHY THIS EXISTS.  The ten `setAimAngle:` / `setPower:` / `setEnglish:` dispatch sites
are silent on the physics thread and on the game's other thirteen threads.  The
remaining candidate is the MAIN thread -- and the main thread has a ~3.5 s watchdog
that kills the game if it is stopped, so it has to be handled differently.

`TIDSCAN` COUNTS; IT DOES NOT STOP.  It arms a counting perf event on the thread and
reads the count later, so the thread runs at full speed and the main thread is never
frozen.  That is the only safe way to test the main thread.

THE SWIPE IS TIMED to the scan, so the gesture happens while the counter is open.

The main thread is included deliberately, and it is the ONLY thread this scans: the
physics thread is already known not to run these dispatches, and scanning the other
295 threads would arm 295 comparators for no reason.

READ-ONLY.
"""
import os
import re
import sys
import threading
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)

import predict_shot as P                       # noqa: E402

PKG = "com.miniclip.eightballpool"

# Every dispatch of the three shot inputs, as engine offsets.
SITES = {
    "setAimAngle:": [0x30721A4, 0x30721BC, 0x3095A1C, 0x3095A30],
    "setPower:":    [0x30721E0, 0x30721F8, 0x308A330, 0x308A344],
    "setEnglish:":  [0x30722B8, 0x30722D0],
}


def log(m):
    print(m, flush=True)


def main():
    pid = int(P.sh(f"pidof {PKG}").split()[0])
    base = P.engine_base(pid)
    log(f"pid={pid}  base={base:#x}   the main thread is tid {pid}")

    # The game's threads, and which is which.
    out = P.root(f"for t in /proc/{pid}/task/*; do "
                 f"  n=$(cat $t/comm 2>/dev/null); "
                 f"  case \"$n\" in p.eightballpool|MCRenderer) echo $(basename $t) $n;; esac; "
                 f"done; echo DONE")
    rows = []
    for line in out.splitlines():
        p = line.split()
        if len(p) == 2 and p[0].isdigit():
            rows.append((p[0], p[1]))
    main_tid = str(pid)
    others = [t for t, n in rows if t != main_tid]
    log(f"  the main thread: {main_tid}")
    log(f"  the other {len(others)} game threads: {others}")

    results = {}

    def scan(name, off):
        site = base + off
        o = P.sh(f"/data/local/tmp/tidscan {site:x} 8 {main_tid} "
                 f"{' '.join(others)} 2>&1", timeout=60)
        counts = [(int(t), int(h)) for t, h in
                  re.findall(r"^TID (\d+) HITS (\d+)$", o, re.M)]
        results[name] = counts
        return counts

    for name, offs in SITES.items():
        for off in offs:
            log(f"\n=== {name} at engine {off:#x} ===")
            res = {}

            def run():
                res["r"] = scan(name, off)

            th = threading.Thread(target=run)
            th.start()
            time.sleep(1.5)
            P.sh("input swipe 95 260 95 480 900")
            th.join(timeout=60)
            counts = res.get("r") or []
            for t, h in counts:
                if h:
                    tag = "  <<< THE MAIN THREAD" if t == main_tid else ""
                    log(f"  TID {t}  HITS {h}{tag}")
            if not any(h for _, h in counts):
                log("  no hits at all")


if __name__ == "__main__":
    main()
