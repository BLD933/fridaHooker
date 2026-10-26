#!/usr/bin/env python3
"""Watch the HUD log for verdict sims; replay each through the host verifier."""
import json, math, re, subprocess, sys, time

PKG = "com.miniclip.eightballpool"

def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout

def pull_log():
    return sh("adb shell su -c 'tail -c 300000 /data/data/%s/hud.log'" % PKG)

START = re.compile(
    r"sim: start kind=verdict cand=(\d+) target=(-?\d+) raw=([0-9.]+) ticks=\d+ "
    r"rack=([0-9a-f]+) ex=(-?[0-9.]+) ey=(-?[0-9.]+) "
    r"dir=(-?[0-9.]+),(-?[0-9.]+) cue=(-?[0-9.]+),(-?[0-9.]+) k=([0-9.]+)")
RESULT = re.compile(
    r"verdict: cand=(\d+) target=(-?\d+) pocket=(-?\d+) engine=(\w+) potted=([0-9a-f]+)")

def verdicts(text):
    """[(rack, cand, target, engine, potted)] from result lines."""
    out = []
    for m in RESULT.finditer(text):
        cand, target, pocket, eng, potted = m.groups()
        out.append((cand, target, pocket, eng, potted))
    return out

def starts(text):
    out = []
    for m in START.finditer(text):
        cand, target, raw, rack, ex, ey, ux, uy, cx, cy, k = m.groups()
        out.append(dict(cand=int(cand), target=int(target), raw=float(raw),
                        rack=rack, ex=float(ex), ey=float(ey),
                        ux=float(ux), uy=float(uy), k=float(k)))
    return out

seen = set()
for round_no in range(3):
    text = pull_log()
    st = starts(text)
    res = verdicts(text)
    # newest results first; find its start by (cand, target, rack-order)
    if not res or not st:
        print("round %d: no verdicts yet" % round_no); time.sleep(8); continue
    # take the last result and the last start (they pair up in order)
    s = st[-1]; r = res[-1]
    key = (s["rack"], s["cand"], s["target"], r[3])
    if key in seen:
        print("round %d: no new verdict (%s)" % (round_no, r[3])); time.sleep(8); continue
    seen.add(key)
    v = s["k"] * (1.0 - math.sqrt(max(0.0, 1.0 - s["raw"])))
    vx, vy = v * s["ux"], v * s["uy"]
    scalar = 0.3793103530489165 * v / 3.80048
    spin = [s["uy"] * s["ey"] * scalar, -s["ux"] * s["ey"] * scalar, s["ex"] * scalar]
    req = {"vx": round(vx, 3), "vy": round(vy, 3),
           "spin": [round(spin[0], 4), round(spin[1], 4), round(spin[2], 4)]}
    print("round %d: HUD rack=%s cand=%d target=%d -> engine=%s potted=%s" %
          (round_no, s["rack"], s["cand"], s["target"], r[3], r[4]))
    print("  replay vx=%.2f vy=%.2f spin=%s" % (vx, vy, req["spin"]))
    out = sh("cd /home/bld/fridaHooker && timeout 60 python3 game/engine_verifier.py "
             "--request '%s'" % json.dumps(req))
    tail = "\n".join(out.strip().split("\n")[-8:])
    print("  HOST: %s" % tail)
    time.sleep(5)
