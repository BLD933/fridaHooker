"""simpleperf wired in, with the record format READ rather than assumed.

`report-sample` emits one YAML-ish record per sample:

    sample:
      event_type: cpu-cycles
      thread_id: 19316
      thread_name: MCRenderer
      vaddr_in_file: 3cba3f8
      file: /data/data/com.miniclip.eightballpool/.../VHx1KJMjQ60...
      symbol: <none>

THREE FACTS THAT COST THE MOST TIME, all of them mine, none of them about the game:

  1. `vaddr_in_file` is a FILE OFFSET, not an address. `91f8c` is libc+0x91f8c and
     `3cba3f8` is the engine at +0x3cba3f8 -- which is the hot window measured earlier.
     Bucketing offsets against /proc/pid/maps is meaningless: they mostly fall below the
     first mapping and got reported as "unmapped", while the handful that landed inside
     the dalvik range were reported as if they were real samples there.

  2. There is no `0x` prefix. Two parsers requiring one reported ZERO samples against a
     302797-line dump -- indistinguishable from a target doing no work.

  3. `file:` is the DSO path, and for the engine it is the DELETED unpacked image, which
     simpleperf cannot read symbols from (its warning says so at the top of the dump).
     So the offset has to be added to the module base found in /proc/pid/maps -- and a
     shared object's module base is (mapping_lo - mapping_file_offset), which is the
     arithmetic that cost an hour earlier today.

So: map `file:` to its module base from the maps, add the offset, and get an ADDRESS.
Then bucket addresses against mappings, which is a question with a correct answer.
"""
import collections
import os
import re
import time

SIMPLEPERF = "/system/bin/simpleperf"
REMOTE_OUT = "/data/local/tmp/hooker_sp"


class ProfileError(RuntimeError):
    """simpleperf did not produce a usable profile. Never returns an empty profile instead.

    An empty sample list is indistinguishable from a target that did no work, which is the
    failure this package exists to prevent -- and two parsers here reported exactly that
    against a perfectly good 43362-sample dump.
    """


def record(device, pid, secs: int = 8, tid=None, callgraph: bool = True) -> str:
    """Record a profile. Returns the remote perf.data path.

    `tid` is recorded in the filename and reported back; it does NOT restrict the sample
    set, because `-p` attaches to the whole process. The dump carries a thread_id per
    sample and profile() reports the breakdown.

    perf_event_paranoid is read first. It is -1 on this device already, and reading it is
    what separates "sampling was permitted" from "sampling produced nothing for a reason
    nobody looked at".
    """
    par = device.sh("cat /proc/sys/kernel/perf_event_paranoid", timeout=30).strip()
    if par not in ("-1", "0"):
        device.sh("echo 0 > /proc/sys/kernel/perf_event_paranoid", timeout=30)
    device.sh(f"rm -rf {REMOTE_OUT}; mkdir -p {REMOTE_OUT}", timeout=60)
    g = "-g " if callgraph else ""
    t = f"_{tid}" if tid else ""
    path = f"{REMOTE_OUT}/p{t}_{int(time.time())}.data"
    r = device.sh(f"{SIMPLEPERF} record -p {pid} {g}--duration {secs} -o {path} 2>&1",
                  timeout=secs * 6 + 120)
    if "Samples recorded:" not in r:
        raise ProfileError(
            f"simpleperf recorded nothing for pid {pid}:\n{r.strip()[:600]}\n"
            f"perf_event_paranoid={par}")
    return path


def _records(device, path, timeout=300):
    """(offset, file, thread_id, thread_name, symbol) per sample.

    A missing `file:` means kernel space, and is kept as such rather than dropped -- the
    kernel is 20% of this profile and pretending otherwise would misreport where the time
    went.
    """
    raw = device.sh(f"{SIMPLEPERF} report-sample -i {path} 2>&1", timeout=timeout)
    lines = raw.splitlines()
    recs, cur = [], {}
    for line in lines:
        s = line.strip()
        if s == "sample:":
            if cur:
                recs.append(cur)
            cur = {}
            continue
        if ":" not in s or not cur and s.endswith(":"):
            continue
        k, _, v = s.partition(":")
        v = v.strip()
        if k in ("vaddr_in_file", "thread_id", "file", "thread_name", "symbol"):
            cur[k] = v
    if cur:
        recs.append(cur)
    return recs


def module_bases(device, pid):
    """{dso path: module base} from /proc/<pid>/maps.

    THE ARITHMETIC. A shared object's segments each carry a FILE OFFSET, so for the r-xp
    segment   module_base = mapping_lo - file_offset.   Using mapping_lo alone puts every
    symbol off by that offset -- for libc here, 0x48000, or 294KB into unrelated code,
    which reads as zero hits on a hot thread and looks exactly like a quiet function.

    The path is fields 5 onward rejoined, NOT the last field: a dalvik mapping's pathname
    is `[anon:dalvik-main space (region space)]`, and taking the last whitespace token
    names it `space)]`.
    """
    bases = {}
    for line in device.sh(f"cat /proc/{pid}/maps").splitlines():
        p = line.split()
        if len(p) < 5 or "-" not in p[0]:
            continue
        a, _, b = p[0].partition("-")
        try:
            lo, hi, foff = int(a, 16), int(b, 16), int(p[2], 16)
        except ValueError:
            continue
        if hi <= lo:
            continue
        name = " ".join(p[5:]) if len(p) > 5 else ""
        if not name or name.startswith("["):
            continue                      # anonymous: no file, no module base
        cur = bases.get(name)
        # the lowest mapping of a file defines its base; segments above it have offsets
        cand = lo - foff
        if cur is None or cand < cur:
            bases[name] = cand
    return bases


def profile(device, pid, secs: int = 8, tid=None) -> dict:
    """Sample the process; return where it executed, as ADDRESSES.

    {"total": n, "kernel": n, "mappings": [...], "hot_pcs": [...], "per_tid": {...},
     "unattributed": n}

    `unattributed` is a user-space sample whose DSO has no mapping we could find a base
    for. It is reported rather than dropped: a profile that quietly discards the samples
    it cannot explain is the shape of every wrong conclusion in this project.
    """
    path = record(device, pid, secs=secs, tid=tid)
    recs = _records(device, path)
    if not recs:
        raise ProfileError(
            f"report-sample on {path} produced no sample records at all. Print its raw "
            f"head -- do not assume the grammar.")

    bases = module_bases(device, pid)
    rows = _mappings(device, pid)

    def which(a):
        for lo, hi, perms, name in rows:
            if lo <= a < hi:
                return lo, hi, perms, name
        return None

    per, hot, tids = collections.Counter(), collections.Counter(), collections.Counter()
    kernel = unattributed = 0
    for r in recs:
        tid_v = r.get("thread_id")
        if tid_v and tid_v.isdigit():
            tids[int(tid_v)] += 1
        f = r.get("file", "")
        off_s = r.get("vaddr_in_file", "")
        if not off_s or not re.fullmatch(r"[0-9a-fA-F]{1,16}", off_s):
            unattributed += 1
            continue
        off = int(off_s, 16)
        if f.startswith("[kernel"):
            kernel += 1
            continue
        base = bases.get(f)
        if base is None:
            unattributed += 1
            continue
        addr = base + off
        w = which(addr)
        if w is None:
            unattributed += 1
            continue
        per[w] += 1
        hot[addr] += 1

    return {
        "path": path,
        "total": len(recs),
        "kernel": kernel,
        "unattributed": unattributed,
        "mappings": [
            {"lo": lo, "hi": hi, "perms": perms, "name": name, "samples": n,
             "mbytes": (hi - lo) // 1024 // 1024}
            for (lo, hi, perms, name), n in per.most_common()
        ],
        "hot_pcs": hot.most_common(48),
        "per_tid": tids.most_common(),
        "bases": bases,
    }


def _mappings(device, pid):
    """(lo, hi, perms, name) per mapping. The path is fields 5 onward, rejoined."""
    out = []
    for line in device.sh(f"cat /proc/{pid}/maps").splitlines():
        p = line.split()
        if len(p) < 2 or "-" not in p[0]:
            continue
        a, _, b = p[0].partition("-")
        try:
            lo, hi = int(a, 16), int(b, 16)
        except ValueError:
            continue
        if hi <= lo:
            continue
        out.append((lo, hi, p[1], " ".join(p[5:]) if len(p) > 5 else ""))
    return out


def hot_addresses(prof, exe_only=True, minimum=50):
    """The hottest ADDRESSES, from a profile, ready to be armed.

    An address a profiler sampled is not one a breakpoint will count -- they agree in
    practice and this package has measured that agreement rather than assuming it, because
    "the profiler saw it" and "the probe fires there" are different claims.
    """
    out = []
    for addr, n in prof["hot_pcs"]:
        if n < minimum:
            continue
        w = next((m for m in prof["mappings"]
                  if m["lo"] <= addr < m["hi"]), None)
        if w is None:
            continue
        if exe_only and "x" not in w["perms"]:
            continue
        out.append((addr, n, w["name"]))
    return out
