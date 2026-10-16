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


# Events available on this device, read from `simpleperf list`. Only those that answer
# "where does the CPU spend its time" -- cache-misses and branch-misses are there for
# variant profiling but their meaning is a different question and the tests say so.
#
# The list is a CONSTRAINT, not documentation: passing an event this device does not
# have produces a simpleperf error whose text is not a parseable grammar, and the caller
# would see it as a ParseError rather than as "you asked for an event that does not exist
# here". Checking before the round trip costs nothing and names the real problem.
VALID_EVENTS = ("cpu-cycles", "instructions", "branch-misses", "cache-misses",
                "cache-references", "bus-cycles", "task-clock",
                "L1-dcache-loads", "L1-dcache-load-misses",
                "L1-icache-loads", "L1-icache-load-misses")

# --call-graph methods. DWARF is the default because fp produces ZERO callchain blocks
# on this device -- measured, not assumed. A caller asking for fp is not getting a worse
# callgraph, they are getting none at all, and that has to be visible in the result rather
# than inferred from an empty list.
VALID_CALLGRAPHS = ("dwarf", "fp")


def _as_tid(tid):
    """int, or a named error saying why the value cannot be one.

    Device.tasks() returns strings, Device.thread_reaching() returns a string, and
    profile()'s per_tid keys are ints. Mixing them is a mismatch that reads as a broken
    feature rather than as a type, and the tid guard in device.py exists for the same
    reason -- so it is applied here too rather than left to each caller.
    """
    if isinstance(tid, int):
        return tid
    s = str(tid).strip()
    if not s.isdigit():
        raise ValueError(
            f"tid={tid!r} is not a thread id. Pass the int, not the string Device.tasks() "
            f"returns -- a string here compares unequal to every per_tid key, so the "
            f"restriction looks broken when it worked.")
    return int(s)


def record(device, pid, secs: int = 8, tid=None, callgraph: bool = True,
           event: str = None, freq: int = None, period: int = None,
           callgraph_method: str = "dwarf", callgraph_split: bool = False,
           no_unwind: bool = False, thread_restrict: bool = False) -> str:
    """Record a profile. Returns the remote perf.data path.

    VARIANT PARAMETERS, all validated before any round trip:

      event              maps to `-e`. Must be in VALID_EVENTS or None (simpleperf default,
                         cpu-cycles).
      freq / period      maps to `-f` / `-c`. Mutually exclusive -- passing both is a
                         caller error, not something simpleperf silently resolves.
      callgraph_method   "dwarf" (default) or "fp". Default is dwarf because fp produced
                         zero callchain blocks on this device in testing; the param exists
                         so the choice is explicit, not so fp is the default.
      callgraph_split    adds --callchain-splitting, which joins 64K stack fragments.
      no_unwind          adds --no-unwind: record raw stacks, unwind later. Useful when
                         the binary has no .debug_frame and dwarf unwinding fails.
      thread_restrict    when True AND tid is given, uses `-t {tid}` to profile ONLY that
                         thread. Without this, `-p` profiles the whole process regardless
                         of tid -- a fact confirmed on device: a profile of MCRenderer
                         contained samples from six tids.

    `tid` without `thread_restrict=True` is recorded in the filename and reported back, but
    does NOT restrict the sample set (because `-p` attaches to the whole process). The dump
    carries a thread_id per sample and profile() reports the breakdown.

    perf_event_paranoid is read first. It is -1 on this device already, and reading it is
    what separates "sampling was permitted" from "sampling produced nothing for a reason
    nobody looked at".
    """
    # --- pre-flight validation, so a bad parameter never reaches the device
    if freq is not None and period is not None:
        raise ValueError("freq and period are mutually exclusive (-f and -c)")
    if event is not None and event not in VALID_EVENTS:
        raise ValueError(f"event={event!r} is not in VALID_EVENTS; "
                         f"this device reports: {', '.join(VALID_EVENTS)}")
    if callgraph_method not in VALID_CALLGRAPHS:
        raise ValueError(f"callgraph_method={callgraph_method!r} must be one of "
                         f"{VALID_CALLGRAPHS}, or callgraph=False")
    if thread_restrict and tid is not None:
        tid = _as_tid(tid)

    par = device.sh("cat /proc/sys/kernel/perf_event_paranoid", timeout=30).strip()
    if par not in ("-1", "0"):
        device.sh("echo 0 > /proc/sys/kernel/perf_event_paranoid", timeout=30)
    # mkdir -p, NOT `rm -rf` first. The `rm -rf {REMOTE_OUT}` this replaced deleted EVERY
    # earlier profile on each call, so a script that records a baseline and then a variant
    # destroyed its own baseline -- and report_vaddr() on the vanished path reported
    # "produced no rows", which is the same answer as a report with no rows. Measured: the
    # file this check was reading was gone, and the perf.data it had produced was the
    # largest file in the directory.
    #
    # Profiles are timestamped, so they do not collide. Disk is bounded instead by the
    # caller, which is the only party that knows how many it wants to keep.
    device.sh(f"mkdir -p {REMOTE_OUT}", timeout=60)

    # Build the command from parts so each parameter's effect is visible in one place.
    cmd = f"{SIMPLEPERF} record"
    if thread_restrict and tid is not None:
        cmd += f" -t {tid}"
    else:
        cmd += f" -p {pid}"
    if event:
        cmd += f" -e {event}"
    if freq is not None:
        cmd += f" -f {freq}"
    if period is not None:
        cmd += f" -c {period}"
    if callgraph:
        if callgraph_method == "dwarf":
            cmd += " --call-graph dwarf"
        else:
            cmd += " --call-graph fp"
    if callgraph_split:
        cmd += " --callchain-splitting"
    if no_unwind:
        cmd += " --no-unwind"
    t = f"_{tid}" if tid else ""
    ev = f"_{event}" if event else ""
    path = f"{REMOTE_OUT}/p{t}{ev}_{int(time.time())}.data"
    cmd += f" --duration {secs} -o {path} 2>&1"

    r = device.sh(cmd, timeout=secs * 6 + 120)
    if "Samples recorded:" not in r:
        raise ProfileError(
            f"simpleperf recorded nothing for pid {pid}:\n{r.strip()[:600]}\n"
            f"command was: {cmd}\n"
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
        # STRIP " (deleted)" -- and it is the engine that makes this matter.
        #
        # /proc/<pid>/maps ends a path with " (deleted)" when the file behind it is gone.
        # simpleperf's report-sample `file:` field does NOT. For the packer-unpacked
        # engine the two differ by exactly those ten characters:
        #
        #     maps:  .../VHx1KJMjQ60...PjPY2RMEV (deleted)    165 chars
        #     perf:  .../VHx1KJMjQ60...PjPY2RMEV               155 chars
        #
        # so bases.get(file) missed every engine sample and all of them fell into
        # `unattributed`. The hot region the module exists to find was reported as a
        # region that was not present -- a silent default with a confident face.
        #
        # Both spellings are registered, so a caller can ask either way, and `deleted`
        # records that the image is the unpacked one.
        deleted = name.endswith(" (deleted)")
        key = name[:-len(" (deleted)")] if deleted else name
        if deleted:
            bases.setdefault(name, bases.get(key))
        cur = bases.get(key)
        # the lowest mapping of a file defines its base; segments above it have offsets
        cand = lo - foff
        if cur is None or cand < cur:
            bases[key] = cand
            if deleted:
                bases[name] = bases[key]
    return bases


def _bucket(device, pid, path, recs=None) -> dict:
    """Turn raw sample records into addresses and per-mapping counts.

    EXTRACTED FROM profile() so every variant method shares one bucketing path. Two
    copies of the file_offset arithmetic is a second chance at getting it wrong, and it
    has been wrong twice already today.

    `unattributed` is a user-space sample whose DSO has no mapping we could find a base
    for. It is reported rather than dropped: a profile that quietly discards the samples
    it cannot explain is the shape of every wrong conclusion in this project.
    """
    if recs is None:
        recs = _records(device, path)
    if not recs:
        raise ProfileError(
            f"report-sample on {path} produced no sample records at all. Print its raw "
            f"head -- do not assume the grammar.")

    # THE (deleted) SUFFIX. /proc/<pid>/maps ends a path with " (deleted)" when the file
    # behind it is gone; simpleperf's report-sample `file:` field does NOT carry that
    # suffix. For every mapped file the two agree and bases.get(f) hits. For the ENGINE --
    # the packer-unpacked image, the one mapping that matters -- they differ:
    #
    #     maps:  .../VHx1KJMjQ60...PjPY2RMEV (deleted)     165 chars
    #     perf:  .../VHx1KJMjQ60...PjPY2RMEV                155 chars
    #
    # so bases.get(file) was None for every engine sample and all 8555 of them landed in
    # `unattributed`. The profile still had them -- nothing was lost -- but the ENGINE
    # NEVER APPEARED IN mappings[], which is a silent default of the worst kind: the hot
    # region this whole module exists to find, reported as a region that was not there.
    #
    # A trailing " (deleted)" is stripped from every maps path when the table is built.
    # It is also recorded, because a caller asking "is this the deleted image?" should not
    # have to re-derive it from a string comparison.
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


def profile(device, pid, secs: int = 8, tid=None) -> dict:
    """Sample the process; return where it executed, as ADDRESSES.

    {"total": n, "kernel": n, "mappings": [...], "hot_pcs": [...], "per_tid": {...},
     "unattributed": n}

    Use profile_variant() for anything beyond the default cpu-cycles event; this is the
    plain case and delegates to the same code so there is one answer to "how do I change
    the event".
    """
    path = record(device, pid, secs=secs, tid=tid)
    return _bucket(device, pid, path)


def profile_variant(device, pid, secs=8, tid=None, event=None,
                    callgraph=True, callgraph_method="dwarf",
                    freq=None, period=None, thread_restrict=False,
                    callgraph_split=False, no_unwind=False) -> dict:
    """profile() with every variant parameter, for cross-event comparison.

    Returns the SAME shape as profile(), so a caller can compare events by comparing
    dicts without knowing which produced which.

    `thread_restrict=True` with a `tid` profiles ONLY that thread via `-t`. This is the
    difference from profile(), where a tid is recorded but does not restrict: `-p`
    attaches to the whole process, and a profile of one thread came back with samples
    from six.
    """
    path = record(device, pid, secs=secs, tid=tid, callgraph=callgraph,
                  event=event, freq=freq, period=period,
                  callgraph_method=callgraph_method,
                  callgraph_split=callgraph_split, no_unwind=no_unwind,
                  thread_restrict=thread_restrict)
    return _bucket(device, pid, path)


def profile_thread(device, pid, tid, secs=8, event=None, callgraph=True) -> dict:
    """Profile ONE thread, via `-t`. Returns profile()'s shape.

    The tid is enforced by simpleperf rather than filtered afterwards, so the cost is
    lower AND the guarantee is the device's: a post-hoc filter over a whole-process
    profile would report zero for a quiet thread and a caller could not tell that thread
    from one the profiler failed to sample.

    `tid` IS NORMALISED TO int HERE, because Device.tasks() returns strings and a caller
    that got its tid from there would otherwise pass '19316' to -t and compare it against
    profile()'s integer per_tid keys -- a mismatch that reads as "the restriction did not
    work" when it worked perfectly. Verified on device: -t 19316 produced per_tid
    [(19316, 15194)] against a caller holding the string '19316'.
    """
    return profile_variant(device, pid, secs=secs, tid=_as_tid(tid), event=event,
                           callgraph=callgraph, thread_restrict=True)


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


def _records_chain(device, path, timeout=300):
    """Sample records WITH callchains. The flag is not the default and that is measured.

    `report-sample` prints NO callchain block unless `--show-callchain` is passed. Zero
    blocks in 107396 lines from pt_spin -- which has frame pointers and full symbols, so
    "no callchains" was never going to be a property of the binary. It is a property of the
    invocation, and a parser written without the flag reports a target with no callers
    when it has thousands.

    THE SHAPE, read off the output rather than assumed:

        sample:
          event_type: cpu-cycles
          thread_id: 10920
          thread_name: /data/local/tmp/pt_spin
          vaddr_in_file: 1a58          <- the leaf, same fields as without callchain
          file: /data/local/tmp/pt_spin
          symbol: victim
          callchain:                    <- 2-space indent
            vaddr_in_file: 1b64         <- frames are 4-space indented, innermost FIRST
            file: /data/local/tmp/pt_spin
            symbol: main
            vaddr_in_file: 85e10
            file: .../libc.so
            symbol: __libc_init

    Depth measured on pt_spin: max 75, mean 8.5 across 11932 chains. So `depth` truncation
    is a real need and not a precaution.

    Every frame carries the same three fields, so one parser handles leaf and chain.
    """
    raw = device.sh(f"{SIMPLEPERF} report-sample -i {path} --show-callchain 2>&1",
                    timeout=timeout)
    lines = raw.splitlines()
    recs, cur, frame, in_chain = [], None, None, False
    for line in lines:
        s = line.strip()
        if s == "sample:":
            if cur:
                recs.append(cur)
            cur, frame, in_chain = {}, None, False
            continue
        if cur is None or ":" not in s:
            continue
        k, _, v = s.partition(":")
        v = v.strip()
        if k == "callchain":
            in_chain = True
            cur["callchain"] = []
            continue
        if k not in ("vaddr_in_file", "thread_id", "file", "thread_name", "symbol"):
            continue
        if in_chain:
            # A new vaddr_in_file starts a frame; file/symbol complete it.
            if k == "vaddr_in_file":
                frame = {"vaddr_in_file": v}
                cur["callchain"].append(frame)
            elif frame is not None:
                frame[k] = v
            continue
        # not in a chain: leaf fields
        #
        # BUG, found on device, and it is the exact failure this package is built to
        # prevent: `vaddr_in_file` was mirrored to a flat key but `file` and `symbol`
        # were not. Every consumer of a chain-parsed record reads the FLAT keys --
        # _bucket() does `r.get("file")`, callers_of() does `bases.get(r["file"])`, and
        # _chain_for() keys frames the same way. So a chain recording produced 31107
        # records that all looked file-less, callers_of() answered "samples: 0" for an
        # address hot_pcs() counted at 433, and that zero read exactly like the
        # documented "nothing calls this". The docstring on callers_of even names this
        # failure mode and I still could not tell it from a real answer.
        #
        # Mirror all three. `leaf` stays for callers that want the grouped view.
        if k == "vaddr_in_file" and "vaddr_in_file" not in cur:
            cur["leaf"] = {"vaddr_in_file": v}
            cur["vaddr_in_file"] = v          # keep the flat key _bucket() reads
        elif k == "file" and "leaf" in cur:
            cur["leaf"]["file"] = v
            cur["file"] = v                   # flat mirror: what the consumers read
        elif k == "symbol" and "leaf" in cur:
            cur["leaf"]["symbol"] = v
            cur["symbol"] = v
        else:
            cur[k] = v
    if cur:
        recs.append(cur)
    return recs


def _chain_for(recs, addr, bases, max_depth=32):
    """Callers of `addr`, from chains that pass through it.

    Returns [(frame, ...), ...] -- one innermost-first chain per matching sample, capped
    at max_depth. A sample whose chain does not contain addr is skipped rather than
    contributing a partial chain, because a partial chain reads as a caller that called
    straight into the target.
    """
    out = []
    for r in recs:
        chain = r.get("callchain") or []
        if not chain:
            continue
        frames = []
        hit = False
        for f in chain:
            off = f.get("vaddr_in_file", "")
            path = f.get("file", "")
            if not re.fullmatch(r"[0-9a-fA-F]{1,16}", off) or path.startswith("["):
                continue
            base = bases.get(path)
            if base is None:
                continue
            a = base + int(off, 16)
            frames.append((a, f.get("symbol", ""), path))
            if a == addr:
                hit = True
                break
        if hit and len(frames) > 1:
            out.append(frames[:max_depth])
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


def callers_of(device, pid, addr, path, max_depth=32):
    """Who calls `addr`, from a profile recorded WITH a callgraph.

    Returns {"chains": [[frame, ...], ...], "samples": n, "callers": [(addr, n), ...]}
    where `callers` is the immediate caller of each chain, counted. `samples` is how many
    samples passed through addr at all, which is the control: a chain count of zero with
    a nonzero sample count means unwinding failed, not that nothing calls it.

    Re-records nothing -- it reads the perf.data you already have. If you recorded without
    -g there are no chains, and that is reported as an empty result with samples=0 rather
    than as an error, because "you did not record a callgraph" is a different fact from
    "nothing calls this".
    """
    recs = _records_chain(device, path)
    bases = module_bases(device, pid)
    rows = _mappings(device, pid)

    def which(a):
        for lo, hi, perms, name in rows:
            if lo <= a < hi:
                return lo, hi, perms, name
        return None

    chains = _chain_for(recs, addr, bases, max_depth)
    # The leaf's own file/offset, in case addr is the leaf rather than a chain frame.
    leaf_hits = sum(1 for r in recs
                    if r.get("vaddr_in_file") and
                    bases.get(r.get("file", "")) is not None and
                    bases[r["file"]] + int(r["vaddr_in_file"], 16) == addr)
    callers = collections.Counter()
    for ch in chains:
        if len(ch) > 1:
            callers[(ch[1][0], ch[1][1])] += 1
    return {
        "addr": addr,
        "chains": chains,
        "samples": leaf_hits,
        "in_mapping": which(addr) is not None,
        "callers": [(a, sym, n) for (a, sym), n in callers.most_common()],
    }


def report_vaddr(device, path, top_n=50) -> list:
    """Hot offsets per DSO, straight from simpleperf's own table. THE PACKER ENTRY POINT.

    `simpleperf report --sort dso,symbol,vaddr_in_file` prints, per hot address:

        0.70%  <dso path>  <dso>[+3cba2d4]  0x3cba2d4

    which for a stripped or deleted DSO is the ONLY usable symbol -- simpleperf cannot
    read the engine's symtab (it says so at the top of the dump: "failed to read symbols
    from .../VHx1KJM...: File not found") and reports the whole region as "unknown".
    The raw offset is still there, and it is what a host-side addr2line needs.

    So this is the bridge between a sample and the original ELF. Verified on device: the
    engine's hot offsets came back as +3cba2d4, +3cba2d0, +3cba398, +3cba3bc, which are the
    same window the host-side bucketing found (0x3cba2d0 base +0x77391052d0 addr).

    Returns [(offset, dso, symbol, pct_float, sample_count), ...] in the table's own order (which
    is descending percentage). `symbol` is simpleperf's name, or the literal
    "<dso>[+offset]" form it uses when it has none -- which is not an error, it is the
    answer for a stripped image.

    Raises ProfileError on empty output rather than returning []: a report that produced
    nothing and a report with no rows are different facts.
    """
    # NOT --stdio. That flag does not exist on this build:
    #
    #     simpleperf E command.cpp:59] Unknown option --stdio. Try `simpleperf help report`.
    #
    # and it failed CLOSED in the worst way -- one line of error text, which the parser
    # then reported as "produced no rows". A real report -- the same command without the
    # flag -- is 6672 lines. The plan proposed --stdio from the documentation; the flag
    # does not exist here, and an error message that looks like empty output is the exact
    # failure this function exists to prevent.
    raw = device.sh(
        f"{SIMPLEPERF} report -i {path} --sort dso,symbol,vaddr_in_file -n 2>&1",
        timeout=300)
    rows = []
    # THE TABLE, read off the output rather than assumed:
    #
    #   Overhead  Sample  Shared Object                     Symbol       VaddrInFile
    #   1.77%     233     /vendor/lib64/egl/libGLESv2_mtk.so ...[+66738]    0x66738
    #
    # FIVE columns, and the first two are separated by a SINGLE space: `1.77%     233`.
    # Splitting the whole line on runs of 2+ spaces yields FOUR fields whose first is the
    # SAMPLE COUNT, not the DSO -- which is what the first version of this parser read, so
    # every row came back naming an integer.
    #
    # So the two numeric columns are consumed together by one regex, and what remains
    # splits cleanly on 2+ spaces into dso / symbol / vaddr. That survives both a
    # 200-character path and a one-character symbol, which a naive split does not.
    for line in raw.splitlines():
        s = line.strip()
        if not s or not s[0].isdigit():
            continue                     # header, Cmdline:, Arch: ... skip
        m = re.match(r"^([\d.]+)%\s+(\d+)\s+(.*)$", s)
        if not m:
            continue
        pct, count, rest = float(m.group(1)), int(m.group(2)), m.group(3)
        cols = [c for c in re.split(r"\s{2,}", rest.strip()) if c]
        if len(cols) < 2:
            continue
        dso, sym = cols[0], cols[1]
        off = None
        for c in cols[2:]:
            v = c.strip()
            if v.startswith("0x"):
                try:
                    off = int(v, 16)
                    break
                except ValueError:
                    pass
        if off is None:
            # The DSO[+offset] form carries the offset even when the trailing hex column
            # was truncated (the --stdio path can do this for very long paths).
            m2 = re.search(r"\[\+([0-9a-fA-F]+)\]", sym)
            if m2:
                off = int(m2.group(1), 16)
        rows.append((off, dso, sym, pct, count))
    if not rows:
        raise ProfileError(
            f"simpleperf report --sort vaddr_in_file produced no rows for {path}.\n"
            f"raw output (first 20 lines):\n" + "\n".join(raw.splitlines()[:20]))
    return rows[:top_n]
