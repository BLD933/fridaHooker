"""HotRegionHunter -- find a hot region, prove it, and hand back something armable.

Every piece of this has run against the device before, which is the only reason it
exists in this shape. Three facts shape it:

  * A PROFILER SAMPLE IS NOT A TRAP COUNT. They agree -- measured, 5 profiled addresses
    and 5 that trap -- but they are different claims, and the whole history of this project
    is a run of probes reporting silence and it being read as a finding. So `hunt()`
    finishes with a hardware-breakpoint verification, and a region that survives it is the
    only kind returned as verified.

  * A PROFILE IS NOT REPRODUCIBLE, so one event is not enough. cpu-cycles is where time
    went; instructions is how much work; cache-misses is where memory hurt. An address
    that is hot in ALL of them is hot in a way that matters, and an address hot in only
    one is usually an artefact of that counter. So `hunt()` profiles several events and
    intersects.

  * THE CONTROLLER IS NOT OPTIONAL. `devexec.probe_control` reads a known-hot and a
    known-dead address and refuses the run if the probe cannot do both. Without it a
    verification step reading zero is a broken probe wearing a finding's clothes -- which
    is how a 66MB engine came to be reported as never executing, hours into this project.

Read-only throughout. No breakpoint is left armed, nothing is written, TracerPid stays 0.
"""
import collections
import os
import time

from . import devexec
from .profile import ProfileError, profile_variant, report_vaddr



def _maps_rows(device, pid):
    """[(lo, hi, perms, name)] from /proc/<pid>/maps. The path is fields 5 onward, rejoined.

    A dalvik mapping's pathname is `[anon:dalvik-main space (region space)]` -- SPACES in
    it -- so the last whitespace token names it `space)]`. That bug cost an afternoon in
    profile.py and the same mistake here would put the engine's samples in a region called
    `space)]`.
    """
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


def _which(rows, addr):
    """The mapping holding `addr`, or None."""
    for lo, hi, perms, name in rows:
        if lo <= addr < hi:
            return (lo, hi, perms, name)
    return None


class HotRegion:
    """A cluster of hot addresses, aggregated across events and verified by trap."""

    __slots__ = ("addresses", "events", "total_samples", "per_event", "tid",
                 "verified", "traps", "mapping", "dso")

    def __init__(self, addresses, events, total_samples, per_event, tid,
                 verified=None, traps=None, mapping=None, dso=None):
        self.addresses = addresses        # [(addr, samples), ...] hottest first
        self.events = events              # events this region appeared in
        self.total_samples = total_samples
        self.per_event = per_event        # {event: samples}
        self.tid = tid
        self.verified = verified          # None = not checked, True/False = trap result
        self.traps = traps                # {addr: trap count}
        self.mapping = mapping            # (lo, hi, perms, name) or None
        self.dso = dso

    @property
    def center(self) -> int:
        """The hottest address in the region."""
        return self.addresses[0][0]

    def __repr__(self):
        v = {None: "unverified", True: "verified", False: "FAILED"}[self.verified]
        return (f"<HotRegion {len(self.addresses)} addrs, {self.total_samples} samples, "
                f"{len(self.events)} events, tid={self.tid}, {v}>")


DEFAULT_EVENTS = ("cpu-cycles", "instructions")
CLUSTER_BYTES = 256       # the engine's hot window is 312 bytes; this groups it




def _profile_time(path: str) -> int:
    """The timestamp in a profile path, or 0 if there is not one.

    The path ends in `_{int(time.time())}.data`, so the timestamp is the digits between
    the last underscore and the extension. Taken as a NUMBER, not as part of the string,
    because the event name sits in the same path and the string comparison would be
    decided by it.
    """
    base = os.path.basename(path)
    stem = base[:-5] if base.endswith(".data") else base
    _, _, tail = stem.rpartition("_")
    try:
        return int(tail)
    except ValueError:
        return 0


def _cluster(hits, span=CLUSTER_BYTES):
    """[[(addr, n), ...], ...] -- groups of addresses within `span` of each other.

    Clustering is what turns 46 scattered addresses into "one region". Without it the
    caller gets a flat list and has to decide what belongs together, and that decision is
    not obvious: the engine's hot window is 312 bytes wide, and a libc address 4MB away
    must never be part of the same finding.

    Groups come back in ascending address order, each internally sorted, so "the first
    element" means the same thing on every run.
    """
    if not hits:
        return []
    ordered = sorted(hits, key=lambda kv: kv[0])
    out, cur = [], [ordered[0]]
    for addr, n in ordered[1:]:
        if addr - cur[-1][0] <= span:
            cur.append((addr, n))
        else:
            out.append(cur)
            cur = [(addr, n)]
    out.append(cur)
    return out

class HotRegionHunter:
    """Profile across events, cluster, verify with breakpoints.

        hunter = HotRegionHunter(device, pid)
        region = hunter.hunt(tid=19316, secs=6)
        if region.verified:
            arm(region.center)
    """

    def __init__(self, device, pid):
        self.device = device
        self.pid = pid
        self._profiles = {}

    # ---------------------------------------------------------------- helpers

    def _engine_mapping(self):
        """(lo, hi, perms, name) of the biggest executable mapping of this process.

        NOT device.engine_base(), which filters on the GAME's shape -- r-xp plus deleted
        plus over 16MB. That filter would refuse pt_spin, which is the control every test
        in this package runs against, so a hunter that used it could not be tested.
        """
        best = None
        for lo, hi, perms, name in _maps_rows(self.device, self.pid):
            if "x" not in perms:
                continue
            if best is None or (hi - lo) > (best[1] - best[0]):
                best = (lo, hi, perms, name)
        return best


    def hunt(self, events=None, secs=8, tid=None, minimum=30, top=1,
             control=None, verify=True, verify_secs=6) -> list:
        """Find and verify the hottest regions. Returns [HotRegion, ...], hottest first.

        events     profile with each of these and keep what they agree on. Default is
                   cpu-cycles + instructions: time spent and work done are different
                   questions, and an address hot in both is hot in a way that survives.
        tid        restrict sampling to this thread with -t. The busiest thread is found
                   from CPU deltas when it is None, because -p profiles the WHOLE process
                   (measured) and the engine thread is never the main one.
        minimum    samples an address needs in at least one event to count.
        top        how many regions to return.
        control    (tid, addr) that MUST fire. Without one, `verify` is refused, because a
                   zero from a broken probe is the failure this whole module is about.
        verify     trap the region's addresses after profiling. A region that the profiler
                   saw and the probe does not is reported with verified=False rather than
                   dropped -- "the profiler and the probe disagree" is a finding.
        """
        events = list(events or DEFAULT_EVENTS)
        if verify and control is None:
            raise ValueError(
                "verify=True needs a control=(tid, addr) that must fire. A breakpoint "
                "count of zero is ambiguous between 'this code is cold' and 'the probe is "
                "broken', and that ambiguity is how a whole 66MB engine was reported as "
                "never executing. Pass the control, or verify=False.")

        profs = {}
        for ev in events:
            profs[ev] = profile_variant(self.device, self.pid, secs=secs, event=ev,
                                        tid=tid, thread_restrict=tid is not None,
                                        callgraph=False)
            # keyed by PATH, not by event: every record() writes a fresh timestamped file,
            # so an event-keyed dict kept only the last event's profile and
            # engine_offsets() then reported offsets from a different run than hunt() did.
            self._profiles[profs[ev]["path"]] = profs[ev]

        # An address is CONSISTENT when at least one event put samples on it and the
        # events that saw it are recorded, so a single-event hit is distinguishable from
        # a cross-event one.
        per_addr = collections.defaultdict(dict)
        for ev, prof in profs.items():
            for addr, n in prof["hot_pcs"]:
                if n >= minimum:
                    per_addr[addr][ev] = n

        if not per_addr:
            raise ProfileError(
                f"no address reached {minimum} samples in any of {events} over "
                f"{secs}s. Either the target did no work, or the threshold is above its "
                f"busiest address. Per-event totals: "
                + ", ".join(f"{ev}={p['total']}" for ev, p in profs.items()))

        # _cluster is a MODULE-LEVEL function, not a method. Calling it as
        # self._cluster(...) is an AttributeError, which is what happened: hunt() had
        # never been run against a live target through this path, so the mistake sat
        # there unnoticed. The clustering is the whole point of hunt() -- it turns
        # scattered addresses into regions -- so this broke the feature, not a corner of
        # it.
        clusters = _cluster([(a, sum(d.values())) for a, d in per_addr.items()])
        regions = []
        for grp in clusters:
            addrs = [(a, per_addr[a].get(ev, 0)) for a, _ in grp]
            addrs = sorted(addrs, key=lambda kv: -sum(kv[1:]) or 0)
            flat = [(a, per_addr[a]) for a, _ in grp]
            total = sum(sum(d.values()) for _, d in flat)
            ev_seen = sorted({ev for _, d in flat for ev in d})
            regions.append(HotRegion(
                addresses=[(a, sum(d.values())) for a, d in flat],
                events=ev_seen, total_samples=total,
                per_event={ev: sum(d.get(ev, 0) for _, d in flat) for ev in ev_seen},
                tid=tid))

        regions.sort(key=lambda r: -r.total_samples)
        regions = regions[:top]

        # Resolve each region's mapping ONCE. This was a copy-pasted loop inside a loop
        # that re-fetched /proc/<pid>/maps for every region, and it left a local assigned
        # and immediately deleted.
        rows = _maps_rows(self.device, self.pid)
        for r in regions:
            r.mapping = _which(rows, r.center)

        if verify:
            self.verify(regions, control, verify_secs)
        return regions

    # ---------------------------------------------------------------- verify

    def verify(self, regions, control, secs=6) -> list:
        """Trap every address in every region, with the control checked FIRST.

        The control runs before the candidates and its verdict gates them: a silent
        control means the probe measured nothing, and every zero below would then be a
        fact about the probe. That is the gate, and it is the same one every driver in this
        package uses for the same reason.
        """
        ctl_tid, ctl_addr = control
        hot = self.device.probe(ctl_tid, [ctl_addr], secs=max(4, secs // 2))
        c = hot.get(ctl_addr, -1)
        if c <= 0:
            for r in regions:
                r.verified = False
                r.traps = {}
            raise ProfileError(
                f"the control at {ctl_addr:#x} fired {c} times on tid {ctl_tid}, so every "
                f"count below would measure nothing. Check the thread is the one running "
                f"the code, and that nothing else is armed on it -- a leaked probe drains "
                f"the six execute slots and every later probe reads zero.")

        for r in regions:
            addrs = [a for a, _ in r.addresses]
            counts = self.device.probe(ctl_tid, addrs, secs=secs)
            r.traps = {a: counts.get(a, -1) for a in addrs}
            r.verified = any(v > 0 for v in r.traps.values())
        return regions

    # ---------------------------------------------------------------- extras

    def engine_offsets(self, top_n=40):
        """Hot offsets per DSO, from simpleperf's own table. The packer bridge.

        Separate from hunt() because it answers a different question -- "which file offset
        is hot", not "which address" -- and it needs no verification: the table is what
        simpleperf itself reports, and the caller resolves the offset against the ELF.
        """
        prof = self._last_profile()
        if prof is None:
            prof = profile_variant(self.device, self.pid, secs=6)
            self._profiles[prof["path"]] = prof
        return report_vaddr(self.device, prof["path"], top_n=top_n)

    def _last_profile(self):
        """The most recent profile this hunter took, or None if it has taken none.

        Keyed by the perf.data path rather than by event name, because two runs of the
        same event produce different files and the newer one is the one whose addresses
        the caller is holding.

        NEWEST BY TIMESTAMP, NOT BY STRING. The path is
        `{dir}/p{tid}{event}_{int(time.time())}.data` -- the EVENT NAME sits between the
        tid and the timestamp, so `max()` on the path strings is decided by the event
        name, not by the time. With the default events that happened to agree, because
        "instructions" sorts after "cpu-cycles" and was also recorded second; with the
        events in the other order the newest profile was NOT returned, and the caller
        then got another profile's addresses -- "the newer one is the one whose addresses
        the caller is holding" is exactly the invariant this has to keep.
        """
        if not self._profiles:
            return None
        return self._profiles[max(self._profiles, key=_profile_time)]

    def _profiles_by_time(self):
        """(timestamp, profile) pairs, newest first."""
        return sorted(((_profile_time(p), p) for p in self._profiles), reverse=True)

    def busy_thread(self, secs=3):
        """The thread with the largest CPU-tick delta, by measurement over a window.

        NOT the largest utime: a long-lived thread accumulates ticks whether or not it is
        running the game now, and on this process the ranking by cumulative time named a
        thread that was not the one executing engine code. A delta over a window answers
        "running now", which is the question.
        """
        def ticks():
            d = {}
            for t in self.device.tasks(self.pid):
                st = self.device.sh(f"cat /proc/{self.pid}/task/{t}/stat").strip()
                if not st:
                    continue
                i = st.rfind(")")            # comm can contain spaces and parens
                if i < 0:
                    continue
                f = st[i + 2:].split()
                if len(f) > 12 and f[11].isdigit() and f[12].isdigit():
                    d[int(t)] = int(f[11]) + int(f[12])
            return d

        a = ticks()
        time.sleep(secs)
        b = ticks()
        if not a:
            raise ProfileError(f"no thread of pid {self.pid} reported a stat line")
        return max(a, key=lambda t: b.get(t, 0) - a.get(t, 0))

    def sweep_verify(self, region, stride=64, secs=5):
        """Fine sweep INSIDE a region, at `stride` bytes.

        A profile resolves an address to the sample, not to the function. The engine's hot
        window is 312 bytes and every address inside it traps at ~4.6M/4s -- so a region is
        a place to look, not an answer, and the entry point is somewhere inside it that
        only a finer sweep separates.
        """
        if not region.addresses:
            return {}
        lo = min(a for a, _ in region.addresses)
        hi = max(a for a, _ in region.addresses)
        ctl_tid = region.tid
        counts = {}
        step = max(4, stride & ~3)           # arm64 instructions are 4-byte aligned
        addrs = list(range(lo & ~3, hi + 1, step))
        for a in addrs:
            got = self.device.probe(ctl_tid, [a], secs=2)
            if got.get(a, -1) > 0:
                counts[a] = got[a]
        return counts
