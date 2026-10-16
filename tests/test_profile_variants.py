"""Tests for the profiling variants, the hunter, and the resolver.

Every fixture here is COPIED FROM REAL DEVICE OUTPUT, not invented. That is not
fastidiousness: three parsers written against an assumed format this morning reported
zero against perfectly good data -- a missing `0x` prefix, a file offset where an address
was expected, and a five-column table whose first two columns are separated by a single
space. A fixture written from documentation would have reproduced all three.

Every test carries three controls where it can:
  positive      it produces the thing it claims
  differentiation  it DIFFERS from the default, so "the flag did nothing" fails
  error         invalid input raises BEFORE a round trip
"""
import re
import struct

import pytest

from hooker.profile import (ProfileError, VALID_EVENTS, _as_tid, module_bases,
                            record, report_vaddr)
from hooker.hunter import HotRegionHunter, _cluster, _maps_rows, _which
from hooker.symbol_resolve import ResolveError, SymbolResolver


# --------------------------------------------------------------------------
# FIXTURES, verbatim from the device.
# --------------------------------------------------------------------------

# simpleperf report-sample, real dump from pt_spin. Hex with NO 0x prefix; vaddr_in_file
# is a FILE OFFSET; the leaf fields come before the callchain.
SAMPLE_TAIL = """sample:
  event_type: cpu-cycles
  time: 37806230649406
  event_count: 603526
  thread_id: 10920
  thread_name: /data/local/tmp/pt_spin
  vaddr_in_file: 1a58
  file: /data/local/tmp/pt_spin
  symbol: victim
"""

# ...with a callchain, which requires --show-callchain. Without the flag simpleperf prints
# ZERO callchain blocks: measured 0 in 107396 lines from a binary that HAS frame pointers,
# so "no chains" was never a property of the binary.
SAMPLE_WITH_CHAIN = SAMPLE_TAIL + """  callchain:
    vaddr_in_file: 1b64
    file: /data/local/tmp/pt_spin
    symbol: main
    vaddr_in_file: 85e10
    file: /apex/com.android.runtime/lib64/bionic/libc.so
    symbol: __libc_init
"""

# simpleperf report --sort dso,symbol,vaddr_in_file. FIVE columns, and the first two are
# separated by a SINGLE space -- which is how the first parser read the sample count as
# the DSO and every row came back naming an integer.
REPORT_TABLE = """Cmdline: /system/bin/simpleperf record -t 19316 --duration 4
Arch: arm64
Event: cpu-cycles (type 0, config 0)
Samples: 13164
Event count: 5717861877

Overhead  Sample  Shared Object                                     Symbol                              VaddrInFile
1.82%     259     /vendor/lib64/egl/libGLESv2_mtk.so                libGLESv2_mtk.so[+66738]            0x66738
1.74%     248     /data/data/com.miniclip.eightballpool/j9g2/VHx1KJM                             VHx1KJM[+3cba3f8]                  0x3cba3f8
1.69%     241     /data/data/com.miniclip.eightballpool/j9g2/VHx1KJM                             VHx1KJM[+3cba3ac]                  0x3cba3ac
0.49%     65      [kernel.kallsyms]                                _raw_spin_unlock_irq                0xffffff80091a8468
"""

# /proc/<pid>/maps, real lines. The engine's path ends in " (deleted)" and simpleperf's
# file: field does NOT -- which is why every engine sample landed in `unattributed` until
# module_bases() learned to strip it.
MAPS = """02000000-1a000000 rw-p 00000000 00:00 0                                  [anon:dalvik-main space (region space)]
78d00a0000-78d00e8000 r--p 00000000 00:05 15878                              /apex/com.android.runtime/lib64/bionic/libc.so
78d00e8000-78d01a9000 r-xp 00048000 00:05 15878                              /apex/com.android.runtime/lib64/bionic/libc.so
773544b000-773973d000 r-xp 00000000 00:00 0                                  /data/data/com.miniclip.eightballpool/j9g2/VHx1KJMjQ60 (deleted)
77d1a6f000-77d9d59000 r-xp 00000000 00:00 0                                  /data/app/~~ZjIEkGDfntxyr79na2XjQw==/com.google.android.webview/base.apk
"""


class FakeProf:
    """A Device that answers simpleperf's commands from a dict, and records them.

    Keyed by SUBSTRING rather than exact match, because the caller builds real command
    lines and an exact-match fake would test the fake's dictionary rather than the code.
    """

    def __init__(self, replies=None, paranoid="-1"):
        self.replies = replies or {}
        self.paranoid = paranoid
        self.commands = []

    def sh(self, cmd, timeout=60):
        self.commands.append(cmd)
        if "perf_event_paranoid" in cmd:
            return self.paranoid + "\n"
        if "mkdir" in cmd or "echo" in cmd or "rm -f" in cmd or cmd.startswith("cp "):
            return ""
        for frag, reply in self.replies.items():
            if frag in cmd:
                return reply
        return ""

    def last(self):
        return self.commands[-1] if self.commands else ""

    def ran(self, frag):
        return any(frag in c for c in self.commands)


RECORDED = "simpleperf I cmd_record.cpp:809] Samples recorded: 11932. Samples lost: 0."


# ==========================================================================
# record(): parameter validation -- must raise BEFORE a round trip.
# ==========================================================================

def test_record_rejects_freq_and_period_together():
    d = FakeProf({": never": ""})
    with pytest.raises(ValueError, match="mutually exclusive"):
        record(d, 1234, secs=1, freq=100, period=100)
    assert not d.commands, "validation must happen before any device access"


def test_record_rejects_an_event_this_device_does_not_have():
    d = FakeProf()
    with pytest.raises(ValueError, match="VALID_EVENTS"):
        record(d, 1234, secs=1, event="not-an-event")
    assert not d.commands


def test_record_rejects_an_unknown_callgraph_method():
    d = FakeProf()
    with pytest.raises(ValueError, match="callgraph_method"):
        record(d, 1234, secs=1, callgraph_method="magic")
    assert not d.commands


def test_record_rejects_a_tid_that_is_not_a_number():
    d = FakeProf()
    with pytest.raises(ValueError, match="not a thread id"):
        record(d, 1234, secs=1, tid="MCRenderer", thread_restrict=True)
    assert not d.commands


# ==========================================================================
# record(): the flags reach the command line. DIFFERENTIATION controls --
# a flag that changes nothing must fail here.
# ==========================================================================

def test_record_passes_the_event_flag():
    d = FakeProf({"-o ": RECORDED})
    record(d, 1234, secs=1, event="instructions")
    assert "-e instructions" in d.last(), d.last()


def test_record_passes_frequency_and_period_as_different_flags():
    d1 = FakeProf({"-o ": RECORDED})
    record(d1, 1234, secs=1, freq=4000)
    assert "-f 4000" in d1.last(), d1.last()

    d2 = FakeProf({"-o ": RECORDED})
    record(d2, 1234, secs=1, period=100000)
    assert "-c 100000" in d2.last(), d2.last()


def test_record_uses_t_not_p_when_restricting():
    """-p profiles the WHOLE PROCESS (measured: a MCRenderer profile carried 6 tids).
    -t restricts. The distinction is the entire reason the parameter exists."""
    d = FakeProf({"-o ": RECORDED})
    record(d, 1234, secs=1, tid=19316, thread_restrict=True)
    assert "-t 19316" in d.last(), d.last()
    assert " -p " not in d.last(), d.last()


def test_record_without_restrict_uses_p_even_when_a_tid_is_given():
    """A tid that does not restrict is a trap: -p takes the whole process, and the
    caller believes it profiled one thread."""
    d = FakeProf({"-o ": RECORDED})
    record(d, 1234, secs=1, tid=19316)
    assert " -p 1234" in d.last(), d.last()
    assert "-t " not in d.last(), d.last()


def test_record_defaults_to_dwarf_not_fp():
    """fp produced ZERO callchain blocks on this device. dwarf is the default because it
    works; fp remains available for a caller who knows their target."""
    d = FakeProf({"-o ": RECORDED})
    record(d, 1234, secs=1, callgraph=True)
    assert "--call-graph dwarf" in d.last(), d.last()

    d2 = FakeProf({"-o ": RECORDED})
    record(d2, 1234, secs=1, callgraph=True, callgraph_method="fp")
    assert "--call-graph fp" in d2.last(), d2.last()


def test_record_lowers_perf_event_paranoid_when_needed():
    d = FakeProf({"-o ": RECORDED}, paranoid="2")
    record(d, 1234, secs=1)
    assert d.ran("echo 0 > /proc/sys/kernel/perf_event_paranoid"), d.commands


def test_record_raises_when_nothing_was_recorded():
    """An empty profile and a broken one must not look alike."""
    d = FakeProf({"-o ": "simpleperf E: no permission"})
    with pytest.raises(ProfileError, match="recorded nothing"):
        record(d, 1234, secs=1)


def test_record_does_not_delete_earlier_profiles():
    """It used to `rm -rf` the output directory on every call, so a baseline recorded
    before a variant was DESTROYED by it -- and reading the vanished file reported
    "produced no rows", which is what an empty report says."""
    d = FakeProf({"-o ": RECORDED})
    record(d, 1234, secs=1)
    assert not d.ran("rm -rf"), d.commands


def test_valid_events_lists_what_the_device_reported():
    """From `simpleperf list` on this device. cpu-cycles, instructions, cache-misses and
    the hw-cache family all exist; a made-up entry would make record()'s validation
    accept something the device rejects."""
    for e in ("cpu-cycles", "instructions", "cache-misses", "branch-misses"):
        assert e in VALID_EVENTS


def test_as_tid_normalises_and_names_the_problem():
    assert _as_tid(19316) == 19316
    assert _as_tid("19316") == 19316, "Device.tasks() returns strings"
    with pytest.raises(ValueError, match="not a thread id"):
        _as_tid("MCRenderer")


# ==========================================================================
# module_bases(): the (deleted) suffix. THE bug that hid the engine.
# ==========================================================================

def test_module_bases_computes_base_as_lo_minus_file_offset():
    # A library whose FIRST segment does not start at file offset 0, and whose segments
    # are GEOMETRICALLY CONSISTENT.
    #
    # Why this shape, twice over:
    #
    #  * libc's own first segment is at file offset 0, so for libc `lo - foff` and plain
    #    `lo` are the SAME NUMBER. A fixture shaped like libc cannot tell an
    #    implementation that subtracts the offset from one that ignores it -- which is why
    #    the first version of this test passed against an implementation that ignored
    #    file_offset entirely.
    #  * the segments must satisfy mapping_lo == base + file_offset, because that is the
    #    only relationship a real ELF has. A hand-written fixture that ignores it fails
    #    for the right-looking reason and proves nothing.
    #
    # So the fixture is COMPUTED from a base rather than typed, which makes the consistency
    # structural instead of a thing to get right by hand.
    base = 0x5F800000
    segs = [(0x2000, "r--p"), (0x48000, "r-xp"), (0x90000, "rw-p")]
    maps = "".join(
        f"{base + off:x}-{base + off + 0x40000:x} {perm} {off:08x} 00:05 15878"
        f"{' ' * 30}/apex/lib.so\n"
        for off, perm in segs)

    d = FakeProf({"/proc/": maps})
    b = module_bases(d, 1)
    key = next(k for k in b if "lib.so" in k)
    assert b[key] == base, (
        f"base {b[key]:#x}; ignoring file_offset would give {base + 0x2000:#x}, and every "
        f"symbol in the executable segment would then land 0x46000 out -- which is how "
        f"libc free() read zero twice in one session")

    # The invariant, per segment. This is the form that fails when the subtraction is
    # removed: (base + 0x2000) + 0x48000 != base + 0x48000.
    for line in maps.splitlines():
        p_ = line.split()
        lo_i = int(p_[0].split("-")[0], 16)
        off = int(p_[2], 16)
        assert b[key] + off == lo_i, (
            f"{p_[1]} segment at {p_[0]} offset {p_[2]}: base {b[key]:#x} + offset "
            f"{p_[2]} != {lo_i:#x}")


def test_module_bases_registers_the_deleted_path_and_the_bare_one():
    """simpleperf's file: has no " (deleted)", /proc/<pid>/maps has it. Ten characters
    apart, and every engine sample landed in `unattributed` until both spellings existed."""
    d = FakeProf({"/proc/": MAPS})
    b = module_bases(d, 1)
    bare = next(k for k in b if "VHx1KJM" in k and not k.endswith(" (deleted)"))
    deleted = next(k for k in b if "VHx1KJM" in k and k.endswith(" (deleted)"))
    assert b[bare] == b[deleted], "both spellings must resolve to the same base"
    assert b[bare] == 0x773544b000, hex(b[bare])


def test_module_bases_skips_anonymous_mappings():
    """[anon:...] has no file and no module base; treating it as one produces an address
    that belongs to nothing."""
    d = FakeProf({"/proc/": MAPS})
    b = module_bases(d, 1)
    assert not any(k.startswith("[") for k in b), list(b)


def test_maps_rows_rejoins_a_pathname_containing_spaces():
    """A dalvik mapping is `[anon:dalvik-main space (region space)]`. Taking the last
    whitespace token names it `space)]` -- which is how a 384MB region got that name."""
    d = FakeProf({"/proc/": MAPS})
    rows = _maps_rows(d, 1)
    anon = next(r for r in rows if r[3].startswith("[anon"))
    assert anon[3] == "[anon:dalvik-main space (region space)]", anon[3]
    assert anon[1] - anon[0] == 0x1a000000 - 0x02000000


def test_which_finds_the_mapping_holding_an_address():
    rows = [(0x1000, 0x2000, "r-xp", "a"), (0x2000, 0x3000, "rw-p", "b")]
    assert _which(rows, 0x1500) == (0x1000, 0x2000, "r-xp", "a")
    # the boundary belongs to the region that STARTS there, not the one that ends
    assert _which(rows, 0x2000) == (0x2000, 0x3000, "rw-p", "b")
    assert _which(rows, 0x4000) is None, "an address past every region is in none"


# ==========================================================================
# report_vaddr(): the five-column table.
# ==========================================================================

def test_report_vaddr_parses_the_five_column_table():
    """pct, count, dso, symbol, vaddr. The first two are separated by ONE space, so a
    naive 2+-space split reads the SAMPLE COUNT as the DSO."""
    d = FakeProf({"--sort dso,symbol,vaddr_in_file": REPORT_TABLE})
    rows = report_vaddr(d, "/x.data")
    assert len(rows) == 4, rows
    off, dso, sym, pct, count = rows[0]
    assert dso == "/vendor/lib64/egl/libGLESv2_mtk.so", dso
    assert off == 0x66738 and count == 259 and pct == 1.82, rows[0]


def test_report_vaddr_finds_the_engine_offsets():
    d = FakeProf({"--sort dso,symbol,vaddr_in_file": REPORT_TABLE})
    rows = report_vaddr(d, "/x.data")
    eng = [r for r in rows if "VHx1KJM" in r[1]]
    assert [r[0] for r in eng] == [0x3cba3f8, 0x3cba3ac], eng


def test_report_vaddr_recovers_the_offset_from_the_bracket_form():
    """When the trailing hex column is truncated for a long path, the DSO[+offset] form
    still carries it. That is the only symbol a stripped image gets."""
    table = ("1.0%  10  /very/long/path/to/a/packed/image/VHx1KJM  "
             "VHx1KJM[+3cba3f8]\n")
    d = FakeProf({"--sort dso,symbol,vaddr_in_file": table})
    rows = report_vaddr(d, "/x.data")
    assert rows[0][0] == 0x3cba3f8, rows


def test_report_vaddr_raises_on_a_report_with_no_rows():
    d = FakeProf({"--sort dso,symbol,vaddr_in_file": "simpleperf E: bad file\n"})
    with pytest.raises(ProfileError, match="no rows"):
        report_vaddr(d, "/x.data")


def test_report_vaddr_does_not_use_stdio():
    """--stdio does not exist on this build: "Unknown option --stdio", one line, which
    the parser reported as an empty report. The same command without it is 6672 lines."""
    d = FakeProf({"--sort dso,symbol,vaddr_in_file": REPORT_TABLE})
    report_vaddr(d, "/x.data")
    assert "--stdio" not in d.last(), d.last()


# ==========================================================================
# callchain parsing.
# ==========================================================================

def _parse_chain(text):
    """The REAL parser, not a copy of it.

    This used to be a reimplementation "so the test does not import the thing it is
    testing", and it carried the identical defect: the leaf's `file` and `symbol` were
    stored only under `rec["leaf"]`, never mirrored to the flat keys every consumer reads.
    So the copy agreed with the buggy original, 41 tests passed, and the bug shipped.

    A reimplementation is not independence. It is a second chance to be wrong in the same
    way, which is what happened. This now calls profile._records_chain() through a fake
    device and asserts on what the production code actually produces.
    """
    from hooker import profile as _p

    class _Fake:
        def sh(self, cmd, timeout=300):
            return text

    return _p._records_chain(_Fake(), "ignored")


def test_callchain_frames_are_parsed_innermost_first():
    recs = _parse_chain(SAMPLE_WITH_CHAIN)
    assert len(recs) == 1
    chain = recs[0]["callchain"]
    assert [f["symbol"] for f in chain] == ["main", "__libc_init"], chain
    assert recs[0]["leaf"]["symbol"] == "victim", "the leaf keeps its own fields"
    assert recs[0]["thread_id"] == "10920", "the scalar fields still parse"


def test_leaf_file_and_symbol_are_mirrored_to_the_flat_keys():
    """The bug that shipped: only vaddr_in_file was mirrored to a flat key.

    _bucket(), callers_of() and _chain_for() all read `rec["file"]`. With the mirror
    missing, a chain recording gave 31107 records that looked file-less on the device,
    and callers_of() answered samples=0 for an address hot_pcs() had counted at 433 --
    a zero that reads exactly like the real answer.
    """
    recs = _parse_chain(SAMPLE_WITH_CHAIN)
    leaf = recs[0]
    assert leaf["file"] == "/data/local/tmp/pt_spin", (
        "flat 'file' is what module_bases() and callers_of() look up; without it every "
        "chain-parsed sample falls out of attribution")
    assert leaf["symbol"] == "victim", "flat 'symbol' likewise"
    assert leaf["leaf"]["file"] == leaf["file"], "the grouped view stays consistent"
    assert leaf["vaddr_in_file"] == "1a58", "the flat offset was already mirrored"


def test_a_chain_recording_attributes_samples_rather_than_reporting_none():
    """End-to-end: a record must resolve through module_bases() to an address.

    This is the control for the bug above. It is not enough that the parser returns the
    right string -- the whole point is that some other function can USE it.
    """
    from hooker import profile as _p

    class _Fake:
        def sh(self, cmd, timeout=300):
            return SAMPLE_WITH_CHAIN

    recs = _p._records_chain(_Fake(), "ignored")
    assert recs
    bases = {"/data/local/tmp/pt_spin": 0x400000}
    got = [bases[r["file"]] + int(r["vaddr_in_file"], 16) for r in recs
           if r.get("file") in bases]
    assert got == [0x400000 + 0x1A58], (
        "no sample resolved to an address, which callers_of() reports as samples=0")


def test_a_record_without_show_callchain_has_no_chain_key():
    """The default invocation emits ZERO callchain blocks -- measured 0 in 107396 lines
    from a binary with frame pointers. An absent key must not become an empty list that
    reads as 'nothing calls this'."""
    recs = _parse_chain(SAMPLE_TAIL)
    assert "callchain" not in recs[0], recs[0]


def test_the_leaf_offset_is_parsed_without_an_0x_prefix():
    """`vaddr_in_file: 1a58` -- hex, no prefix. Two regexes requiring 0x reported zero
    samples against a 302797-line dump."""
    recs = _parse_chain(SAMPLE_TAIL)
    assert recs[0]["vaddr_in_file"] == "1a58"
    assert int(recs[0]["vaddr_in_file"], 16) == 0x1a58


# ==========================================================================
# HotRegionHunter.
# ==========================================================================

def test_cluster_groups_addresses_within_the_span():
    """The engine's hot window is 312 bytes; without clustering 46 scattered addresses
    arrive as 46 findings."""
    groups = _cluster([(0x1000, 10), (0x1010, 5), (0x2000, 8), (0x2010, 3)])
    assert len(groups) == 2, groups
    assert len(groups[0]) == 2 and len(groups[1]) == 2


def test_cluster_separates_regions_far_apart():
    """A libc address 4MB from the engine must never be one finding with it."""
    groups = _cluster([(0x1000, 10), (0x400000, 99)])
    assert len(groups) == 2


def test_cluster_of_nothing_is_nothing():
    assert _cluster([]) == []


def test_hunt_refuses_to_verify_without_a_control():
    """A breakpoint count of zero is ambiguous between 'cold code' and 'broken probe',
    and that ambiguity had a 66MB engine reported as never executing."""
    h = HotRegionHunter(FakeProf(), 1)
    with pytest.raises(ValueError, match="needs a control"):
        h.hunt(secs=1, verify=True)


def test_hunt_raises_when_the_control_is_silent():
    """The control gates the candidates: if it did not fire, every zero below would be a
    fact about the probe rather than about the target."""

    class Silent(FakeProf):
        def probe(self, tid, addrs, secs=6):
            return {a: 0 for a in addrs}

    h = HotRegionHunter(Silent(), 1)
    with pytest.raises(Exception) as e:
        h.verify([], control=(1, 0x1000), secs=2)
    assert "control" in str(e.value).lower(), str(e.value)


def test_verify_marks_a_region_verified_only_when_something_traps():
    class Counting(FakeProf):
        def probe(self, tid, addrs, secs=6):
            # The CONTROL must fire, or verify() refuses -- which is the behaviour the
            # next test asserts. A fake that answered -1 for everything made the refusal
            # look like a failure of verify() rather than of the fixture.
            return {a: (99 if a == 0x2000 else (7 if a == 0x1000 else -1))
                    for a in addrs}

    from hooker.hunter import HotRegion
    h = HotRegionHunter(Counting(), 1)
    r = HotRegion(addresses=[(0x1000, 5), (0x1004, 5)], events=["cpu-cycles"],
                  total_samples=10, per_event={}, tid=1)
    h.verify([r], control=(1, 0x2000), secs=2)
    assert r.verified is True
    assert r.traps[0x1000] == 7 and r.traps[0x1004] == -1


def test_busy_thread_uses_a_delta_not_cumulative_time():
    """A long-lived thread accumulates ticks whether or not it is running the game now,
    and ranking by cumulative time names a thread that is not the one executing engine
    code. The delta answers 'running now', which is the question."""

    class Drifting(FakeProf):
        def __init__(self):
            super().__init__()
            self.passes = 0

        def tasks(self, pid):
            return ["100", "200"]

        def sh(self, cmd, timeout=60):
            self.commands.append(cmd)
            # A real /proc/<tid>/stat line. The comm field is "(name)" and can contain
            # spaces and parens, so the parse splits after the LAST ')' -- a fixture
            # without that parenthesis is skipped entirely, which is how this test first
            # failed with "no thread reported a stat line".
            # 100: never accumulates. 200: accumulates while idling. Only 100 is WORKING,
            # so a cumulative ranking would name 200 and a delta names 100.
            # COUNT PER PASS, not per thread. busy_thread() walks every thread, so a
            # counter flipped inside the per-thread loop puts thread 200 in the second
            # pass and thread 100 in the first -- and then the test measures a delta
            # across threads instead of across time, which passes or fails for reasons
            # that have nothing to do with what it claims to check.
            if "/task/" in cmd and "/stat" in cmd:
                t = cmd.split("/task/")[1].split("/")[0]
                second = self.passes > 0
                self.passes += 1
                if second:
                    ut, st = ("10", "10") if t == "100" else ("5001", "5001")
                else:
                    ut, st = ("10", "10") if t == "100" else ("5000", "5000")
                comm = "worker" if t == "100" else "idle"
                # The REAL /proc/<tid>/stat layout after the comm field. utime and stime
                # are at index 11 and 12 of THIS split and only this one -- the same trap
                # as `cut -d' ' -f12`, which read majflt and ranked every thread by major
                # page faults.
                return (f"1000 ({comm}) S 1 1 1 0 0 0 0 0 0 "
                        f"{ut} {st} 0 0 20 0 1 0 12345")
            return ""

    h = HotRegionHunter(Drifting(), 1)
    assert h.busy_thread(secs=0) == 100, "the delta picks the running thread"


# ==========================================================================
# SymbolResolver.
# ==========================================================================

class FakeDump:
    """A device whose memory read returns real bytes, for the resolver's scans."""

    def __init__(self, data, maps=MAPS):
        self.data = data
        self.maps = maps
        self.commands = []

    def sh(self, cmd, timeout=60):
        self.commands.append(cmd)
        if "maps" in cmd:
            return self.maps
        return ""


def _arm64(words):
    return b"".join(struct.pack("<I", w) for w in words)


def test_prologue_scan_finds_a_stp_frame_pointer_prologue():
    body = bytearray(0x1000)
    # stp x29, x30, [sp, #-32]!  at offset 0x40
    struct.pack_into("<I", body, 0x40, 0xA9BF7BFD)
    body += b"\x00" * 0x100
    r = SymbolResolver.__new__(SymbolResolver)
    r.device = FakeDump(bytes(body))
    r.pid = "1"
    r.local = "/dev/null"
    r.mapping = (0x773544B000, 0x773544B000 + len(body), "r-xp", "engine (deleted)")
    r.elf = None
    # An unreadable dump RAISES, because "could not look" and "found nothing" are
    # different findings and collapsing them is the shape this project keeps undoing. A
    # FileNotFoundError three frames up names neither; ResolveError names both.
    r.local = "/nonexistent/never"
    with pytest.raises(ResolveError, match="cannot read"):
        r.prologue_scan(r.mapping[0] + 0x10)

    import tempfile, os
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(bytes(body))
        path = f.name
    r.local = path
    try:
        got = r.prologue_scan(r.mapping[0] + 0x80)
        assert got["entry"] == r.mapping[0] + 0x40, got
        assert got["bytes_back"] == 0x40, got
        # confidence is "low" at exactly 0x40: the threshold is dist < 0x40 for medium, so
        # 0x40 itself falls to low. That boundary is the point -- a prologue a whole
        # function-length away is a resemblance, not an entry point.
        assert got["confidence"] == "low", got
    finally:
        os.unlink(path)


def test_prologue_scan_reports_no_prologue_rather_than_guessing():
    import tempfile, os
    body = b"\x1f\x20\x03\xd5" * 64        # nop-equivalent words, no prologue
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(body)
        path = f.name
    r = SymbolResolver.__new__(SymbolResolver)
    r.device = FakeDump(body)
    r.pid = "1"
    r.local = path
    r.mapping = (0x1000, 0x1000 + len(body), "r-xp", "x")
    try:
        got = r.prologue_scan(0x1080)
        assert got["entry"] is None, got
        assert "no arm64 prologue" in got["why"], got
    finally:
        os.unlink(path)


def test_addr_to_offset_refuses_an_address_outside_the_mapping():
    r = SymbolResolver.__new__(SymbolResolver)
    r.mapping = (0x773544B000, 0x773973D000, "r-xp", "engine")
    assert r.addr_to_offset(0x77391053F8) == 0x3CBA3F8
    with pytest.raises(ResolveError, match="outside the dumped mapping"):
        r.addr_to_offset(0x773544A000)


def test_facts_report_a_packer_image_honestly():
    """The whole reason SymbolResolver disassembly-exists: this image has no usable
    sections and no reachable symbol table, and saying so is what stops a caller reading
    a missing name as a missing function."""
    import tempfile, os
    # ELF64 DYN, machine 183 (arm64), 9 phdrs, shoff past EOF
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 2                     # 64-bit
    hdr[5] = 1                     # little endian
    # The 13 fields, in the order "<HHIQQQIHHHHHH" expects. Getting this list wrong
    # shifted every value after it: e_phentsize came out 9 and e_phnum 56, so the parser
    # read 9*9=81 bytes as nine headers and ran off the end. e_phentsize is 56, the real
    # Elf64_Phdr size, matching the 56-byte entries the body below builds.
    #
    #   e_type e_machine e_version e_entry e_phoff e_shoff e_flags e_ehsize
    #   e_phentsize e_phnum e_shentsize e_shnum e_shstrndx
    struct.pack_into("<HHIQQQIHHHHHH", hdr, 16,
                     3, 183, 1, 0, 64, 0x5198800, 0, 64,
                     56, 9, 64, 29, 0)
    body = bytes(hdr) + b"\x00" * (9 * 56) + b"\x00" * 0x1000
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(body)
        path = f.name
    try:
        f2 = SymbolResolver._parse_elf(path)
        assert f2["sections_usable"] is False, "shoff is past EOF by design"
        assert f2["machine"] == 183 and f2["type"] == 3
    finally:
        os.unlink(path)


def test_facts_reject_a_file_that_is_not_an_elf():
    import tempfile, os
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(b"NOTANELF" + b"\x00" * 128)
        path = f.name
    try:
        with pytest.raises(ResolveError, match="ELF magic"):
            SymbolResolver._parse_elf(path)
    finally:
        os.unlink(path)


def test_disassembly_requires_a_dump_first():
    r = SymbolResolver.__new__(SymbolResolver)
    r.mapping = None
    with pytest.raises(ResolveError, match="dump\\(\\) first"):
        r.disassemble(0x1000)


def test_find_mapping_honours_the_deleted_filter():
    d = FakeProf({"/proc/": MAPS})
    r = SymbolResolver(d, 1)
    got = r.find_mapping(over_mb=30, deleted=True)
    assert got is not None and "VHx1KJM" in got[3], got
    assert r.find_mapping(over_mb=300, deleted=True) is None, "the size floor must apply"
