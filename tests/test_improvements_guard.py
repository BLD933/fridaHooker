"""Regression tests for the failure paths the feature tests did not cover.

Each of these guards a way the new scanning / patching / thread code could report a
fact it does not have -- the failure this project has hit repeatedly.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from hooker.memory import Memory, parse_aob
from hooker.transport import SocketTransport, HK_MAGIC, CMD_MEM_SCAN, STATUS_OK


# ---------------------------------------------------------------- AOB parsing

def test_spaceless_aob_with_wildcards_parses():
    """'4889??2408' used to be ONE token that int(tok,16) choked on, so a spaceless
    pattern raised instead of scanning."""
    pat, mask = parse_aob("4889??2408")
    assert pat == bytes([0x48, 0x89, 0x00, 0x24, 0x08])
    assert mask == bytes([0xFF, 0xFF, 0x00, 0xFF, 0xFF])


def test_hex_without_spaces_is_hex_not_ascii():
    """'AAAA' is 0xAA 0xAA, not four ASCII bytes. The old code tried bytes.fromhex
    and fell back to utf-8, so the same string meant two different searches."""
    pat, mask = parse_aob("AAAA")
    assert pat == b"\xaa\xaa"
    assert mask == b"\xff\xff"


def test_ambiguous_count_aob_is_an_error_not_a_guess():
    for bad in ("abc", "hello world"):
        with pytest.raises(ValueError):
            parse_aob(bad)


def test_xx_wildcard_variants():
    assert parse_aob("48 xx 5c") == (b"\x48\x00\x5c", b"\xff\x00\xff")
    assert parse_aob("48xx5c") == (b"\x48\x00\x5c", b"\xff\x00\xff")


# ---------------------------------------------------------------- mem_scan timeout

def _scan_transport(timeout_seen, replies):
    class Sock:
        def __init__(self):
            self.timeout = 15.0

        def settimeout(self, t):
            timeout_seen.append(t)
            self.timeout = t

        def gettimeout(self):
            return self.timeout

        def close(self):
            pass

    class T(SocketTransport):
        def __init__(self):
            self._adb = ["true"]
            self.serial = ""
            self.port = 0
            self.sukey = ""
            self.auto_start = False
            self._sock = Sock()
            self._seq = 1
            self._forwarded = True
            self._replies = list(replies)

        def _send_recv(self, cmd, payload=b""):
            return self._replies.pop(0)

    return T()


def _hdr(cmd, status, seq, payload=b""):
    return struct.pack("<IHHII", HK_MAGIC, cmd, status, seq, len(payload)) + payload


def test_a_full_heap_scan_is_not_killed_by_the_15s_socket_default():
    """3410 MB readable at 37 MB/s is ~92 s. On the socket default every full scan died
    at 15 s with ConnectionError, which reads as 'the daemon dropped' and as zero hits."""
    seen = []
    t = _scan_transport(seen, [(STATUS_OK, struct.pack("<Q", 0x1234))])
    hits = t.mem_scan(1234, pattern=b"\x14\x00\x00\x14")
    assert hits == [0x1234]
    assert seen[0] is None, "a scan must not inherit the 15 s request deadline"
    assert t._sock.timeout == 15.0, "the caller's socket setting must be restored"


# ---------------------------------------------------------------- patch guard

class _MapsDevice:
    def __init__(self, maps):
        self._maps = maps
        self.writes = []

    def sh(self, cmd, **k):
        return self._maps

    def read_mem(self, pid, addr, n):
        return b"\xaa" * n

    def write_mem(self, pid, addr, data):
        self.writes.append((addr, data))


FILE_TEXT = "5bd2275000-5bd2276000 r-xp 00000000 fc:2d 135987 /data/app/lib.so\n"
ANON_RWX = "7f00000000-7f00001000 rwxp 00000000 00:00 0\n"


def test_patch_insn_refuses_file_backed_text():
    """Writing a file-backed executable page is the route that makes AppDome kill the
    process ('security threat detected'). It must not be one call away."""
    dev = _MapsDevice(FILE_TEXT)
    mem = Memory(dev).bind(1)
    with pytest.raises(RuntimeError, match="file-backed executable"):
        mem.patch_insn(0x5BD2275100, 0xD503201F)
    assert dev.writes == []


def test_patch_insn_allows_an_anonymous_page():
    dev = _MapsDevice(ANON_RWX)
    mem = Memory(dev).bind(1)
    mem.protect = lambda *a, **k: 0            # do not need the real mprotect here
    mem.patch_insn(0x7F00000010, 0xD503201F)
    assert dev.writes and dev.writes[0][0] == 0x7F00000010


# ---------------------------------------------------------------- thread enumeration

def test_thread_tids_come_from_the_file_that_carries_the_name():
    """The tid and the name must be read from the SAME path. Zipping `ls` order with a
    separate `cat` of the glob order mislabels every row after a thread that exits
    between the two commands -- measured 81 of 295 rows wrong on the live game."""
    from hooker.watch import ThreadWatcher

    class Dev:
        def sh(self, cmd, **k):
            assert "awk" in cmd, "one pass, not a fork per thread"
            assert "FILENAME" in cmd, "the tid must come from the path being read"
            return "24004 MCRenderer\n23535 RenderThread\n24025 Thread-18180\n"

    class W:
        device = Dev()

    ths = ThreadWatcher(W(), 1).list_threads()
    assert [(t.tid, t.comm) for t in ths] == [
        (23535, "RenderThread"), (24004, "MCRenderer"), (24025, "Thread-18180")]


def test_thread_enumeration_is_not_one_fork_per_thread():
    """296 forks took 9.4 s per call, and sample_pool then samples serially on top."""
    from hooker.watch import ThreadWatcher

    class Dev:
        def sh(self, cmd, **k):
            assert "; do" not in cmd.split("awk")[0], "no per-thread shell loop"
            return ""

    class W:
        device = Dev()

    ThreadWatcher(W(), 1).list_threads()


# ---------------------------------------------------------------- scan size

def test_a_scan_of_nothing_is_refused_not_sent():
    """An empty pattern matches every offset, so the daemon would return the first
    max_hits addresses of the process -- plausible-looking garbage."""
    class Dev:
        def mem_scan(self, *a, **k):
            raise AssertionError("must not reach the device")

    mem = Memory(Dev()).bind(1)
    with pytest.raises(ValueError):
        mem.scan("")
