"""Regression tests for the failure paths the feature tests did not cover.

Each of these guards a way the new scanning / patching / thread code could report a
fact it does not have -- the failure this project has hit repeatedly.
"""
import os
import struct
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from hooker.memory import Memory, parse_aob
from hooker.transport import SocketTransport, HK_MAGIC, STATUS_OK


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

def _fake_sock(timeout_seen, reply_payload):
    """A socket real enough for _send_recv, which is the layer the timeout is applied
    at. Stubbing _send_recv itself would make the test assert its own stub was called --
    the bug lived in exactly the code the stub replaces."""
    class Sock:
        def __init__(self):
            self.timeout = 15.0
            self.rbuf = b""

        def settimeout(self, v):
            timeout_seen.append(v)
            self.timeout = v

        def gettimeout(self):
            return self.timeout

        def sendall(self, b):
            _magic, cmd, _st, seq, _ln = struct.unpack("<IHHII", b[:16])
            self.rbuf += struct.pack("<IHHII", HK_MAGIC, cmd, STATUS_OK, seq,
                                     len(reply_payload)) + reply_payload

        def recv(self, n):
            out, self.rbuf = self.rbuf[:n], self.rbuf[n:]
            return out

        def close(self):
            pass

    return Sock()


def _scan_transport(seen, payload):
    t = SocketTransport.__new__(SocketTransport)
    t._adb, t.serial, t.port, t.sukey = ["true"], "", 0, ""
    t.auto_start, t._seq, t._forwarded = False, 1, True
    t._lock = threading.RLock()
    t._sock = _fake_sock(seen, payload)
    return t


def _hdr(cmd, status, seq, payload=b""):
    return struct.pack("<IHHII", HK_MAGIC, cmd, status, seq, len(payload)) + payload


def test_a_full_heap_scan_is_not_killed_by_the_15s_socket_default():
    """3410 MB readable at 37 MB/s is ~92 s. On the socket default every full scan died
    at 15 s with ConnectionError, which reads as 'the daemon dropped' and as zero hits.
    """
    seen = []
    t = _scan_transport(seen, struct.pack("<Q", 0x1234))
    assert t.mem_scan(1234, pattern=b"\x14\x00\x00\x14") == [0x1234]
    assert None in seen, "a scan must not inherit the 15 s request deadline"
    assert t._sock.timeout == 15.0, "the caller's socket setting must be restored"


def test_a_cold_socket_still_gets_the_request_timeout():
    """connect() creates the socket and sets 15 s. A mem_scan issued FIRST used to set
    its deadline on the None it saw BEFORE connecting, so the very first request of a
    session kept 15 s -- the case the deadline exists for."""
    seen = []
    t = _scan_transport(seen, struct.pack("<Q", 0x1234))
    t._sock = None
    t.connect = lambda: (setattr(t, "_sock", _fake_sock(seen, struct.pack("<Q", 0x1234))),
                         True)[1]

    assert t.mem_scan(1234, pattern=b"\x14\x00\x00\x14") == [0x1234]
    assert seen and seen[0] is None, (
        "the scan's deadline was applied to the pre-connect None socket and lost")


# ---------------------------------------------------------------- swap-backed ranges

def test_a_whole_process_scan_skips_swap_backed_ranges():
    """pread64 on an "r--s"/"rw-s" mapping FAULTS EVERY PAGE IN FROM SWAP, so a
    whole-process scan stops being a read and becomes a swap-in of hundreds of MB.
    Measured live: systemui carries 806 MB of its 2191 MB readable space swap-backed,
    and a full sweep of the game (3410 MB) pulled the phone into LMK -- ~25 processes
    killed, the game among them.

    No hookable code lives in a swapped-out page: .text is file-backed and resident.
    """
    from hooker.transport import AdbTransport

    maps = """\
1000-2000 r--p 00000000 00:00 0 /system/lib64/libc.so
2000-3000 r-xp 00001000 00:00 0 /system/lib64/libc.so
3000-4000 r--s 00000000 00:00 0 [anon:swap-thing]
4000-5000 rw-s 00000000 00:00 0 /dev/ashmem/foo
5000-6000 rw-p 00000000 00:00 0 [heap]
"""
    t = AdbTransport(adb_cmd=["true"], sh_func=lambda cmd, **k: maps)

    seen = []
    real_read = AdbTransport.read_mem

    def spy(self, pid, addr, n):
        seen.append(addr)
        return b"\x00" * n
    AdbTransport.read_mem = spy
    try:
        t.mem_scan(1234, pattern=b"\xaa\xbb", max_hits=1)
    finally:
        AdbTransport.read_mem = real_read

    assert seen, "the scan read nothing at all"
    for addr in seen:
        assert not (0x3000 <= addr < 0x5000), (
            f"scanned {addr:#x}, which is inside a swap-backed mapping")
    assert any(0x1000 <= a < 0x3000 for a in seen), (
        "the scan never touched the ordinary readable ranges")
    assert any(0x5000 <= a < 0x6000 for a in seen), (
        "the scan never touched the heap")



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


# ---------------------------------------------------------------- chase_check

def test_chase_check_imports_predict_shot_at_module_level():
    """`import predict_shot as P` used to sit inside the try: at the bottom, while
    line 59 called P.renderer_tids -- so the check died with NameError before the
    import line was ever reached."""
    import ast, os
    p = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "checks", "chase_check.py")
    tree = ast.parse(open(p).read())
    module_imports = {(a.asname or a.name) for n in tree.body
                      if isinstance(n, ast.Import) for a in n.names}
    assert "P" in module_imports, "P must be imported at module level, not inside try:"


def test_patch_guard_fails_closed_when_maps_cannot_be_read():
    """A guard that defaults to permissive when its evidence is missing is the silent
    failure this project keeps hitting. Unreadable maps, and an address in no mapping
    at all, must both refuse."""
    class Dev:
        def __init__(self, maps):
            self.maps = maps
            self.writes = []

        def sh(self, cmd, **k):
            return self.maps

        def read_mem(self, p, a, n):
            return b"\xaa" * n

        def write_mem(self, p, a, d):
            self.writes.append(a)

    for maps in ("", "1000-2000 rw-p 0000 00:00 0\n"):
        dev = Dev(maps)
        mem = Memory(dev).bind(1)
        mem.protect = lambda *a, **k: 0
        with pytest.raises(RuntimeError):
            mem.patch_insn(0x7F00000010, 0xD503201F)
        assert dev.writes == [], f"wrote with maps={maps!r}"


def test_a_timeout_mid_request_closes_the_stream():
    """Once a request has been written, a timeout leaves its reply still inbound, so the
    socket's position in the stream is unknown. Keeping it open means the next request
    reads the previous one's answer. The seq check only catches that when the numbers
    differ, which is not a guarantee."""
    from hooker.transport import SocketTransport

    class Sock:
        def __init__(self):
            self.timeout = 15.0
            self.closed = False
            self.sent = 0

        def settimeout(self, t):
            self.timeout = t

        def gettimeout(self):
            return self.timeout

        def sendall(self, b):
            self.sent += 1

        def recv(self, n):
            raise TimeoutError("timed out")

        def close(self):
            self.closed = True

    t = SocketTransport(adb_cmd=["true"], auto_start=False)
    t._forwarded = True
    sock = Sock()
    t._sock = sock

    with pytest.raises(TimeoutError):
        t.sh("echo hi")
    assert sock.closed is True, "a stream left in an unknown position must be dropped"


def test_fork_cannot_be_injected_through_the_call_primitive():
    """A forked child of this process cannot run libc code, and no tracer here sets
    PTRACE_O_TRACEFORK. Both were measured: the child faulted at 0 with SIGSEGV reset
    to SIG_DFL, and the traced MCRenderer thread was left wedged -- the app died twice.

    The refusal must live in the Python layer so the daemon fast path cannot skip it.
    """
    import hooker

    c = hooker.Call(pid=1, tid=2)
    for name in ("fork", "vfork", "clone"):
        try:
            c.call(0xDEAD, [], func_name=name)
        except hooker.CallError as e:
            assert "PTRACE_O_TRACEFORK" in str(e), (
                "the refusal must name the reason, not just decline")
        else:
            raise AssertionError("%s was allowed through" % name)

    # and the device-side probe refuses independently (it is what the daemon path runs)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    src = open(os.path.join(root, "src", "pt_call.c")).read()
    assert "call_is_fork(func)" in src
    assert '"--func-name"' in src


def test_call_step_probe_never_invents_engine_arguments():
    """A zero page as step's x0 crashed the game on 2026-10-23 (fault addr 0x40).

    step(engine, shot+0x18, flags) dereferences the engine immediately, so the probe
    must read the engine's OWN arguments off a live gate-check trap -- never allocate
    a "context" and pass it. This checks the source, because the alternative is
    discovering it by losing another game.
    """
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    src = open(os.path.join(root, "probes", "call_step.py")).read()

    assert "live_step_args(" in src, "the probe must read the engine's own arguments"
    assert "STEP_OFF" in src and "0x3a94dd4" in src
    # a fabricated engine object is the exact bug: no calloc'd page may reach step
    for bad in ("calloc(", "malloc(", "[ctx]"):
        assert bad not in src, (
            "%r would fabricate an argument; step needs the engine's own" % bad)
    # it must refuse when the scanned step is not where the dump says
    assert "REFUSING: the scanned step" in src
    # and it must refuse a stale tid rather than SEIZE a dead one
    assert "is no longer a MCRenderer thread" in src


def test_live_step_args_reads_the_gate_check_not_the_entry():
    """At the entry x20 has not been set yet (`mov x20, x0` is at +0x34); by the gate
    check at +0x7c both x20 and x22 are live."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    src = open(os.path.join(root, "probes", "call_step.py")).read()
    assert "step + 0x7c" in src
