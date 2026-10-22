"""Unit tests for SocketTransport, AdbTransport, and protocol framing."""
import os
import socket
import struct
import sys
import threading
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hooker.transport import (
    BaseTransport, SocketTransport, AdbTransport,
    HK_MAGIC, CMD_PING, CMD_READ_MEM, CMD_WRITE_MEM,
    CMD_SCAN_GADGET, CMD_CALL, CMD_SH, CMD_READ_FPSIMD,
    STATUS_OK, STATUS_ERR, STATUS_NOTFOUND,
    FpsimdResult, parse_fpsimd
)
from hooker.device import Device


class MockHookerdServer:
    """A lightweight mock of hookerd's binary protocol running on a local TCP port."""

    def __init__(self):
        self.server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_sock.bind(("127.0.0.1", 0))
        self.port = self.server_sock.getsockname()[1]
        self.server_sock.listen(1)
        self.running = True
        self.received_cmds = []
        self.memory_store = {
            (1234, 0x1000): b"HELLO_HOOKERD_MEM\x00\x00\x00",
        }
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while self.running:
            try:
                client, _ = self.server_sock.accept()
            except OSError:
                break
            client.settimeout(5.0)
            while self.running:
                try:
                    hdr_bytes = self._recv_all(client, 16)
                    if not hdr_bytes:
                        break
                    magic, cmd, status, seq, length = struct.unpack("<IHHII", hdr_bytes)
                    self.received_cmds.append(cmd)
                    payload = self._recv_all(client, length) if length > 0 else b""

                    if cmd == CMD_PING:
                        resp = b"PONG:hookerd:v1.0"
                        self._send_resp(client, cmd, STATUS_OK, seq, resp)
                    elif cmd == CMD_READ_MEM:
                        pid, addr, count = struct.unpack("<IQI", payload)
                        key = (pid, addr)
                        data = self.memory_store.get(key, b"\x00" * count)
                        if len(data) >= count:
                            self._send_resp(client, cmd, STATUS_OK, seq, data[:count])
                        else:
                            self._send_resp(client, cmd, STATUS_ERR, seq, b"")
                    elif cmd == CMD_WRITE_MEM:
                        pid, addr, count = struct.unpack("<IQI", payload[:16])
                        data = payload[16:16 + count]
                        self.memory_store[(pid, addr)] = data
                        self._send_resp(client, cmd, STATUS_OK, seq, struct.pack("<I", count))
                    elif cmd == CMD_SCAN_GADGET:
                        pid, word, lo, hi = struct.unpack("<IIQQ", payload)
                        # Mock finding gadget at 0x78910000
                        gadget_addr = 0x78910000
                        self._send_resp(client, cmd, STATUS_OK, seq, struct.pack("<Q", gadget_addr))
                    elif cmd == CMD_CALL:
                        pid, tid, func, gadget, num_args = struct.unpack("<IIQQI", payload[:28])
                        # Return x0=42, d0=3.14159
                        resp_data = struct.pack("<Qd", 42, 3.14159)
                        self._send_resp(client, cmd, STATUS_OK, seq, resp_data)
                    elif cmd == CMD_SH:
                        cmd_str = payload.decode()
                        out = f"output_of:{cmd_str}".encode()
                        self._send_resp(client, cmd, STATUS_OK, seq, out)
                    elif cmd == CMD_READ_FPSIMD:
                        pid, tid = struct.unpack("<II", payload[:8])
                        fpsimd_buf = bytearray(528)
                        for reg_idx in range(32):
                            struct.pack_into("<d", fpsimd_buf, reg_idx * 16, float(100.0 + reg_idx))
                        struct.pack_into("<II", fpsimd_buf, 512, 0x12345678, 0x9abcdef0)
                        self._send_resp(client, cmd, STATUS_OK, seq, bytes(fpsimd_buf))
                    else:
                        self._send_resp(client, cmd, STATUS_ERR, seq, b"")
                except Exception:
                    break
            client.close()

    def _recv_all(self, sock, count):
        buf = bytearray()
        while len(buf) < count:
            chunk = sock.recv(count - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    def _send_resp(self, sock, cmd, status, seq, payload):
        hdr = struct.pack("<IHHII", HK_MAGIC, cmd, status, seq, len(payload))
        sock.sendall(hdr + payload)

    def close(self):
        self.running = False
        try:
            self.server_sock.close()
        except Exception:
            pass


@pytest.fixture
def mock_server():
    server = MockHookerdServer()
    yield server
    server.close()


def test_socket_transport_ping_and_connect(mock_server):
    transport = SocketTransport(adb_cmd=["echo"], port=mock_server.port, auto_start=False)
    # Bypass adb forward for mock localhost test
    transport._forwarded = True
    assert transport.connect() is True
    assert CMD_PING in mock_server.received_cmds
    transport.close()


def test_socket_transport_read_mem(mock_server):
    transport = SocketTransport(adb_cmd=["echo"], port=mock_server.port, auto_start=False)
    transport._forwarded = True
    assert transport.connect() is True

    # Read existing memory
    data = transport.read_mem(1234, 0x1000, 17)
    assert data == b"HELLO_HOOKERD_MEM"
    transport.close()


def test_socket_transport_write_mem(mock_server):
    transport = SocketTransport(adb_cmd=["echo"], port=mock_server.port, auto_start=False)
    transport._forwarded = True
    assert transport.connect() is True

    transport.write_mem(1234, 0x2000, b"TEST_WRITE_BYTES")
    assert mock_server.memory_store[(1234, 0x2000)] == b"TEST_WRITE_BYTES"

    # Read it back
    data = transport.read_mem(1234, 0x2000, 16)
    assert data == b"TEST_WRITE_BYTES"
    transport.close()


def test_socket_transport_scan_gadget(mock_server):
    transport = SocketTransport(adb_cmd=["echo"], port=mock_server.port, auto_start=False)
    transport._forwarded = True
    assert transport.connect() is True

    addr = transport.scan_gadget(1234, word=0x14000000, lo=0x70000000, hi=0x80000000)
    assert addr == 0x78910000
    transport.close()


def test_socket_transport_call_func(mock_server):
    transport = SocketTransport(adb_cmd=["echo"], port=mock_server.port, auto_start=False)
    transport._forwarded = True
    assert transport.connect() is True

    x0, d0 = transport.call_func(1234, 1235, func=0x1234000, gadget=0x78910000, args=(1, 2))
    assert x0 == 42
    assert abs(d0 - 3.14159) < 1e-4
    transport.close()


def test_socket_transport_sh(mock_server):
    transport = SocketTransport(adb_cmd=["echo"], port=mock_server.port, auto_start=False)
    transport._forwarded = True
    assert transport.connect() is True

    out = transport.sh("ls -la")
    assert out == "output_of:ls -la"
    transport.close()


def test_device_with_socket_transport(mock_server):
    dev = Device(serial="test_serial", check_device=False, transport_mode="socket")
    sock_t = SocketTransport(adb_cmd=["echo"], port=mock_server.port, auto_start=False)
    sock_t._forwarded = True
    assert sock_t.connect() is True
    dev._transport = sock_t

    # read_mem delegates to transport
    data = dev.read_mem(1234, 0x1000, 5)
    assert data == b"HELLO"

    # write_mem delegates to transport
    dev.write_mem(1234, 0x3000, b"DEV_WRITE")
    assert mock_server.memory_store[(1234, 0x3000)] == b"DEV_WRITE"


def test_device_fallback_to_adb():
    # Attempting socket connection on an unused closed port with auto mode falls back to AdbTransport
    dev = Device(serial="test_serial", check_device=False, transport_mode="auto")
    # Setting an unreachable port
    sock_t = SocketTransport(adb_cmd=["echo"], port=65432, auto_start=False)
    sock_t._forwarded = True
    # The property transport should fallback to AdbTransport
    assert isinstance(dev.transport, AdbTransport)


# ---------------------------------------------------------------- failure modes
#
# Every test below guards a way this transport could report a fact it does not have.
# That is the failure this project has hit repeatedly: a probe that reports nothing,
# read as "the engine does not do that".


class _ScriptedServer(MockHookerdServer):
    """A server whose reply to each command the test chooses."""

    def __init__(self, behaviour):
        self.behaviour = behaviour
        super().__init__()


class _RawSocket:
    """A socket whose bytes the test decides, so framing can be tested exactly."""

    def __init__(self, replies):
        self._replies = list(replies)
        self.sent = []
        self.timeout = 15.0
        self.timeout_seen = []      # every settimeout, so a test can check the VALUE USED

    def sendall(self, data):
        self.sent.append(data)

    def recv(self, n):
        if not self._replies:
            raise ConnectionResetError("scripted socket exhausted")
        head = self._replies[0]
        out, self._replies[0] = head[:n], head[n:]
        if not self._replies[0]:
            self._replies.pop(0)
        return out

    def settimeout(self, t):
        self.timeout = t
        self.timeout_seen.append(t)

    def gettimeout(self):
        return self.timeout

    def close(self):
        pass


def _reply(cmd, status, seq, payload=b""):
    return struct.pack("<IHHII", HK_MAGIC, cmd, status, seq, len(payload)) + payload


def _transport_with(sock):
    t = SocketTransport(adb_cmd=["true"], auto_start=False)
    t._forwarded = True
    t._sock = sock
    return t


def test_a_lost_connection_raises_rather_than_reading_as_unmapped():
    """`except Exception: return None` made a dropped daemon look like an unmapped
    address. A probe then reports zero hits and the run is taken as evidence of
    absence -- the exact misreading this project fixed five times over."""
    t = _transport_with(_RawSocket([]))          # closes on the first recv
    try:
        t.read_mem(1234, 0x1000, 8)
        assert False, "a closed connection must not return None"
    except (ConnectionError, ConnectionResetError):
        pass


def test_an_unmapped_read_is_none_and_a_refused_write_raises():
    t = _transport_with(_RawSocket([
        _reply(CMD_READ_MEM, STATUS_ERR, 1),
        _reply(CMD_WRITE_MEM, STATUS_ERR, 2),
    ]))
    assert t.read_mem(1234, 0x10, 8) is None
    try:
        t.write_mem(1234, 0x10, b"ABCD")
        assert False, "a refused write must not pass silently"
    except RuntimeError:
        pass


def test_a_short_read_payload_is_an_error_not_a_short_answer():
    """The daemon sends STATUS_ERR instead of a truncated body, so a length that does
    not match the request is a protocol break -- silently returning fewer bytes would
    shift every field after it in a caller that unpacks the reply."""
    t = _transport_with(_RawSocket([_reply(CMD_READ_MEM, STATUS_OK, 1, b"1234")]))
    try:
        t.read_mem(1234, 0x1000, 64)
        assert False, "a 4-byte answer to a 64-byte read must raise"
    except RuntimeError:
        pass


def test_a_stale_reply_is_rejected_instead_of_answering_the_wrong_question():
    """After a timeout the late reply stays in the stream. Without the seq check the
    NEXT call returns it, so every later read is off by one -- and the numbers look
    perfectly plausible."""
    t = _transport_with(_RawSocket([_reply(CMD_SH, STATUS_OK, 99, b"stale")]))
    try:
        t.sh("echo hi")
        assert False, "a reply with another seq must not be accepted"
    except ConnectionError:
        pass


def test_scan_gadget_reports_not_found_as_none_and_cannot_as_an_exception():
    """call.py falls back to its own host-side scan only when this raises. Returning
    None from a transport that cannot scan made every gadget hunt report "no gadget"
    on the adb path."""
    t = _transport_with(_RawSocket([_reply(CMD_SCAN_GADGET, STATUS_NOTFOUND, 1)]))
    assert t.scan_gadget(1234, 0x14000000, 0x1000, 0x2000) is None

    from hooker.transport import BaseTransport

    class _NoScan(BaseTransport):
        def read_mem(self, *a):
            return None

        def write_mem(self, *a):
            pass

        def sh(self, *a, **k):
            return ""

    try:
        _NoScan().scan_gadget(1234)
        assert False, "a transport that cannot scan must raise, not answer None"
    except NotImplementedError:
        pass


def test_sh_honours_the_callers_timeout():
    """The socket's own timeout is 15 s. A caller asking for 60 used to get 15, so a
    device command that legitimately takes longer read as a dropped daemon."""
    sock = _RawSocket([_reply(CMD_SH, STATUS_OK, 1, b"ok")])
    t = _transport_with(sock)
    assert t.sh("sleep 20", timeout=60) == "ok"
    assert sock.timeout == 15.0, "the caller's timeout must not leak into later calls"


def test_socket_transport_read_fpsimd(mock_server):
    """CMD_READ_FPSIMD unpacks 528 bytes into FpsimdResult with d0..d31, s0..s31, fpsr, fpcr."""
    t = SocketTransport(["adb"], port=mock_server.port, auto_start=False)
    t._forwarded = True
    assert t.connect() is True
    res = t.read_fpsimd(1234, 5678)
    assert res is not None
    assert len(res.d) == 32
    assert len(res.s) == 32
    assert len(res.q) == 32
    assert res.d[0] == 100.0
    assert res.d[1] == 101.0
    assert res["d0"] == 100.0
    assert res["d31"] == 131.0
    assert res.fpsr == 0x12345678
    assert res["fpsr"] == 0x12345678
    assert res.fpcr == 0x9abcdef0
    assert res["fpcr"] == 0x9abcdef0
    assert CMD_READ_FPSIMD in mock_server.received_cmds
    t.close()


def test_fpsimd_result_indexing_and_get():
    """FpsimdResult supports both dict-style indexing and .get() fallback."""
    d = [float(i) for i in range(32)]
    s = [float(i * 10) for i in range(32)]
    q = [b"\xaa" * 16] * 32
    res = FpsimdResult(d=d, s=s, q=q, fpsr=0x1111, fpcr=0x2222)

    assert res["d0"] == 0.0
    assert res["d31"] == 31.0
    assert res["s5"] == 50.0
    assert res["q0"] == b"\xaa" * 16
    assert res["fpsr"] == 0x1111
    assert res["fpcr"] == 0x2222
    assert res.get("d0") == 0.0
    assert res.get("nonexistent", 999) == 999

    with pytest.raises(KeyError):
        _ = res["d32"]

    with pytest.raises(KeyError):
        _ = res["invalid"]


def test_read_fpsimd_error_handling():
    """STATUS_ERR returns None; malformed short payload raises ValueError."""
    # STATUS_ERR returns None
    t = _transport_with(_RawSocket([_reply(CMD_READ_FPSIMD, STATUS_ERR, 1, b"")]))
    assert t.read_fpsimd(1234, 5678) is None

    # short payload
    with pytest.raises(ValueError, match="too short"):
        parse_fpsimd(b"\x00" * 100)




def test_call_func_honours_the_callers_timeout():
    """Call.call() clamps a main-thread call to 3.0 s to stay under the 3.5 s ANR
    watchdog. call_func accepted the argument and never applied it, so the socket
    stayed on its 15 s default -- the clamp existed and did nothing."""
    sock = _RawSocket([_reply(CMD_CALL, STATUS_OK, 1, struct.pack("<Qd", 7, 1.5))])
    t = _transport_with(sock)
    assert t.call_func(1234, 1234, 0x1000, 0x2000, timeout=3.0)[0] == 7
    assert 3.0 in sock.timeout_seen, "the requested timeout never reached the socket"
    assert sock.timeout == 15.0, "the clamp is not a persistent socket setting"
