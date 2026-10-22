"""Unit tests for SocketTransport, AdbTransport, and protocol framing."""
import socket
import struct
import threading
import pytest

from hooker.transport import (
    BaseTransport, SocketTransport, AdbTransport,
    HK_MAGIC, CMD_PING, CMD_READ_MEM, CMD_WRITE_MEM,
    CMD_SCAN_GADGET, CMD_CALL, CMD_SH,
    STATUS_OK, STATUS_ERR, STATUS_NOTFOUND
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
                        pid, tid, func, gadget, num_args = struct.unpack("<IIQQI", payload[:32])
                        # Return x0=42, d0=3.14159
                        resp_data = struct.pack("<Qd", 42, 3.14159)
                        self._send_resp(client, cmd, STATUS_OK, seq, resp_data)
                    elif cmd == CMD_SH:
                        cmd_str = payload.decode()
                        out = f"output_of:{cmd_str}".encode()
                        self._send_resp(client, cmd, STATUS_OK, seq, out)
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
