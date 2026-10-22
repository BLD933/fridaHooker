"""Transport layer for hooker: SocketTransport (hookerd) and AdbTransport fallback.

SocketTransport maintains a persistent TCP stream connected to the device's abstract
socket (@hooker_sock) via `adb forward`. This avoids spawning a host Python subprocess
and re-authenticating with root su for every single memory read or command.

AdbTransport wraps the legacy behavior (adb shell su -c 'sh -s', procread, procwrite)
for systems where hookerd is not deployed or during transition.
"""
import os
import re
import socket
import struct
import subprocess
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass

HK_MAGIC = 0x484B5244  # "HKRD"

CMD_PING = 0x0001
CMD_READ_MEM = 0x0002
CMD_WRITE_MEM = 0x0003
CMD_SCAN_GADGET = 0x0004
CMD_CALL = 0x0005
CMD_SH = 0x0006
CMD_READ_FPSIMD = 0x0007
CMD_MEM_SCAN = 0x0008

STATUS_OK = 0x0000
STATUS_ERR = 0x0001
STATUS_NOTFOUND = 0x0002

DEFAULT_PORT = 19842
ABSTRACT_SOCKET = "hooker_sock"
REMOTE_HOOKERD = "/data/local/tmp/hookerd"
LOCAL_READ = "/tmp/hooker_read.bin"


@dataclass
class FpsimdResult:
    """Floating-point and SIMD registers from ARM64 ptrace NT_PRFPREG (528 bytes).

    Provides structured access to:
      - d[0..31]: 64-bit double precision floats
      - s[0..31]: 32-bit single precision floats
      - q[0..31]: 128-bit raw vector bytes (16 bytes each)
      - fpsr: Floating-point Status Register (uint32)
      - fpcr: Floating-point Control Register (uint32)
      - Dict-like indexing: res["d0"], res["s0"], res["fpsr"], etc.
    """
    d: list[float]
    s: list[float]
    q: list[bytes]
    fpsr: int
    fpcr: int

    def __getitem__(self, item: str):
        if not isinstance(item, str):
            raise KeyError(item)
        k = item.lower()
        if k == "fpsr":
            return self.fpsr
        if k == "fpcr":
            return self.fpcr
        if k.startswith("d") and k[1:].isdigit():
            idx = int(k[1:])
            if 0 <= idx < 32:
                return self.d[idx]
        elif k.startswith("s") and k[1:].isdigit():
            idx = int(k[1:])
            if 0 <= idx < 32:
                return self.s[idx]
        elif k.startswith("q") and k[1:].isdigit():
            idx = int(k[1:])
            if 0 <= idx < 32:
                return self.q[idx]
        raise KeyError(item)

    def get(self, item: str, default=None):
        try:
            return self[item]
        except KeyError:
            return default


def parse_fpsimd(payload: bytes) -> FpsimdResult:
    """Parse 528-byte struct user_fpsimd_state into FpsimdResult."""
    if len(payload) < 520:
        raise ValueError(f"payload too short for user_fpsimd_state: {len(payload)} bytes (need 520+)")
    d_regs = []
    s_regs = []
    q_regs = []
    for i in range(32):
        chunk = payload[i * 16:(i + 1) * 16]
        q_regs.append(chunk)
        d_val = struct.unpack_from("<d", chunk, 0)[0]
        s_val = struct.unpack_from("<f", chunk, 0)[0]
        d_regs.append(d_val)
        s_regs.append(s_val)
    fpsr, fpcr = struct.unpack_from("<II", payload, 512)
    return FpsimdResult(d=d_regs, s=s_regs, q=q_regs, fpsr=fpsr, fpcr=fpcr)



class BaseTransport(ABC):
    """Abstract base transport for target device communication."""

    @abstractmethod
    def read_mem(self, pid, addr: int, n: int) -> bytes | None:
        """Read n bytes from pid at addr. Returns None if unmapped or failed."""
        pass

    @abstractmethod
    def write_mem(self, pid, addr: int, data: bytes) -> None:
        """Write bytes to pid at addr. Raises RuntimeError on failure."""
        pass

    @abstractmethod
    def sh(self, cmd: str, timeout: int = 60, tries: int = 3) -> str:
        """Execute a shell command as root and return stdout."""
        pass

    def scan_gadget(self, pid, word: int = 0x14000000, lo: int = 0, hi: int = 0) -> int | None:
        """Scan the device's own mappings for one word. See the base class.

        Not every transport can do this in-process, and "cannot" must not read as "not
        found": call.py falls back to scanning through read_mem when this raises.
        """
        raise NotImplementedError("scan_gadget is device-side only (hookerd)")

    def call_func(self, pid, tid, func: int, gadget: int, args: tuple = (),
                  fp: bool = False, timeout: float = 15.0) -> tuple[int, float]:
        """Execute a function inside the target. Returns (x0, d0)."""
        raise NotImplementedError("native function call not implemented on this transport")

    def read_fpsimd(self, pid: int, tid: int = 0) -> FpsimdResult | None:
        """Read 528-byte ARM64 NT_PRFPREG state (d0..d31, s0..s31, fpsr, fpcr)."""
        raise NotImplementedError("read_fpsimd is not implemented on this transport")

    def mem_scan(self, pid: int | str, lo: int = 0, hi: int = 0,
                 pattern: bytes = b"", mask: bytes | None = None,
                 max_hits: int = 64) -> list[int]:
        """Scan target process memory for byte pattern. Returns matching virtual addresses."""
        raise NotImplementedError("mem_scan is not implemented on this transport")


class SocketTransport(BaseTransport):
    """High-speed transport using a persistent TCP connection to hookerd via adb forward."""

    def __init__(self, adb_cmd: list, serial: str = "", port: int = DEFAULT_PORT,
                 sukey: str = "", auto_start: bool = True):
        self._adb = list(adb_cmd)
        self.serial = serial
        self.port = port
        self.sukey = sukey
        self.auto_start = auto_start
        self._sock = None
        self._seq = 1
        self._forwarded = False
        self._lock = threading.RLock()

    def _ensure_forward(self) -> bool:
        if self._forwarded:
            return True
        try:
            r = subprocess.run(
                self._adb + ["forward", f"tcp:{self.port}", f"localabstract:{ABSTRACT_SOCKET}"],
                capture_output=True, text=True, timeout=10)
            if r.returncode == 0:
                self._forwarded = True
                return True
        except Exception:
            pass
        return False

    def connect(self) -> bool:
        """Attempt to connect and handshake with hookerd."""
        if self._sock is not None:
            return True
        if not self._ensure_forward():
            return False

        for attempt in range(2):
            try:
                s = socket.create_connection(("127.0.0.1", self.port), timeout=2.0)
                s.settimeout(15.0)
                self._sock = s
                # Ping handshake
                status, payload = self._send_recv(CMD_PING)
                if status == STATUS_OK and b"PONG" in payload:
                    return True
                self.close()
            except (socket.error, OSError):
                self.close()
                if attempt == 0 and self.auto_start:
                    self._start_daemon()
                    time.sleep(0.3)
        return False

    def _start_daemon(self) -> None:
        """Start hookerd on the device if present."""
        try:
            cmd = f"nohup {REMOTE_HOOKERD} >/dev/null 2>&1 &"
            if self.sukey:
                subprocess.run(
                    self._adb + ["shell", "su -c 'sh -s'"],
                    input=f"{self.sukey}\n{cmd}\n",
                    capture_output=True, text=True, timeout=10)
            else:
                subprocess.run(self._adb + ["shell", f"su -c '{cmd}'"],
                               capture_output=True, text=True, timeout=10)
        except Exception:
            pass

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None

    def _send_recv(self, cmd: int, payload: bytes = b"",
                   timeout: float | None = 15.0) -> tuple[int, bytes]:
        """Send a request and receive the response header + payload.

        `timeout` is applied AFTER the connect, and that ordering is the whole point:
        set from the caller it used to land on a socket that was still None, so the
        first request of a session silently kept connect()'s 15 s -- which is exactly
        the deadline a long mem_scan was being killed by. None means wait indefinitely.
        """
        with self._lock:
            if self._sock is None and not self.connect():
                raise ConnectionError("not connected to hookerd")

            seq = self._seq
            self._seq += 1
            hdr = struct.pack("<IHHII", HK_MAGIC, cmd, 0, seq, len(payload))

            old = self._sock.gettimeout()
            self._sock.settimeout(timeout)
            try:
                self._sock.sendall(hdr + payload)
                resp_hdr = self._recv_exact(16)
                magic, r_cmd, status, r_seq, r_len = struct.unpack("<IHHII", resp_hdr)
                if magic != HK_MAGIC:
                    raise ValueError(f"bad response magic: {magic:#x}")
                # A reply to an EARLIER request must never be read as the answer to this
                # one. The only way to get here is a timed-out request whose reply landed
                # late; without this check the next call silently returns stale bytes.
                if r_seq != seq:
                    self.close()   # the stream is out of step; reconnect on the next call
                    raise ConnectionError(
                        f"response seq {r_seq} does not answer request {seq}")
                r_payload = self._recv_exact(r_len) if r_len > 0 else b""
                return status, r_payload
            except (socket.timeout, TimeoutError) as e:
                # CLOSE, do not keep the stream. A timed-out request has a reply that is
                # still on its way, and the socket's position in that stream is now
                # unknown: the next request would read the stale reply. The seq check
                # catches that only when the sequence happens to differ, which is not a
                # guarantee. Reconnecting is cheap; reading one request's answer as
                # another's is not.
                self.close()
                raise TimeoutError(
                    f"hookerd request {seq} timed out after the connection had been "
                    f"written to; the stream is out of step, so it was closed: {e}") from e
            except (socket.error, OSError) as e:
                self.close()
                raise ConnectionError(f"hookerd connection lost: {e}") from e
            finally:
                # Restore the connection's own deadline even on a failed request, so a
                # caller's long or short timeout does not become the next caller's.
                if self._sock is not None:
                    self._sock.settimeout(old)

    def _recv_exact(self, count: int) -> bytes:
        buf = bytearray()
        while len(buf) < count:
            chunk = self._sock.recv(count - len(buf))
            if not chunk:
                raise ConnectionResetError("socket connection closed by daemon")
            buf.extend(chunk)
        return bytes(buf)

    # ---------------------------------------------------------------- interface

    def read_mem(self, pid, addr: int, n: int) -> bytes | None:
        """None means NOT MAPPED. Nothing else.

        This used to be `except Exception: return None`, and that is the failure this
        project has hit five times over: a dropped daemon reads as an unmapped address,
        so a probe reports zero hits and the run is taken as evidence of absence. A
        connection loss raises; only the daemon's own STATUS_ERR is a None.
        """
        if n <= 0:
            return b""
        req = struct.pack("<IQI", int(pid), addr, n)
        status, payload = self._send_recv(CMD_READ_MEM, req)
        if status == STATUS_ERR:
            return None
        if status != STATUS_OK:
            raise RuntimeError(f"hookerd read_mem at {addr:#x}: status {status:#x}")
        if len(payload) != n:
            # The daemon sends STATUS_ERR rather than a short read, so a short payload
            # is a protocol break, not a fact about the address.
            raise RuntimeError(
                f"hookerd read_mem at {addr:#x}: asked for {n} bytes, got {len(payload)}")
        return payload

    def write_mem(self, pid, addr: int, data: bytes) -> None:
        raw = bytes(data)
        req = struct.pack("<IQI", int(pid), addr, len(raw)) + raw
        status, payload = self._send_recv(CMD_WRITE_MEM, req)
        if status != STATUS_OK:
            raise RuntimeError(f"hookerd write_mem failed at {addr:#x}")

    def scan_gadget(self, pid, word: int = 0x14000000, lo: int = 0, hi: int = 0) -> int | None:
        """None means no such word in the range. A connection loss raises."""
        req = struct.pack("<IIQQ", int(pid), word, lo, hi)
        status, payload = self._send_recv(CMD_SCAN_GADGET, req)
        if status == STATUS_NOTFOUND:
            return None
        if status != STATUS_OK:
            raise RuntimeError(f"hookerd scan_gadget: status {status:#x}")
        if len(payload) != 8:
            raise RuntimeError(
                f"hookerd scan_gadget: 8-byte address expected, got {len(payload)} bytes")
        return struct.unpack("<Q", payload)[0]

    def call_func(self, pid, tid, func: int, gadget: int, args: tuple = (),
                  fp: bool = False, timeout: float = 15.0) -> tuple[int, float]:
        num_args = len(args)
        padded_args = list(args)[:8] + [0] * max(0, 8 - num_args)
        req = struct.pack("<IIQQI8QI",
                          int(pid), int(tid or 0), func, gadget,
                          num_args, *padded_args, 1 if fp else 0)
        # The caller's timeout must reach the SOCKET. Call.call() clamps a main-thread
        # call to 3.0 s to stay under the 3.5 s ANR watchdog; accepting the argument and
        # ignoring it left the socket on its 15 s default, so the one case the clamp
        # exists for was the one case it did not apply to. Same shape as sh() below.
        status, payload = self._send_recv(CMD_CALL, req, timeout=timeout)
        if status != STATUS_OK or len(payload) < 16:
            raise RuntimeError("hookerd CMD_CALL failed")
        x0, d0 = struct.unpack("<Qd", payload[:16])
        return x0, d0

    def read_fpsimd(self, pid: int, tid: int = 0) -> FpsimdResult | None:
        req = struct.pack("<II", int(pid), int(tid or 0))
        status, payload = self._send_recv(CMD_READ_FPSIMD, req)
        if status == STATUS_ERR:
            return None
        if status != STATUS_OK:
            raise RuntimeError(f"hookerd read_fpsimd: status {status:#x}")
        return parse_fpsimd(payload)

    def mem_scan(self, pid: int | str, lo: int = 0, hi: int = 0,
                 pattern: bytes = b"", mask: bytes | None = None,
                 max_hits: int = 64, timeout: float | None = None) -> list[int]:
        """Scan target memory for a byte pattern, in C, on the device.

        IT RUNS WITH NO DEADLINE BY DEFAULT, and that is deliberate. The socket's
        per-request timeout is 15 s (the value connect() sets), and a scan of every
        readable mapping is not 15 s of work: the live game has 3410 MB readable, and
        measured throughput is 37 MB/s, so a full sweep is ~92 s. Left on the default,
        every full-heap scan died at 15 s with a ConnectionError that reads as "the
        daemon dropped" rather than "the scan was bigger than the deadline" -- and the
        Measurement says zero hits were found. So the deadline is the caller's to
        choose, and None means wait for the answer.
        """
        raw_pat = bytes(pattern)
        if not raw_pat:
            return []
        if mask is None:
            raw_mask = b"\xff" * len(raw_pat)
        else:
            raw_mask = bytes(mask)
            if len(raw_mask) != len(raw_pat):
                raise ValueError(
                    f"mask length ({len(raw_mask)}) must match pattern length ({len(raw_pat)})")
        req = struct.pack("<IQQII", int(pid), int(lo), int(hi), len(raw_pat), int(max_hits)) + raw_pat + raw_mask
        status, payload = self._send_recv(CMD_MEM_SCAN, req, timeout=timeout)
        if status == STATUS_NOTFOUND:
            return []
        if status != STATUS_OK:
            raise RuntimeError(f"hookerd mem_scan: status {status:#x}")
        if len(payload) % 8 != 0:
            raise RuntimeError(f"hookerd mem_scan: payload length {len(payload)} not a multiple of 8")
        count = len(payload) // 8
        return list(struct.unpack(f"<{count}Q", payload))

    def sh(self, cmd: str, timeout: int = 60, tries: int = 3) -> str:
        req = cmd.encode()
        # Honour the caller's timeout. The socket's own is 15 s, so before this a
        # `sh(..., timeout=60)` over hookerd gave up in 15 -- device commands that
        # legitimately take longer read as a dropped daemon.
        try:
            status, payload = self._send_recv(CMD_SH, req, timeout=timeout)
            return payload.decode(errors="replace").strip()
        except (ConnectionError, TimeoutError):
            # Both keep their type. They mean different things and both are actionable:
            # connection loss says reconnect, timeout says the command outran its
            # deadline. Wrapping either in RuntimeError erases the distinction the
            # callers above select on.
            raise
        except Exception as e:
            raise RuntimeError(f"hookerd sh failed: {e}") from e


class AdbTransport(BaseTransport):
    """Legacy transport using subprocess.run(adb shell su -c 'sh -s')."""

    def __init__(self, adb_cmd: list, sukey: str = "", sh_func=None):
        self._adb = list(adb_cmd)
        self.sukey = sukey
        self._sh_func = sh_func

    def sh(self, cmd: str, timeout: int = 60, tries: int = 3) -> str:
        if self._sh_func is not None:
            return self._sh_func(cmd)
        out = ""
        last_err = ""
        for attempt in range(max(1, tries)):
            r = subprocess.run(
                self._adb + ["shell", "su -c 'sh -s'"],
                input=f"{self.sukey}\n{cmd}\n",
                capture_output=True, text=True, timeout=timeout)
            out = (r.stdout or "").strip()
            err = (r.stderr or "").strip()
            if self.sukey in err or not err:
                return out
            last_err = err.replace("\n", "; ")
            if attempt + 1 < max(1, tries):
                time.sleep(0.4)
        raise RuntimeError(f"root({cmd!r}) did not run: {last_err}")

    def read_mem(self, pid, addr: int, n: int) -> bytes | None:
        tmp = "/data/local/tmp/hooker_read.bin"
        self.sh(f"rm -f {tmp}")
        self.sh(f"/data/local/tmp/procread {pid} {addr:x} 0x{n:x} {tmp}")
        try:
            os.remove(LOCAL_READ)
        except OSError:
            pass
        subprocess.run(self._adb + ["pull", tmp, LOCAL_READ], capture_output=True)
        try:
            data = open(LOCAL_READ, "rb").read()
        except OSError:
            return None
        if len(data) != n:
            return None
        return data

    def write_mem(self, pid, addr: int, data: bytes) -> None:
        raw = bytes(data)
        CHUNK = 4096
        for off in range(0, len(raw), CHUNK):
            piece = raw[off:off + CHUNK]
            out = self.sh(f"/data/local/tmp/procwrite {pid} {addr + off:x} {piece.hex()}")
            if not out.startswith("wrote "):
                raise RuntimeError(
                    f"procwrite did not confirm the write at {addr + off:#x}: "
                    f"{out!r}. The bytes are NOT in the target.")

    def read_fpsimd(self, pid: int, tid: int = 0) -> FpsimdResult | None:
        target_tid = int(tid or pid)
        tmp = "/data/local/tmp/hooker_fpsimd.bin"
        self.sh(f"rm -f {tmp}")
        self.sh(f"/data/local/tmp/pt_fpsimd {target_tid} --dump {tmp}")
        try:
            os.remove(LOCAL_READ)
        except OSError:
            pass
        subprocess.run(self._adb + ["pull", tmp, LOCAL_READ], capture_output=True)
        try:
            data = open(LOCAL_READ, "rb").read()
        except OSError:
            return None
        if len(data) < 520:
            return None
        return parse_fpsimd(data)

    def mem_scan(self, pid: int | str, lo: int = 0, hi: int = 0,
                 pattern: bytes = b"", mask: bytes | None = None,
                 max_hits: int = 64) -> list[int]:
        raw_pat = bytes(pattern)
        if not raw_pat:
            return []
        if mask is None:
            raw_mask = b"\xff" * len(raw_pat)
        else:
            raw_mask = bytes(mask)
            if len(raw_mask) != len(raw_pat):
                raise ValueError(
                    f"mask length ({len(raw_mask)}) must match pattern length ({len(raw_pat)})")
        spans = []
        if lo != 0 or hi != 0:
            spans.append((lo, hi))
        else:
            maps = self.sh(f"cat /proc/{pid}/maps 2>/dev/null")
            if not maps.strip():
                raise RuntimeError(
                    f"could not read /proc/{pid}/maps, so there is no list of ranges to "
                    "scan. Reporting an empty result here would read as 'the pattern is "
                    "not in memory', which is a different and much worse claim.")
            for line in maps.splitlines():
                parts = line.split()
                # perms[3] == 's' is SWAP-BACKED. Reading those faults pages in from
                # swap; a whole-process sweep of them is what drove this device into
                # LMK and killed the game. No .text lives there. Mirrors hookerd.c.
                if len(parts) >= 2 and parts[1].startswith("r") and parts[1][3] != "s":
                    try:
                        a, b = (int(x, 16) for x in parts[0].split("-"))
                        spans.append((a, b))
                    except ValueError:
                        pass
        hits = []
        chunk_sz = 64 * 1024
        pat_len = len(raw_pat)
        for a, b in spans:
            cur = a
            while cur < b and len(hits) < max_hits:
                want = min(chunk_sz, b - cur)
                chunk = self.read_mem(pid, cur, want)
                if not chunk or len(chunk) < pat_len:
                    cur = (cur + 4096) & ~0xFFF
                    if cur <= a:
                        cur += 4096
                    continue
                max_i = len(chunk) - pat_len
                p0 = raw_pat[0] & raw_mask[0]
                m0 = raw_mask[0]
                for i in range(max_i + 1):
                    if (chunk[i] & m0) != p0:
                        continue
                    match = True
                    for k in range(1, pat_len):
                        if (chunk[i + k] & raw_mask[k]) != (raw_pat[k] & raw_mask[k]):
                            match = False
                            break
                    if match:
                        hits.append(cur + i)
                        if len(hits) >= max_hits:
                            break
                cur += (len(chunk) - (pat_len - 1))
        return hits
