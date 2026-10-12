"""Runs the on-device khsample agent and turns its output into Sample objects."""

from __future__ import annotations

import os
import queue
import subprocess
import threading

from .device import adb_path, DEFAULT_SERIAL
from .regs import Sample, parse_done, parse_sample

REMOTE_PATH = "/data/local/tmp/khsample"
DEFAULT_LOCAL = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "khsample"
)

_SENTINEL = object()


class AgentError(RuntimeError):
    pass


class KHSampleAgent:
    """A running khsample process.

    Line-oriented protocol on stdout: an ARMED banner, one SAMPLE line per
    hit, then DONE count=<n>.

    A background thread drains stdout, so consuming samples and waiting on
    completion are independent -- you can wait() without iterating, or
    iterate without ever calling wait().
    """

    def __init__(self, *, serial: str | None = None, remote_path: str = REMOTE_PATH):
        self.serial = serial or DEFAULT_SERIAL
        self.remote_path = remote_path
        self._proc: subprocess.Popen | None = None
        self._q: queue.Queue = queue.Queue()
        self._finished = threading.Event()
        self._armed = threading.Event()
        self._count = 0
        self._error: str | None = None
        self._banner: str | None = None

    # -- lifecycle ---------------------------------------------------------

    def start(self, tid: int, addr: int, mask: int, secs: int = 5) -> None:
        """Launch the agent. Blocks until it reports ARMED or fails."""
        if self._proc is not None:
            raise AgentError("agent already started")

        argv = [
            adb_path(),
            *(["-s", self.serial] if self.serial else []),
            "exec-out",
            "su",
            "-c",
            f"{self.remote_path} {tid} {addr:#x} {mask:#x} {secs}",
        ]
        self._proc = subprocess.Popen(
            argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1
        )
        threading.Thread(target=self._reader, daemon=True).start()

        # The agent prints ARMED once the breakpoint is enabled; an immediate
        # failure surfaces as _finished with _error set.
        self._armed = threading.Event()
        if not self._armed.wait(10) and self._error:
            self.stop()
            raise AgentError(self._error)

    def _reader(self) -> None:
        proc = self._proc
        assert proc is not None and proc.stdout is not None
        for line in proc.stdout:
            n = parse_done(line)
            if n is not None:
                self._count = n
                self._q.put(_SENTINEL)
                break
            s = parse_sample(line)
            if s is not None:
                self._count += 1
                self._q.put(s)
            elif "ARMED" in line:
                self._banner = line.strip()
                self._armed.set()
        stderr = proc.stderr.read() if proc.stderr else ""
        rc = proc.wait()
        if rc != 0 and not isinstance(self._error, str):
            self._error = (stderr or f"khsample exited {rc}").strip()
        self._q.put(_SENTINEL)
        self._finished.set()

    def stop(self) -> None:
        """Kill the agent if it is still running."""
        if self._proc and self._proc.poll() is None:
            self._proc.kill()
            self._proc.wait()
        self._finished.set()

    def __enter__(self) -> "KHSampleAgent":
        return self

    def __exit__(self, *exc) -> None:
        self.stop()

    # -- reading -----------------------------------------------------------

    def samples(self, limit: int | None = None):
        """Yield Sample objects as the agent emits them. Stops at DONE."""
        seen = 0
        while True:
            item = self._q.get()
            if item is _SENTINEL:
                return
            yield item
            seen += 1
            if limit is not None and seen >= limit:
                self.stop()
                return

    def wait(self, timeout: float | None = None) -> int:
        """Block until the agent finishes; return the hit count."""
        if not self._finished.wait(timeout):
            self.stop()
            raise AgentError("agent timed out")
        return self._count

    @property
    def returncode(self) -> int | None:
        return self._proc.returncode if self._proc else None


def deploy(local: str = DEFAULT_LOCAL, remote: str = REMOTE_PATH, *, serial: str | None = None) -> str:
    """Push khsample to the device and make it executable."""
    if not os.path.exists(local):
        raise AgentError(f"{local} not built — run `make khsample` first")
    argv = [adb_path(), *(["-s", serial or DEFAULT_SERIAL] if (serial or DEFAULT_SERIAL) else [])]
    subprocess.run([*argv, "push", local, remote], check=True, capture_output=True)
    subprocess.run(
        [*argv, "shell", "su", "-c", f"chmod 755 {remote}"], check=True, capture_output=True
    )
    return remote