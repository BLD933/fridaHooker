"""Session: attach to a process and drop hardware breakpoints on it."""

from __future__ import annotations

import sys
from typing import Callable, Iterable, Iterator

from .agent import DEFAULT_LOCAL, KHSampleAgent, REMOTE_PATH, deploy
from .device import (
    DeviceError,
    busiest_thread,
    find_base,
    read_mem,
    resolve_pid,
    threads,
)
from .regs import Sample, build_mask, mask_names


class Session:
    """A target process you can place breakpoints in.

    >>> with Session("com.example.game") as s:      # doctest: +SKIP
    ...     bp = s.breakpoint(0x2c4881c, ["x0", "x19"], secs=3)
    ...     for s in bp:
    ...         print(s["x0"])
    """

    def __init__(
        self,
        pid: int,
        *,
        serial: str | None = None,
        tid: int | None = None,
        remote_path: str = REMOTE_PATH,
    ):
        self.pid = pid
        self.serial = serial
        self.remote_path = remote_path
        self._tid = tid
        self._agents: list[KHSampleAgent] = []

    # -- construction ------------------------------------------------------

    @classmethod
    def attach(
        cls,
        package: str | None = None,
        *,
        pid: int | None = None,
        serial: str | None = None,
        tid: int | None = None,
        remote_path: str = REMOTE_PATH,
    ) -> "Session":
        """Attach to a package name or a pid."""
        if pid is None:
            if not package:
                raise ValueError("need a package name or a pid")
            pid = resolve_pid(package, serial=serial)
        return cls(pid, serial=serial, tid=tid, remote_path=remote_path)

    def deploy_agent(self, local: str = DEFAULT_LOCAL) -> str:
        """Push the on-device sampler. Call once before the first breakpoint."""
        return deploy(local, self.remote_path)

    # -- target info -------------------------------------------------------

    @property
    def tid(self) -> int:
        """The thread breakpoints are armed on.

        Resolved to the busiest thread on first use. arm64 breakpoints are
        per-thread: passing a pid that is really a tgid is accepted and
        silently records zero hits.
        """
        if self._tid is None:
            self._tid, _ = busiest_thread(self.pid, serial=self.serial)
        return self._tid

    def base(self) -> int:
        """Load address of the largest executable mapping."""
        return find_base(self.pid, serial=self.serial)

    def threads(self) -> list[tuple[int, str, int]]:
        return threads(self.pid, serial=self.serial)

    def read_mem(self, addr: int, length: int) -> bytes:
        return read_mem(self.pid, addr, length, serial=self.serial)

    def read_u64(self, addr: int) -> int:
        return int.from_bytes(self.read_mem(addr, 8), "little")

    def read_f64(self, addr: int) -> float:
        import struct

        return struct.unpack("<d", self.read_mem(addr, 8))[0]

    # -- hooking -----------------------------------------------------------

    def breakpoint(
        self,
        addr: int,
        regs: Iterable[str] = ("x0",),
        *,
        secs: int = 5,
        tid: int | None = None,
    ) -> "Breakpoint":
        """Break on `addr` in one thread and capture `regs`.

        `addr` may be an absolute address, or an offset from the executable
        base when `base=` is given.
        """
        return Breakpoint(
            self,
            addr,
            build_mask(regs),
            secs=secs,
            tid=tid if tid is not None else self.tid,
        )

    # -- cleanup -----------------------------------------------------------

    def close(self) -> None:
        for a in self._agents:
            a.stop()
        self._agents.clear()

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


class Breakpoint:
    """A live hardware breakpoint. Iterate it for samples, or wait()."""

    def __init__(self, session: Session, addr: int, mask: int, *, secs: int, tid: int):
        self.session = session
        self.addr = addr
        self.mask = mask
        self.secs = secs
        self.tid = tid
        self.agent = KHSampleAgent(serial=session.serial, remote_path=session.remote_path)
        self._started = False

    def start(self) -> "Breakpoint":
        self.agent.start(self.tid, self.addr, self.mask, self.secs)
        self.session._agents.append(self.agent)
        self._started = True
        return self

    def samples(self, limit: int | None = None) -> Iterator[Sample]:
        if not self._started:
            self.start()
        return self.agent.samples(limit)

    def wait(self, timeout: float | None = None) -> int:
        if not self._started:
            self.start()
        return self.agent.wait(timeout)

    def stop(self) -> None:
        self.agent.stop()

    def __iter__(self) -> Iterator[Sample]:
        return self.samples()

    def __enter__(self) -> "Breakpoint":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()

    def __repr__(self) -> str:
        want = ",".join(mask_names(self.mask))
        return f"<Breakpoint addr={self.addr:#x} tid={self.tid} regs={want}>"


def attach(package: str | None = None, **kw) -> Session:
    """Shorthand for Session.attach()."""
    return Session.attach(package, **kw)