"""Device transport and target resolution.

Everything here shells out to `adb`. There is no Python on the device, so the
host drives an on-device C agent and reads its stdout.
"""

from __future__ import annotations

import shutil
import subprocess

DEFAULT_SERIAL: str | None = None


class DeviceError(RuntimeError):
    pass


def adb_path() -> str:
    p = shutil.which("adb")
    if not p:
        raise DeviceError("adb not found on PATH")
    return p


def _serial_args(serial: str | None) -> list[str]:
    return ["-s", serial] if serial else []


def run(cmd: str, *, serial: str | None = None, check: bool = True) -> bytes:
    """Run a shell command on the device as root; return raw stdout bytes.

    `adb exec-out` is binary-safe (unlike `adb shell`, which mangles output).
    """
    argv = [adb_path(), *_serial_args(serial or DEFAULT_SERIAL), "exec-out", "su", "-c", cmd]
    p = subprocess.run(argv, capture_output=True)
    if check and p.returncode != 0:
        raise DeviceError(
            f"device command failed ({p.returncode}): {cmd}\n{p.stderr.decode(errors='replace')}"
        )
    return p.stdout


def run_text(cmd: str, *, serial: str | None = None) -> str:
    return run(cmd, serial=serial).decode(errors="replace")


def resolve_pid(package: str, *, serial: str | None = None) -> int:
    """pid of a running package."""
    out = run_text(f"pidof {package}", serial=serial).strip()
    if not out:
        raise DeviceError(f"{package} is not running")
    return int(out.split()[0])


def find_base(pid: int, *, serial: str | None = None) -> int:
    """Load base of the largest executable mapping.

    A protected .so may be mapped deleted and under an opaque filename, so the
    biggest r-x mapping is the reliable discriminator — not the name.
    """
    best, best_size = 0, 0
    for line in run_text(f"cat /proc/{pid}/maps", serial=serial).splitlines():
        parts = line.split()
        if len(parts) < 5 or "x" not in parts[1]:
            continue
        lo, hi = (int(x, 16) for x in parts[0].split("-"))
        if hi - lo > best_size:
            best, best_size = lo, hi - lo
    if not best:
        raise DeviceError(f"no executable mapping found for pid {pid}")
    return best


def _parse_stat(text: str) -> tuple[int, str, int] | None:
    """(tid, comm, utime+stime) from a /proc/<pid>/stat line.

    The format is `pid (comm) state ppid ...` and comm may itself contain
    spaces and parentheses, so the only reliable split is on the LAST ')'.
    Fields after it start at `state`, putting utime at index 11.
    """
    try:
        head, rest = text.rsplit(")", 1)
    except ValueError:
        return None
    head = head.strip()
    tid, _, comm = head.partition("(")
    fields = rest.split()
    if len(fields) < 13:
        return None
    try:
        return int(tid), comm, int(fields[11]) + int(fields[12])
    except ValueError:
        return None


def threads(pid: int, *, serial: str | None = None) -> list[tuple[int, str, int]]:
    """(tid, comm, cpu_ticks) for every thread, busiest first."""
    out = run_text(
        f"for t in /proc/{pid}/task/*; do cat $t/stat; echo; done", serial=serial
    )
    rows = [r for r in (_parse_stat(l) for l in out.splitlines()) if r]
    rows.sort(key=lambda r: r[2], reverse=True)
    return rows


def busiest_thread(pid: int, *, serial: str | None = None) -> tuple[int, str]:
    """The thread with the most CPU time.

    Breakpoints are per-thread on arm64: arming on a pid (really a tgid) is
    accepted and silently records zero hits.
    """
    rows = threads(pid, serial=serial)
    if not rows:
        raise DeviceError(f"no threads found for pid {pid}")
    return rows[0][0], rows[0][1]


def read_mem(pid: int, addr: int, length: int, *, serial: str | None = None) -> bytes:
    """Read a process's memory. Requires root. Leaves no trace in the target."""
    return run(
        f"dd if=/proc/{pid}/mem bs=1 iflag=skip_bytes,count_bytes "
        f"skip={addr} count={length} 2>/dev/null",
        serial=serial,
    )


def read_u64(pid: int, addr: int, *, serial: str | None = None) -> int:
    return int.from_bytes(read_mem(pid, addr, 8, serial=serial), "little")


def read_f64(pid: int, addr: int, *, serial: str | None = None) -> float:
    import struct

    return struct.unpack("<d", read_mem(pid, addr, 8, serial=serial))[0]