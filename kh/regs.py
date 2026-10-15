"""Register names, masks, and sample parsing.

The arm64 perf ABI numbers registers by index: x0=0 .. x30=30, sp=31, pc=32.
A sample record stores one u64 per bit set in the mask, in INDEX order.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# index -> canonical name
REG_NAMES: dict[int, str] = {i: f"x{i}" for i in range(31)}
REG_NAMES[31] = "sp"
REG_NAMES[32] = "pc"

# name -> index
REG_BITS: dict[str, int] = {n: i for i, n in REG_NAMES.items()}
# accept a few common aliases
REG_BITS.update({"fp": 29, "lr": 30, "ip": 32})

MAX_REG = 32


class RegError(ValueError):
    """Bad register name or mask."""


def reg_bit(name: str) -> int:
    """Return the perf register index for a name ('x19', 'sp', 'lr', ...)."""
    n = name.strip().lower().lstrip("%")
    try:
        return REG_BITS[n]
    except KeyError:
        raise RegError(f"unknown register {name!r}") from None


def build_mask(names) -> int:
    """Build a sample_regs_user mask from an iterable of register names.

    >>> build_mask(['x0', 'x1'])
    3
    """
    if isinstance(names, str):
        names = [names]
    mask = 0
    for n in names:
        mask |= 1 << reg_bit(n)
    if not mask:
        raise RegError("no registers selected")
    return mask


def mask_names(mask: int) -> list[str]:
    """Names selected by a mask, in index order."""
    return [REG_NAMES[i] for i in range(MAX_REG + 1) if mask & (1 << i)]


@dataclass
class Sample:
    """One breakpoint hit.

    `regs` holds only the registers the kernel actually reported. A register
    missing from `regs` was absent from the record -- it is NOT zero, and the
    two cases are indistinguishable once decoded, so it is left out.
    """

    ip: int
    mask: int
    regs: dict[str, int] = field(default_factory=dict)

    def __getitem__(self, name: str) -> int:
        """s['x0'] — resolves aliases (fp/lr/ip) and raises KeyError if the
        kernel did not report that register."""
        return self.regs[REG_NAMES[reg_bit(name)]]

    def get(self, name: str, default=None):
        return self.regs.get(name, default)

    def __repr__(self) -> str:
        got = " ".join(f"{k}={self.regs[k]:#x}" for k in self.regs)
        return f"<Sample ip={self.ip:#x} {got}>"


_SAMPLE_RE = re.compile(r"^SAMPLE\s+ip=(0x[0-9a-f]+)\s+mask=(0x[0-9a-f]+)(.*)$")
_KV_RE = re.compile(r"(\w+)=(0x[0-9a-f]+)")
_DONE_RE = re.compile(r"^DONE\s+count=(\d+)")


def parse_sample(line: str) -> Sample | None:
    """Parse one SAMPLE line. Returns None for any other line."""
    m = _SAMPLE_RE.match(line.strip())
    if not m:
        return None
    ip = int(m.group(1), 16)
    mask = int(m.group(2), 16)
    regs = {k: int(v, 16) for k, v in _KV_RE.findall(m.group(3))}
    return Sample(ip=ip, mask=mask, regs=regs)


def parse_done(line: str) -> int | None:
    """Parse a DONE line, returning the count, or None."""
    m = _DONE_RE.match(line.strip())
    return int(m.group(1)) if m else None