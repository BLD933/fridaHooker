"""Watch: hardware breakpoints via rdwatch.

Synchronous by construction. No async, no threads, no background tasks -- because two
perf events on one thread contend for the arm64 debug registers and both report
nonsense. That is not a performance caution, it is a correctness one: it produced two
confidently wrong answers in this project, each of which read as a property of the game.

The register mask is built arithmetically from names. Writing `0x4400100` by hand is how
one run ended up with `slot order: x2 x18 x26` and an empty x8 -- the bits were simply
wrong, and rdwatch did exactly what it was told.
"""
from dataclasses import dataclass, field

from .device import Device

RDWATCH = "/data/local/tmp/rdwatch"

# rdwatch's default mask: x0, x1, x19, sp.
DEFAULT_REGS = ["x0", "x1", "x19", "sp"]


def mask_for(regs) -> int:
    """arm64 perf user-register bitmask from register names.

    x0..x30 are bits 0..30 and sp is bit 31.
    """
    m = 0
    for r in regs:
        if r == "sp":
            m |= 1 << 31
        else:
            m |= 1 << int(r[1:])
    return m


@dataclass
class WatchResult:
    """One run of a breakpoint.

    `traps` is the honest signal and the other fields are not: an address that never
    executes yields an empty `regs` with a zero count, and mistaking that for "no data
    available" is how a broken probe looks like a quiet game.
    """
    addr: int = 0
    tid: str = ""
    regs: list = field(default_factory=list)
    traps: int = 0
    slot_order: list = field(default_factory=list)
    raw: str = ""

    @property
    def fired(self) -> bool:
        return self.traps > 0

    def __bool__(self):
        return self.fired

    def first(self) -> dict | None:
        return self.regs[0] if self.regs else None


class Watch:
    def __init__(self, device: Device):
        self.device = device

    def trap(self, tid, addr: int, regs=None, secs: int = 20,
             n_want: int = 8) -> WatchResult:
        """Arm an execute breakpoint and collect up to n_want samples.

        n_want should be small. The physics loop runs about 700 times a second, so a
        breakpoint left enabled sits on a thread that is also the game's render thread
        and costs traps for nothing. One sample is usually all that is needed; take one
        and get out of the thread's way.
        """
        regs = list(regs) if regs else list(DEFAULT_REGS)
        out = self.device.sh(
            f"timeout {secs + 5} {RDWATCH} {tid} {addr:x} {mask_for(regs):#x} "
            f"{secs} {n_want} 2>&1", timeout=secs + 25)

        res = WatchResult(addr=addr, tid=str(tid), raw=out)

        for line in out.splitlines():
            if line.startswith("slot order"):
                res.slot_order = line.split(":", 1)[1].split()
                break

        if "traps=" in out:
            try:
                res.traps = int(out.split("traps=")[1].split()[0])
            except (IndexError, ValueError):
                res.traps = -1

        names = res.slot_order or regs
        for line in out.splitlines():
            if "ip=" not in line:
                continue
            sample = {}
            for tok in line.split():
                if "=" not in tok:
                    continue
                k, v = tok.split("=", 1)
                if k == "ip":
                    continue
                try:
                    sample[k] = int(v, 16)
                except ValueError:
                    pass
            if sample:
                res.regs.append(sample)

        return res

    def watch(self, tid, addr: int, regs=None, secs: int = 20):
        """Yield register dicts, one per trap.

        A generator over a completed run rather than a live stream. A live stream would
        need a persistent armed breakpoint, and holding one on this thread is exactly
        what the 700-traps-per-second note above warns about -- so every use here is
        bounded and disarms itself.
        """
        res = self.trap(tid, addr, regs, secs, n_want=0)
        for sample in res.regs:
            yield sample

    def count(self, tid, addr: int, secs: int = 6, control=None) -> int:
        """Trap count for one address -- the cheap liveness question.

        Pass `control` (an address that must fire) and this refuses to return a number
        it cannot trust. Without that, a bare zero is ambiguous between "this code does
        not run", "the gate is not held", "the tid is wrong" and "the process exited",
        and those have very different consequences. Two conclusions in this project were
        wrong for exactly that reason.
        """
        if control is None:
            return self.trap(tid, addr, ["x0"], secs, n_want=1).traps
        counts = self.liveness(tid, [addr], secs, control=control)
        return counts.get(addr, -1)

    def liveness(self, tid, addrs, secs: int = 6, control=None) -> dict:
        """Trap counts for several addresses, with an optional control.

        The control is the whole point. A silent control means the probe was measuring
        nothing -- the gate was not held, the thread was busy, the process had exited --
        and a zero for every candidate then says nothing at all. This happened twice:
        "no movement" and "the aim function is dead" were both really "the sampler was
        not looking".
        """
        all_addrs = list(addrs)
        if control is not None:
            all_addrs = [control] + list(addrs)
        counts = self.device.probe(tid, all_addrs, secs)
        if control is not None:
            c = counts.get(control, -1)
            if c <= 0:
                raise RuntimeError(
                    f"control {control:#x} was silent ({c} traps), so the counts below "
                    "measure nothing. Check the gate is held and the tid is the one "
                    "that runs the code.")
        return counts