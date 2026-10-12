"""kh command line interface."""

from __future__ import annotations

import argparse
import sys

from .agent import DEFAULT_LOCAL, deploy
from .regs import build_mask, mask_names
from .session import Session


def _addr(text: str, base: int | None) -> int:
    v = int(text, 16)
    return v + base if base else v


def cmd_attach(a) -> int:
    s = Session.attach(a.package or None, pid=a.pid, serial=a.serial)
    tid, comm = s.tid, ""
    for t, c, _ in s.threads():
        if t == tid:
            comm = c
            break
    print(f"pid    {s.pid}")
    print(f"base   {s.base():#x}")
    print(f"tid    {tid}  ({comm})  <- breakpoints arm here")
    return 0


def cmd_threads(a) -> int:
    s = Session.attach(a.package or None, pid=a.pid, serial=a.serial)
    print(f"{'tid':>8}  {'ticks':>6}  comm")
    for tid, comm, ticks in s.threads()[: a.limit]:
        print(f"{tid:>8}  {ticks:>6}  {comm}")
    return 0


def cmd_base(a) -> int:
    s = Session.attach(a.package or None, pid=a.pid, serial=a.serial)
    print(f"{s.base():#x}")
    return 0


def cmd_read(a) -> int:
    s = Session.attach(a.package or None, pid=a.pid, serial=a.serial)
    base = s.base() if a.base else None
    addr = _addr(a.addr, base)
    data = s.read_mem(addr, a.length)
    for off in range(0, len(data), 16):
        chunk = data[off : off + 16]
        hexs = " ".join(f"{b:02x}" for b in chunk)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        print(f"{addr + off:016x}  {hexs:<47}  |{text}|")
    return 0


def cmd_deploy(a) -> int:
    path = deploy(a.binary)
    print(f"deployed {path}")
    return 0


def cmd_breakpoint(a) -> int:
    s = Session.attach(a.package or None, pid=a.pid, serial=a.serial)
    base = s.base() if a.base else None
    addr = _addr(a.addr, base)
    bp = s.breakpoint(
        addr, a.regs.split(","), secs=a.duration, tid=a.tid
    )
    print(f"# {bp}  -> live {addr:#x}", file=sys.stderr)

    limit = a.limit
    n = 0
    for sample in bp.samples(limit=limit):
        got = " ".join(f"{k}={v:#x}" for k, v in sample.regs.items())
        print(f"{sample.ip:#x} {got}")
        n += 1
    bp.stop()
    if a.quiet:
        print(n)
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="kh", description=__doc__.split("\n")[0])
    p.add_argument("-s", "--serial", help="adb device serial")
    sub = p.add_subparsers(dest="cmd", required=True)

    def target(sp):
        sp.add_argument("-p", "--package", help="package name")
        sp.add_argument("--pid", type=int, help="pid")
        return sp

    target(sub.add_parser("attach", help="show pid, base and arming thread")).set_defaults(
        fn=cmd_attach
    )
    sp = target(sub.add_parser("threads", help="list threads by CPU time"))
    sp.add_argument("-n", "--limit", type=int, default=10)
    sp.set_defaults(fn=cmd_threads)
    target(sub.add_parser("base", help="print executable mapping base")).set_defaults(
        fn=cmd_base
    )

    sp = target(sub.add_parser("read", help="hex dump process memory"))
    sp.add_argument("-a", "--addr", required=True, help="hex address")
    sp.add_argument("-l", "--length", type=int, default=64)
    sp.add_argument("--base", action="store_true", help="treat -a as a base offset")
    sp.set_defaults(fn=cmd_read)

    sp = target(sub.add_parser("breakpoint", help="break on an address"))
    sp.add_argument("-a", "--addr", required=True, help="hex address")
    sp.add_argument("--base", action="store_true", help="treat -a as a base offset")
    sp.add_argument("-r", "--regs", default="x0", help="comma separated, e.g. x0,x19,sp")
    sp.add_argument("-d", "--duration", type=int, default=5, help="seconds")
    sp.add_argument("-t", "--tid", type=int, help="thread to arm on")
    sp.add_argument("-n", "--limit", type=int, help="stop after N samples")
    sp.add_argument("-q", "--quiet", action="store_true", help="print only the count")
    sp.set_defaults(fn=cmd_breakpoint)

    sp = sub.add_parser("deploy", help="push the on-device sampler")
    sp.add_argument("-b", "--binary", default=DEFAULT_LOCAL)
    sp.set_defaults(fn=cmd_deploy)

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())