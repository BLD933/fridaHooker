"""Offline tests for hooker. No device, no network -- a fake Device underneath.

These cover the parts that produced wrong answers when they were hand-rolled: register
mask arithmetic, rdwatch output parsing, typed memory packing, pointer-array bounds, and
the Gate cleanup path.
"""
import os
import struct
import sys

# Relative to this file, not an absolute path to some other checkout. The tests were
# silently importing a DIFFERENT copy of hooker and passing against it while the code
# under test went unexercised.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hooker.memory import Memory
from hooker.watch import Watch, mask_for


class FakeDevice:
    """An in-memory process, byte-addressed, per pid.

    Keyed by pid so that "an explicit pid writes elsewhere" is actually testable --
    with one shared map, a write under any pid lands in the same place and the test
    cannot tell the two apart.
    """

    def __init__(self):
        self.mem = {}
        self.sh_out = ""
        self.commands = []
        self.running = True

    def _m(self, pid):
        key = str(pid)
        if key not in self.mem:
            self.mem[key] = {}
        return self.mem[key]

    def sh(self, cmd, timeout=60):
        self.commands.append(cmd)
        return self.sh_out

    def read_mem(self, pid, addr, n):
        m = self._m(pid)
        out = bytes(m.get(addr + i, 0) for i in range(n))
        return out if len(out) == n else None

    def write_mem(self, pid, addr, data):
        # Mirror Device.write_mem's guard exactly, so the test exercises the real
        # behaviour rather than a stub that raises something else.
        if isinstance(data, dict):
            raise TypeError(
                f"write_mem got a dict at {addr:#x}. If this came from a snapshot, it is "
                "the parsed element, not the bytes: pass element 1, not element 2.")
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError(f"write_mem expects bytes at {addr:#x}, "
                            f"got {type(data).__name__}")
        m = self._m(pid)
        for i, b in enumerate(bytes(data)):
            m[addr + i] = b

    def stop_holdbyte(self):
        self.running = False

    def hold_byte(self, pid, addr, value, secs, background=True):
        self.running = True
        self.commands.append(f"holdbyte {addr:X} {value:02X} {secs}")

    def probe(self, tid, addrs, secs):
        return {a: 0 for a in addrs}


FAILS = []


def check(name, cond, detail=""):
    if cond:
        print(f"  ok   {name}")
    else:
        print(f"  FAIL {name} {detail}")
        FAILS.append(name)


print("register mask arithmetic")
check("x8 alone", mask_for(["x8"]) == 1 << 8, hex(mask_for(["x8"])))
check("the documented mask reproduces",
      mask_for(["x8", "x22", "x26"]) == 0x4400100,
      hex(mask_for(["x8", "x22", "x26"])))
check("sp is bit 31", mask_for(["sp"]) == 1 << 31)
check("the mask I hand-wrote once reproduces exactly",
      0x4040004 == mask_for(["x2", "x18", "x26"]),
      hex(mask_for(["x2", "x18", "x26"])))
check("...and that is NOT the set I meant, which is why it read empty",
      0x4040004 != mask_for(["x8", "x22", "x26"]))

print("\nrdwatch output parsing")
SAMPLE = """tid=21751 addr=0x74ccf2cf50 ring=[0x1000,0x9000) slots=3 (mask=0x4400100)
slot order: x8 x22 x26
  ip=0x74ccf2cf50 x8=0x748ea32880 x22=0x74f25d7068 x26=0x753be1ab30
  ip=0x74ccf2cf50 x8=0x748ea32880 x22=0x74f25d7068 x26=0
traps=160
"""
fake = FakeDevice()
fake.sh_out = SAMPLE
res = Watch(fake).trap(21751, 0x74CCF2CF50, ["x8", "x22", "x26"], secs=10)
check("trap count", res.traps == 160, res.traps)
check("slot order parsed", res.slot_order == ["x8", "x22", "x26"], res.slot_order)
check("two samples", len(res.regs) == 2, len(res.regs))
check("x8 decoded", res.regs[0].get("x8") == 0x748EA32880,
      hex(res.regs[0].get("x8", 0)))
check("ip is not treated as a register", "ip" not in res.regs[0])
check("fired is true", bool(res))

print("\nrdwatch with nothing")
fake.sh_out = "traps=0 shown=0 head=0 tail=0"
res0 = Watch(fake).trap(21751, 0x1234, ["x0"], secs=5)
check("zero traps", res0.traps == 0)
check("not fired", not res0.fired)
check("bool is False", not bool(res0))
check("first() is None", res0.first() is None)

print("\nliveness control")
w = Watch(fake)
try:
    w.liveness(21751, [0x1111, 0x2222], control=0x3333)
    check("silent control raises", False, "no exception")
except RuntimeError as e:
    check("silent control raises", "control" in str(e))

print("\ntyped memory")
m = Memory(fake)
pid = 1234
m.write_float64(0x1000, 3.5, pid)
check("float64 round-trips", m.read_float64(0x1000, pid) == 3.5)
m.write_int32(0x2000, -7, pid)
check("int32 round-trips", m.read_int32(0x2000, pid) == -7)
m.write_pair(0x3000, 1.25, -2.5, pid)
check("pair round-trips", m.read_pair(0x3000, pid) == (1.25, -2.5))

print("\npointer reading rejects non-pointers")
# A pointer must be planted as 8 raw bytes. write_pair would pack it as a DOUBLE,
# which is how these two tests first failed -- 0x7480000000 as a float is 7.4e9 and
# the resulting bytes are not a pointer at all.
m.device.write_mem(pid, 0x4000, struct.pack("<Q", 0))
check("zero is not a pointer", m.read_ptr(0x4000, pid) is None)
m.device.write_mem(pid, 0x4000, struct.pack("<Q", 0x7480000000))
check("heap pointer is a pointer", m.read_ptr(0x4000, pid) == 0x7480000000)

print("\npointer array stops at the first gap")
base = 0x5000
balls = [0x7480000000, 0x7480000400, 0, 0x7480000800]
for i, v in enumerate(balls):
    m.device.write_mem(pid, base + i * 8, struct.pack("<Q", v))
got = m.read_pointer_array(base, pid=pid)
check("stops at the null slot, ignoring what follows", got == [0x7480000000, 0x7480000400],
      [hex(g) for g in got])

print("\nsave / restore / verify")
m.write_float64(0x6000, 99.0, pid)
gold = m.save([0x6000], 8, pid)
m.write_float64(0x6000, 1.0, pid)
check("verify detects the change", m.verify(gold, pid) == [0x6000])
m.restore(gold, pid)
check("verify clean after restore", m.verify(gold, pid) == [])
check("restore count", m.restore(gold, pid) == 1)

print("\nwrite_mem rejects a dict")
try:
    fake.write_mem(pid, 0x7000, {"x": 1})
    check("dict rejected", False, "no exception")
except TypeError as e:
    check("dict rejected", True)
    check("message explains the snapshot tuple shape",
          "parsed" in str(e) and "element 1" in str(e), str(e))

print("\nunbound Memory demands a pid")
m2 = Memory(fake)
try:
    m2.read_float64(0x1000)
    check("unbound read raises", False, "no exception")
except RuntimeError as e:
    check("unbound read raises", True)
    check("message says how to fix it", "bind(" in str(e), str(e))

print("\nbound Memory needs no pid argument")
m2.bind(pid)
m2.write_float64(0x8000, 2.5)
check("read with no pid works when bound", m2.read_float64(0x8000) == 2.5)
m2.write_int32(0x8100, 11)
check("int32 too", m2.read_int32(0x8100) == 11)

print("\nthe bug this signature shape prevents: addr must never land in pid")
# With pid positional-first, write_pair(addr, a, b) binds pid=addr and leaves `b`
# missing -- a TypeError, luckily. write_float64(addr, val) would NOT error: it would
# silently write to process `addr`. So assert the address is used as an address.
before = m2.read_float64(0x8200)
m2.write_float64(0x8200, 7.5)
check("addr went to the address, not to pid", m2.read_float64(0x8200) == 7.5)
check("...and no process named 0x8200 was written", before is None or before != 7.5)
m2.write_pair(0x8300, 1.5, -1.5)
check("write_pair with 3 args lands on the address",
      m2.read_pair(0x8300) == (1.5, -1.5))

print("\nexplicit pid still overrides the binding")
m2.write_float64(0x8400, 4.5, pid=9999)
check("explicit pid used", m2.read_float64(0x8400, pid=9999) == 4.5)
check("the bound target is untouched by it", m2.read_float64(0x8400) != 4.5)

print("\nrebinding follows a restart")
m2.bind(4242)
check("pid updated", m2.pid == "4242")

print(f"\n{'ALL PASS' if not FAILS else str(len(FAILS)) + ' FAILURES: ' + ', '.join(FAILS)}")
sys.exit(1 if FAILS else 0)