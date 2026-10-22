"""The one check every earlier version was missing.

wtest2 reported writing a buffer continuously, and /proc/pid/mem kept showing the
startup value. Two explanations fit, and they were never separated:

  (a) the store is not landing where we look
  (b) /proc/pid/mem is not observing that process

Until this is settled, "the watchpoint did not fire" cannot be read as "nothing writes
the field" -- which is exactly the claim the game test was making.

wtest3 does a SINGLE store and then blocks reading stdin. One store, no loop, no
copy-on-write, no cross-process remapping. If /proc/pid/mem shows the printed value,
(b) is refuted and the watchpoint counts become meaningful. If it does not, the reader
is the problem and the watchpoint was never under test at all.
"""
import struct
import os
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
from hooker import Hook

hook = Hook("com.miniclip.eightballpool", serial="R9YRB07CKZH")
dev = hook.device
sh = dev.sh

sh("pkill -9 -f wtest3")
# stdin must NOT be adb's: the writer blocks on read(0) to stay alive, and adb closes
# stdin when the shell returns, so read() hits EOF and the process exits immediately.
# That is why the first run reported an address and then vanished from pidof.
sh("nohup /data/local/tmp/wtest3 < /dev/null > /data/local/tmp/wt3.out 2>&1 &")
time.sleep(2)

out = sh("cat /data/local/tmp/wt3.out")
print("writer said:")
for line in out.splitlines():
    print(f"  {line}")

addr = wrote = None
for line in out.splitlines():
    if line.startswith("ADDR"):
        addr = int(line.split()[1], 16)
    if line.startswith("WROTE"):
        wrote = float(line.split()[1])
pid = (sh("pidof wtest3").split() or [None])[0]
print(f"\npid={pid}  addr={addr:#x}  wrote={wrote}")

if not pid or addr is None:
    raise SystemExit("writer did not start")

print("\n=== can /proc/pid/mem see that single store? ===", flush=True)
got = dev.read_mem(pid, addr, 8)
val = struct.unpack("<d", got)[0] if got else None
print(f"  /proc/pid/mem reads : {val}")
print(f"  writer printed     : {wrote}")
print(f"  raw bytes          : {got.hex() if got else None}")
seen = val is not None and abs(val - wrote) < 1e-9
print(f"  MATCHES            : {seen}")

print("\n=== and now the watchpoint, with the writer confirmed ===", flush=True)
if not seen:
    print("  /proc/pid/mem did NOT show a value the process demonstrably wrote.")
    print("  So the reader is not observing what we think, and every watchpoint")
    print("  count taken while reading through it was measuring the wrong thing.")
    print("  The kernel may well support data watchpoints perfectly well.")
else:
    for mode in ("w", "r", "rw"):
        o = sh(f"timeout 12 /data/local/tmp/rdwatchd {pid} {addr:x} 8 {mode} 0x1 8 3 2>&1", 40)
        n = -1
        for line in o.splitlines():
            if line.startswith("traps="):
                n = int(line.split()[0].split("=")[1])
        print(f"  mode={mode:<3} {'FIRED' if n > 0 else 'SILENT'}  traps={n}")

sh("pkill -9 -f wtest3")