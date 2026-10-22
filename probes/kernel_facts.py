"""What does THIS kernel actually support for data watchpoints?

The search result confirms the mechanics (alignment, bp_len in {1,2,4,8}, natural
alignment) and points at two checks worth running locally rather than reasoning about:

  1. CONFIG_HAVE_HW_BREAKPOINT -- if the kernel lacks the hw_breakpoint subsystem it
     cannot program watchpoint registers at all, and the failure is silent.
  2. dmesg for watchpoint/breakpoint lines -- the arm64 driver reports register
     exhaustion and DBGWCR configuration failures there.

Also worth establishing, because it explains a pattern in this session: how many
hardware breakpoints the device has in total. rdwatch works for EXECUTE, so at least
one BRP exists. Data watchpoints use different physical registers (WRPs vs BRPs) on
arm64 -- typically 2-4 each -- so "execute works" does not imply "data works".

Everything here is read-only.
"""
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
from hooker import Hook

hook = Hook("com.miniclip.eightballpool", serial="R9YRB07CKZH")
dev = hook.device
sh = dev.sh

print("=== kernel ===", flush=True)
print("  " + sh("uname -a"))
print("  perf_event_paranoid = " + sh("cat /proc/sys/kernel/perf_event_paranoid"))

print("\n=== CONFIG_HAVE_HW_BREAKPOINT ===", flush=True)
rel = sh("uname -r").strip()
for p in (f"/proc/config.gz", f"/boot/config-{rel}", "/proc/config"):
    r = sh(f"zcat {p} 2>/dev/null | grep -i 'HAVE_HW_BREAKPOINT\\|HW_BREAKPOINT' || "
           f"grep -i 'HAVE_HW_BREAKPOINT\\|HW_BREAKPOINT' {p} 2>/dev/null")
    print(f"  {p}: {r.strip()[:200] if r.strip() else '(not readable)'}")

print("\n=== dmesg: breakpoint / watchpoint / debug register ===", flush=True)
d = sh("dmesg 2>/dev/null | grep -iE 'watchpoint|breakpoint|hw_break|dbg|debug' | head -30")
print(f"  {d.strip() if d.strip() else '(no matching lines -- dmesg may be locked)'}")

print("\n=== /sys/kernel/debug/debug/0/ ===", flush=True)
r = sh("ls /sys/kernel/debug/debug/0/ 2>/dev/null | head -30")
print("  " + (r.strip() if r.strip()
              else "(empty or not mounted -- these per-CPU debug register files are "
                   "how you count how many WRPs the CPU has)"))
r = sh("cat /sys/kernel/debug/debug/0/nr_wps 2>/dev/null")
print(f"  nr_wps = {r.strip() if r.strip() else '(unreadable)'}")
r = sh("cat /sys/kernel/debug/debug/0/nr_bps 2>/dev/null")
print(f"  nr_bps = {r.strip() if r.strip() else '(unreadable)'}")

print("\n=== /sys/bus/event_source/devices ===", flush=True)
r = sh("ls /sys/bus/event_source/devices/ 2>/dev/null")
for line in r.splitlines():
    print(f"  {line}")

print("\n=== does perf see breakpoints as an event type? ===", flush=True)
r = sh("ls /sys/bus/event_source/devices/breakpoint/ 2>/dev/null")
print(f"  breakpoint event source: {'present' if r.strip() else 'ABSENT'}")
r = sh("cat /sys/bus/event_source/devices/breakpoint/type 2>/dev/null")
print(f"  its type = {r.strip() if r.strip() else '(unreadable)'}")
r = sh("cat /sys/bus/event_source/devices/breakpoint/format/* 2>/dev/null | head -20")
print(f"  format:\n{r.strip()[:400]}")