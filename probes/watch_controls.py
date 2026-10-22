"""Does the data watchpoint work at all, or is the zero real?

A watchpoint on ball+0x30 returned traps=0 with the gate held. Three explanations, and
only one of them is a finding:

  1. the gate dropped mid-probe
  2. the physics tid moved
  3. nothing writes that field

A control separates them. If an EXECUTE breakpoint at the same address as the live
physics fetch fires, then the gate is held and the tid is right, and the watchpoint's
zero is about the watchpoint or the field -- not about the setup.

The second control matters as much: a watchpoint on a field that is definitely written
(ball+0x20, position, which changes every frame a ball moves) MUST fire. If that one is
also silent, the watchpoint mechanism itself is not working, and the velocity zero says
nothing at all.

This is the discipline Method already enforces, applied to a new mechanism.
Read-only.
"""
import struct
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
from hooker import Hook
from hooker.targets.eightballpool import PhysicsGate, BALL_POS, BALL_VEL, BALL_STATE, BALL_ID
BALL_ID = 0xA8

hook = Hook("com.miniclip.eightballpool", serial="R9YRB07CKZH")
print(f"pid={hook.pid}\n", flush=True)


def probe(cmd):
    return hook.device.sh(f"{cmd} 2>&1")


def traps_of(out):
    for line in out.splitlines():
        if line.startswith("traps="):
            return int(line.split()[0].split("=")[1])
    return -1


with PhysicsGate(hook) as g:
    tid = hook.tid
    cue = g.cue()
    print(f"tid={tid}  fetch={g.fetch:#x}  cue@{cue:#x}\n", flush=True)

    # --- control A: execute breakpoint at the ball fetch. Must fire. ---
    g.require()
    print("control A: EXECUTE breakpoint at the ball fetch (must fire)")
    a = probe(f"timeout 12 /data/local/tmp/rdwatch {tid} {g.fetch:x} 0x1 8 1")
    ta = traps_of(a)
    print(f"   traps={ta}\n")

    # --- control B: data watchpoint on POSITION, which moves every frame. Must fire. ---
    g.require()
    print("control B: DATA watchpoint on ball+0x20 (position) len=8 (must fire)")
    b = probe(f"timeout 14 /data/local/tmp/rdwatchd {tid} {cue + BALL_POS:x} 8 w 0x1 10 3")
    tb = traps_of(b)
    hits_b = [l for l in b.splitlines() if l.strip().startswith("ip=")]
    print(f"   traps={tb}   sample lines={len(hits_b)}")
    for l in hits_b[:3]:
        print(f"     {l.strip()}")
    print()

    if tb <= 0:
        print("CONTROL B SILENT. The data watchpoint mechanism does not fire on a field")
        print("that is known to be written every frame, so the velocity result says")
        print("nothing. Do not draw a conclusion from it.")
        print("\nChecking whether the kernel accepted the event at all:")
        r = hook.device.sh(
            f"timeout 6 /data/local/tmp/rdwatchd {tid} {cue + BALL_POS:x} 8 w 0x1 3 1")
        for line in r.splitlines()[:3]:
            print(f"   {line.strip()}")
    else:
        print("control B FIRED -- the mechanism works and the field is watched.")
        print("Proceeding to discriminate the velocity result.")

        # --- the actual question, with the gate verified immediately before ---
        g.require()
        print(f"\nvelocity field ball+0x30 ({cue + BALL_VEL:#x}), mode=w, len=8")
        c = probe(f"timeout 14 /data/local/tmp/rdwatchd {tid} {cue + BALL_VEL:x} 8 w 0x1 10 3")
        print(f"   traps={traps_of(c)}")
        for l in [l for l in c.splitlines() if l.strip().startswith("ip=")][:3]:
            print(f"     {l.strip()}")

        # --- mode discrimination: reads should differ sharply from writes ---
        g.require()
        d = probe(f"timeout 14 /data/local/tmp/rdwatchd {tid} {cue + BALL_VEL:x} 8 r 0x1 10 3")
        print(f"\n   same address, mode=r: traps={traps_of(d)}")
        print("   if mode=r equals mode=w exactly, bp_type parsing is wrong and any")
        print("   conclusion drawn from these counts is void.")

        # --- negative control: BALL_ID is set once at spawn, should be silent ---
        g.require()
        e = probe(f"timeout 12 /data/local/tmp/rdwatchd {tid} {cue + BALL_ID:x} 4 w 0x1 8 2")
        print(f"\n   negative control, ball+0xA8 (id, set once): traps={traps_of(e)}")
        print("   a watchpoint that fires on everything is as wrong as one that fires on")
        print("   nothing; only the pair distinguishes working from misconfigured.")

print("\nrestored by the Gate harness")