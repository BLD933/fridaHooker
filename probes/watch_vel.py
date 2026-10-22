"""Smoke test: watch a ball's velocity field and see who writes it.

This is the question the last week of scanning could not answer. Five Ghidra-found
str d0,[x?,#0x30] sites were all dead on arrival, and the aim formula computed in
FUN_7888D06720 never executed either. A data watchpoint asks the kernel instead of
guessing: it fires at the instruction that writes the address.

Three phases, because a zero here is meaningless without knowing which of them it is:

  1. ALIGNMENT -- a misaligned address is rejected with EINVAL, which is
     indistinguishable from a permission failure unless checked separately.
  2. IDLE      -- with the gate held and physics running, the integrator writes
     velocity every frame. A watchpoint on ball+0x30 must fire hundreds of times.
     The control is the execute probe on the fetch, which must fire too.
  3. IDENTITY  -- the recorded ip must be inside the engine, and must differ per run
     only if the code path differs. One hit names the writer; that is the payload.

Read-only. Nothing is written to the game.
"""
import struct
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
from hooker import Hook
from hooker.targets.eightballpool import PhysicsGate, BALL_VEL, BALL_STATE

hook = Hook("com.miniclip.eightballpool", serial="R9YRB07CKZH")
print(f"pid={hook.pid}\n")

with PhysicsGate(hook) as g:
    print(f"step={g.step:#x}  fetch={g.fetch:#x}  tid={hook.tid}  balls={len(g.balls)}")

    # ---------- 1. alignment, checked by us rather than by errno ----------
    print("\n1. alignment validation")
    cue = g.cue()
    vaddr = cue + BALL_VEL
    for addr, ln, why in ((vaddr, 8, "velocity, 8 bytes"),
                          (cue + BALL_STATE, 4, "state, 4 bytes"),
                          (vaddr + 2, 8, "deliberately misaligned")):
        out = hook.device.sh(
            f"/data/local/tmp/rdwatchd {hook.tid} {addr:x} {ln} w 0x1 1 1 2>&1 | head -1")
        tag = "MISALIGNED (expected)" if (addr % ln) else "aligned"
        print(f"   {why:<28} addr={addr:#x} len={ln}  {tag}")
        print(f"     {out.strip()[:100]}")

    # ---------- 2. does it fire during normal physics ----------
    print(f"\n2. watchpoint on the cue's velocity field ({vaddr:#x}), gate held")
    g.require()
    out = hook.device.sh(
        f"/data/local/tmp/rdwatchd {hook.tid} {vaddr:x} 8 w 0x1 8 4 2>&1")
    print("   raw output:")
    for line in out.splitlines()[:8]:
        print(f"     {line}")

    # A sample line is a HIT only if it carries a faulting address. The banner also
    # contains "addr=", and the banner prints the WATCHED address -- so matching on
    # "addr=" alone reports a banner as a hit. That is exactly the kind of confusable
    # near-miss this project keeps paying for, so the discriminator is explicit.
    hits = [l for l in out.splitlines()
            if "ip=" in l and "addr=" in l and l.strip().startswith("ip=")]
    summary = next((l for l in out.splitlines() if l.startswith("traps=")), "?")
    print(f"   summary: {summary.strip()}")

    if hits:
        print(f"\n   {len(hits)} HITS -- the watchpoint works")
        for line in hits[:4]:
            parts = dict(p.split("=", 1) for p in line.split() if "=" in p)
            print(f"     writer ip={parts.get('ip','?')}  "
                  f"faulting mem={parts.get('addr','?')}")
    else:
        print(f"\n   NO HITS ({summary.strip()}). The watchpoint armed but nothing")
        print("   wrote that field during the window. Three possible causes, and")
        print("   only the third is a finding:")
        print("     1. the gate dropped mid-probe   -> check g.require()")
        print("     2. the physics tid moved        -> thread_reaching again")
        print("     3. this field is genuinely not written here")