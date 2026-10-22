"""Chase the REAL ball struct, on the live game, and read the via chain.

Two chases, one arming, at the game's own ball fetch:

  A. x26 -- the per-ball struct pointer for this iteration.  The chase reads the
     ball's own fields: the halfwidth at +0x10 (136.0 for every ball on this table),
     the position and velocity, and the index at +0xA8.

  B. x8 -- the BALL-POINTER ARRAY, followed through a pointer.  The array holds one
     pointer per ball, so a via chase at offset 0 follows the array's first element to
     a ball, and the second level reads that ball's fields.

B is the one that exercises the SECOND level of a via chain, and it does it on the
game's own data rather than on a fixture.  It is also the case that the parser's
decimal bug made wrong: ball_index at +0xA8 reads 0..15, and a value read in the
wrong base comes back as 16..21 for six of the sixteen balls.

The gate byte is held high for the duration, because the fetch early-outs unless the
timestep advances -- so the loop is only reachable while the body runs.

Read-only apart from the gate byte, which is restored on exit.
"""
import os
import re
import struct
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # repo root: the libraries and the built probes live here
SELF = os.path.dirname(os.path.abspath(__file__))                   # this script's own directory
sys.path.insert(0, HERE)
import predict_shot as P
from hooker import Hook
from hooker.watch import Chase, ChaseField

PKG = "com.miniclip.eightballpool"
MASK = ["x0", "x1", "x8", "x19", "x22", "x26", "x29", "x30", "sp"]

hook = Hook(PKG, serial="R9YRB07CKZH")
# The pid as an INT.  `pidof` prints text, and several of predict_shot's helpers
# format it into a cache key with "%d" -- which raises on a string.
pid = int(P.sh(f"pidof {PKG}").split()[0])
base = P.engine_base(pid)
step, fetch = P.find_step_and_fetch(pid, base)
P.PHYS_TID, hits = P.pick_physics_tid(pid, base, step)
print(f"pid={pid}  tid={P.PHYS_TID}  base={base:#x}")
print(f"  step={step:#x}  fetch={fetch:#x}  ({hits} hits at the step)\n")

# x22 arrives at step entry; its first byte is the flag the body's first test reads.
out = P.sh(f"timeout 20 /data/local/tmp/rdwatch {P.PHYS_TID} {step:x} {(1 << 1):#x} 15 1 2>&1",
           timeout=40)
X22 = None
for line in out.splitlines():
    if "x1=" in line:
        X22 = int(line.split("x1=")[1].split()[0], 16)
        break
if X22 is None:
    raise SystemExit("the step did not trap -- cannot locate x22")
print(f"x22 = {X22:#x}")

saved_flag = P.read_mem(pid, X22, 1)
saved_dt = P.read_mem(pid, X22 + 8, 8)

# THE BALL'S FIELDS.  The halfwidth is the validator: 136.0 for every ball on this
# table, and nothing else in the heap reads that.
BALL_FIELDS = [ChaseField(0x10, "f64"),    # tableHalfWidth -- the validator
               ChaseField(0x20, "f64"),    # position x
               ChaseField(0x28, "f64"),    # position y
               ChaseField(0x30, "f64"),    # velocity x
               ChaseField(0x38, "f64"),    # velocity y
               ChaseField(0x40, "f64"),    # radius
               ChaseField(0xA4, "u32"),    # state -- 1 resting, 2 moving, 4 potted
               ChaseField(0xA8, "u32")]    # ball index -- 0..15

chase_ball = Chase("x26", BALL_FIELDS)
# THE VIA CHASE.  x8 is the ball-pointer ARRAY; its first element is a pointer to a
# ball, so the via level reads that ball's fields.  The via level prints the RAW
# BYTES with no type token, so every field comes back as a raw integer -- which is
# what makes the halfwidth check a bit pattern rather than a float.
chase_via = Chase("x8", [ChaseField(0x10, "f64"), ChaseField(0xA4, "u32"),
                          ChaseField(0xA8, "u32")], via=0)

# THE BALL WITH INDEX 10 -- the case the old decimal bug turned into 16.
#
# The array is one pointer per ball, 8 bytes apart, and the snapshot shows element k
# holding the ball whose index is k.  So the element at +0x50 is the ball with index
# 10, and a value read in the wrong base comes back as 16.  Indexes 0..9 read the
# same in either base, which is why the bug survived: six of sixteen balls, and the
# six that were double-digit.
chase_via10 = Chase("x8", [ChaseField(0x10, "f64"), ChaseField(0xA4, "u32"),
                            ChaseField(0xA8, "u32")], via=0x50)

# ARMED AT THE INSTRUCTION AFTER THE LOAD.
#
# The fetch is `ldr x26, [x8, x27, lsl #3]` -- the load IS the ball pointer.  At the
# address of that instruction the CPU has not executed it yet, so x26 still holds
# whatever the PREVIOUS iteration left, and a trap there reads a stale pointer.  It
# read one that was not a ball at all: the halfwidth came back as -0.0 and the state
# as 120.  One instruction later, x26 holds the ball this iteration fetched.
#
# A stale register is the classic "the probe was armed one instruction too early" and
# it reads as "the struct is wrong", which is what it looked like.
arm_at = fetch + 4

print(f"\nchase A: {chase_ball.spec()}")
print(f"chase B: {chase_via.spec()}")

gold = {}
held = False
try:
    P.root(f"nohup /data/local/tmp/holdbyte {pid} {X22:X} 01 120 "
           f">/data/local/tmp/hold.out 2>&1 &")
    time.sleep(1.2)
    if P.read_mem(pid, X22, 1)[0] != 1:
        raise SystemExit("the flag did not stick -- aborting before touching the table")
    held = True
    print("flag held high")

    res = hook.watcher.bt_trap(P.PHYS_TID, arm_at, regs=MASK, secs=20, n_want=1,
                               depth=6, chase=[chase_ball, chase_via, chase_via10],
                               n_chase=1)
    print(f"\ntraps={res.traps}  frames={len(res.frames)}  chase entries={len(res.chase)}")
    if res.traps == 0:
        raise SystemExit("no traps -- a control failure, not a chase failure")

    print("\n--- the device's raw output, the chase lines only ---")
    for line in res.raw.splitlines():
        s = line.strip()
        if s.startswith("chase") or s.startswith("via ") or re.match(r"\+[0-9a-f]", s):
            print("  " + s)

    print("\n--- what the parser made of it ---")
    for r, ptr, fs in res.chase:
        print(f"  {r} = {ptr:#x}")
        for off, typ, val, via in fs:
            print(f"    {'via ' if via else '    '}+{off:#06x} {typ:4s} {val}")

    # The snapshot, so the chase can be checked against the game's OWN reading of the
    # same balls.  The chase reads inside the trap window; the snapshot reads later,
    # so the positions will differ -- but the halfwidth, the radius, the state and the
    # index will not.
    arr, dt, traps = P.parse_probe(P.sh(
        f"timeout 25 /data/local/tmp/rdwatch {P.PHYS_TID} {fetch:x} {(1 << 8):#x} 15 1 2>&1",
        timeout=45))
    print(f"\narray={arr:#x} (from the fetch)  traps={traps}")
    balls = P.snapshot(pid, arr) if arr else []
    print(f"the game's own snapshot: {len(balls)} balls")
    for p, blob, b in balls:
        print(f"  {p:#x}  id={b['id']:2d}  pos=({b['x']:9.3f},{b['y']:9.3f})  "
              f"state={b['state']}  hw={b.get('halfw')}")

    checks = []
    entries = {r: (p, fs) for r, p, fs in res.chase}

    # ---- A: the per-ball struct
    if "x26" in entries:
        ptr, fs = entries["x26"]
        byoff = {f[0]: f[2] for f in fs if not f[3]}
        hw = byoff.get(0x10)
        checks.append((f"the halfwidth at +0x10 reads 136.0 (got {hw!r})",
                       hw is not None and abs(hw - 136.0) <= 0.05))
        radius = byoff.get(0x40)
        checks.append((f"the radius at +0x40 reads ~3.80 (got {radius!r})",
                       radius is not None and abs(radius - 3.8005) < 0.01))
        state = byoff.get(0xA4)
        checks.append((f"the state at +0xA4 is 1, 2 or 4 (got {state!r})",
                       state in (1, 2, 4)))
        index = byoff.get(0xA8)
        # THE BUG THIS CHECK EXISTS FOR.  ball_index is 0..15.  A value read in the
        # wrong base comes back as 16..21 for six of the sixteen balls -- and a
        # plausible range check would not catch it, because 21 looks like a number.
        checks.append((f"the ball index at +0xA8 is 0..15 (got {index!r})",
                       index is not None and 0 <= index <= 15))
    else:
        checks.append(("the per-ball chase produced an entry", False))

    # ---- B: the via chain, through the ball-pointer array
    if "x8" in entries:
        ptr, fs = entries["x8"]
        via = {f[0]: f[2] for f in fs if f[3]}
        checks.append((f"the via level produced fields ({len(via)} of them)",
                       len(via) > 0))
        if via:
            # The halfwidth at +0x10 of the ball the array points at, as RAW BYTES.
            # 136.0 is 0x4060800000000000 in IEEE-754 double.
            want = struct.unpack("<Q", struct.pack("<d", 136.0))[0]
            got = via.get(0x10)
            checks.append((f"the via level's halfwidth bits are 136.0's "
                           f"({got:#x} vs {want:#x})", got == want))
            index = via.get(0xA8)
            checks.append((f"the via level's ball index is 0..15 (got {index!r})",
                           index is not None and 0 <= index <= 15))
            state = via.get(0xA4)
            checks.append((f"the via level's state is 1, 2 or 4 (got {state!r})",
                           state in (1, 2, 4)))
    else:
        checks.append(("the via chase produced an entry", False))

    # ---- B2: the ball with index 10, read through the array
    #
    # THE CASE THE OLD DECIMAL BUG TURNED INTO 16.  The index is a u32 at +0xA8 and
    # the device prints u32 in DECIMAL, so 10 read in the wrong base is 16.  Indexes
    # 0..9 read the same in either base -- which is exactly why the bug survived the
    # validator, and why six of the sixteen balls reported the wrong index.
    #
    # The chase entries come back IN THE ORDER THEY WERE ASKED FOR, and a via chase
    # has its base RETARGETED to the pointer's target -- so the third entry is the
    # one that followed element 10 of the array.
    if len(res.chase) >= 3:
        p10, fs10 = res.chase[2][1], res.chase[2][2]
        # The array's element 10 is the ball with index 10 -- and the game's own
        # snapshot says which pointer that is.
        want_ptr = None
        for bp, _blob, b in balls:
            if b["id"] == 10:
                want_ptr = bp
        checks.append((f"the via chase at +0x50 reached the ball with index 10 "
                       f"({p10:#x} vs {want_ptr:#x})",
                       want_ptr is not None and p10 == want_ptr))
        via10_fields = {f[0]: f[2] for f in fs10 if f[3]}
        index10 = via10_fields.get(0xA8)
        checks.append((f"the ball with index 10 reads 10, not 16 (got {index10!r})",
                       index10 == 10))
    else:
        checks.append((f"the via chase at +0x50 produced an entry "
                       f"({len(res.chase)} entries)", False))

    print()
    for name, ok in checks:
        print(f"  {'ok  ' if ok else 'FAIL'} {name}")
    allok = all(ok for _, ok in checks)
    print(f"\n  {'ok  ' if allok else 'FAIL'} the real ball struct is chased correctly, "
          f"and the via chain reaches a ball through the array")
    if not allok:
        raise SystemExit(1)
finally:
    P.sh("pkill -9 -f holdbyte")
    time.sleep(0.5)
    for p, blob in (gold or {}).items():
        P.write_mem(pid, p, blob)
    P.write_mem(pid, X22, saved_flag)
    P.write_mem(pid, X22 + 8, saved_dt)
    print("\nrestored the flag and the dt")
