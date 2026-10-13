"""Does BALL_STATE persist while the gate is HELD?

Task #6, and the cheap alternative to hunting for the code that reasserts it.

commit_balls.py wrote state=4, watched it hold 4.5 s, then revert to 1 about 6 s after
the gate was RELEASED. That timing is the whole question: if the reassertion is driven by
the same gated physics loop that respects our byte, holding the gate prevents it and
BALL_STATE is writable after all -- no scan needed.

    three phases, so the answer is unambiguous:
      1. write state=4, gate HELD      -> does it hold?
      2. still holding, 30 s later     -> it is the gate, not a timer
      3. release the gate, watch 20 s  -> does it revert?

Phase 3 is the control that makes phase 1 mean something: if it reverts on release every
time, then holding it is the whole trick and no further scanning is needed.

Uses the Gate harness, so every ball is restored even if this dies mid-run. Read-only
apart from the single state write.
"""
import struct
import sys
import time

sys.path.insert(0, "/home/bld/fridaHooker")
import predict_shot as P

HOLD_S = 30.0
RELEASE_S = 20.0

pid = P.sh(f"pidof {P.PKG}").split()[0]
print(f"pid={pid}\n")

with P.Gate(pid, secs=600) as g:
    cur = [e for e in P.snapshot(pid, g.arr) if e[2]["state"] == P.STATE_ONTABLE]
    # snapshot() yields (addr, blob, parsed); the coordinate lives in element 2.
    cue_entry = min(cur, key=lambda e: e[2]["x"])
    others = [e for e in cur if e[2]["x"] > cue_entry[2]["x"] + 20.0]
    if not others:
        raise SystemExit("no object balls on the table")
    addr = others[0][0]
    before = P.parse_ball(P.read_mem(pid, addr, P.BALL_SIZE))
    print(f"target: id {before['id']} @{addr:#x}  state={before['state']}\n")

    # ---- phase 1: write with the gate held ----
    P.write_mem(pid, addr + P.BALL_STATE, struct.pack("<i", 4))
    now = P.parse_ball(P.read_mem(pid, addr, P.BALL_SIZE))
    print(f"phase 1  wrote state=4, gate HELD -> state={now['state']}")
    if now["state"] != 4:
        print("  the write did not even stick momentarily")

    # ---- phase 2: hold and watch ----
    t0 = time.time()
    while time.time() - t0 < HOLD_S:
        g.require_gate()
        s = P.parse_ball(P.read_mem(pid, addr, P.BALL_SIZE))["state"]
        print(f"phase 2  t+{time.time() - t0:5.1f}s  gate held, state={s}", flush=True)
        if s != 4:
            print("  REVERTED WHILE THE GATE WAS HELD -- the gate is not what protects it")
            break
        time.sleep(4.0)

    held_ok = P.parse_ball(P.read_mem(pid, addr, P.BALL_SIZE))["state"] == 4
    print(f"\nheld for {HOLD_S:.0f}s: {'YES' if held_ok else 'NO'}\n")

    # ---- phase 3: release and watch (the control) ----
    P.sh("pkill -9 -f holdbyte")
    P.write_mem(pid, g.x22, g._flag)
    print(f"gate released, flag={P.read_mem(pid, g.x22, 1)[0]:#04x}\n")

    t0 = time.time()
    reverted_at = None
    while time.time() - t0 < RELEASE_S:
        s = P.parse_ball(P.read_mem(pid, addr, P.BALL_SIZE))["state"]
        print(f"phase 3  t+{time.time() - t0:5.1f}s  gate free, state={s}", flush=True)
        if s != 4:
            reverted_at = time.time() - t0
            break
        time.sleep(2.0)

    print()
    if held_ok and reverted_at is not None:
        print(f"VERDICT: holding the gate keeps BALL_STATE at 4 ({HOLD_S:.0f}s), and it "
              f"reverts {reverted_at:.1f}s after release.")
        print("The reassertion is driven by the gated loop, so the gate IS the lock.")
        print("Writing a rack is possible: hold the gate, write state, never release.")
    elif held_ok and reverted_at is None:
        print(f"VERDICT: held for {HOLD_S:.0f}s AND survived {RELEASE_S:.0f}s after "
              "release. The earlier revert did not reproduce -- worth repeating before "
              "concluding it is committable.")
    else:
        print("VERDICT: the gate does not protect it. The reassertion is not driven by")
        print("the gated loop, so task #5 (find the writer) is the only route.")

print("\nrestored by the Gate harness")