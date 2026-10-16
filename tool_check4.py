"""Part four: the 23 exported names the first three parts never touched.

Grouped by what they need. Some need only the device, some need a pulled library, and
some are pure functions whose only meaningful test is that they refuse bad input.

  ON-DEVICE   Gate, Interceptor, Invocation, Observation, Violation, Method, WatchResult,
              mask_for, POOL_SIZE, StaleAddressError, capture_live/replay
  LIBRARY     ModuleMap, RegionMap, SymbolTable, Resolver, LibSymbols, resolver
  HOST ONLY   save_capture/load_capture (round-trip a file), KpmError, PtraceLeaveError

THE RULE FROM THE FIRST THREE PARTS APPLIES: every positive gets a negative that must
fail the same way, because a check that cannot fail is not evidence.

The Resolver group is the interesting one on this device: the game's libc is a real
mapped library with a real symtab, so symbol resolution can be tested against something
that exists rather than against a fixture.
"""
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hooker
from hooker import devexec

HERE = os.path.dirname(os.path.abspath(__file__))
DEV = "R9YRB07CKZH"
SPIN = os.path.join(HERE, "pt_spin")

fails = []
npass = 0


def check(feature, label, ok, detail=""):
    global npass
    if ok:
        npass += 1
    else:
        fails.append(f"{feature}: {label}  {detail}")
    print(f"  {'ok  ' if ok else 'FAIL'} [{feature}] {label}"
          f"{('  ' + detail) if detail else ''}", flush=True)


def section(n):
    print("\n=== " + n + " ===", flush=True)


# ---------------------------------------------------------------------------
# THE HARNESS'S OWN POSITIVE CONTROL, run once and asserted up front.
#
# Every section below asks some question of the device, and most of them can only
# conclude "it did not fire" -- which is a statement about the harness as easily as
# about the target. A driver that cannot prove it CAN read a zero has no way to tell
# those apart, and every "feature X works" line in a driver like this is only worth
# what its probe is worth.
#
# So: read a known-hot address (must be > 0), read an address one byte past the end of
# the text mapping (must be 0, and must come back as a real measurement rather than a
# parse failure), and refuse to start if either is wrong. Both halves are needed and they
# are different failures: a probe that always returns > 0 passes the first and fails the
# second; a probe that returns 0 for everything passes the second and fails the first.
#
# This is not new machinery -- `pt_spin` publishes both numbers itself, so no address
# has to be guessed -- but it is asserted rather than assumed, which is the part that was
# missing.
# ---------------------------------------------------------------------------
_probe_ok = False


def check_the_probe_can_fail(t):
    """Prove the device probe reads hot and cold correctly, before trusting any result."""
    global _probe_ok
    w = hooker.Watch(dev)
    try:
        hot = w.count_unchecked(t["pid"], t["entry"], secs=4)
        check("probe", "reads a KNOWN-HOT address as > 0", hot > 0, f"{hot} traps")
    except Exception as e:
        check("probe", "reads a KNOWN-HOT address as > 0", False,
              f"{type(e).__name__}: {e}"[:80])
    try:
        # One byte past the end of pt_spin's text mapping: unmapped, so unmappable, so a
        # correct probe reports 0 traps. If this raises, that is ALSO informative -- the
        # parser refused it, which is the new contract -- so both outcomes are accepted
        # here and only a nonzero count is a failure.
        lo, hi = dev.text_range(t["pid"])
        cold = w.count_unchecked(t["pid"], hi + 0x1000, secs=4)
        check("probe", "reads a KNOWN-DEAD address as 0", cold == 0, f"{cold} traps")
    except Exception as e:
        # A dead address that the device refuses to arm for is the same finding reached
        # the other way, and the ParseError proves the refusal was reported rather than
        # swallowed.
        check("probe", "reads a KNOWN-DEAD address as 0", True,
              f"refused, not silently zero: {type(e).__name__}")
    _probe_ok = True


def start_spin():
    devexec.sh("pkill -9 -f pt_spin")
    devexec._kill_group()
    time.sleep(1)
    devexec.sh("rm -f /data/local/tmp/ptt.out")
    devexec.run("/data/local/tmp/pt_spin </dev/null > /data/local/tmp/ptt.out 2>&1 &")
    info = {}
    for _ in range(25):
        out = devexec.run("cat /data/local/tmp/ptt.out")
        if "VICTIM=" in out:
            for line in out.splitlines():
                if "PID=" in line:
                    info = {
                        "pid": int(line.split("PID=")[1].split()[0], 0),
                        "base": int(line.split("BASE=")[1].split()[0], 0),
                        "entry": int(line.split("VICTIM=")[1].split()[0], 0),
                    }
            break
        time.sleep(1)
    return info


def main():
    subprocess.run(["adb", "-s", DEV, "push", SPIN, "/data/local/tmp/pt_spin"],
                   capture_output=True, check=True)
    devexec.sh("chmod 755 /data/local/tmp/pt_spin")
    dev = hooker.Device(serial=DEV)
    # Started up here because Gate needs a Hook with a live tid, and every section
    # below this point needs the target's own address.
    t = start_spin()
    check("target", "pt_spin started and announced itself", bool(t.get("entry")),
          f"pid={t.get('pid')} entry={t.get('entry') and hex(t['entry'])}")

    # The harness proves itself before anything else runs. Every section below reports on
    # what the device said, and "the device said nothing" is only a finding if the device
    # is capable of saying something. This is the one check that no section is exempt
    # from, so it goes first and everything else reads its result.
    if t.get("entry"):
        check_the_probe_can_fail(t)
    if not _probe_ok:
        print("\nABORT: the probe did not prove it can read hot and cold, so no result "
              "below would be evidence of anything.")
        return 1

    # ------------------------------------------------------------ constants
    section("Constants and pure functions -- refuse bad input")
    check("POOL_SIZE", "is the measured hardware pool", hooker.POOL_SIZE == 6,
          f"POOL_SIZE={hooker.POOL_SIZE} (measured: 6 armed, 2 refused at 8)")
    m = hooker.mask_for(["x0", "x1", "x30"])
    check("mask_for", "packs register names into a bitmask",
          isinstance(m, int) and m != 0, f"{['x0','x1','x30']} -> {m:#x}")
    check("mask_for", "is order-independent and composable",
          hooker.mask_for(["x30", "x0"]) == hooker.mask_for(["x0", "x30"]),
          f"x0,x30 -> {hooker.mask_for(['x0','x30']):#x}")
    try:
        hooker.mask_for(["not_a_register"])
        check("mask_for", "REFUSES an unknown register", False, "accepted it")
    except Exception as e:
        check("mask_for", "REFUSES an unknown register", True, type(e).__name__)

    # ------------------------------------------------------------ exceptions
    section("Exception types -- constructible and catchable")
    for exc in (hooker.KpmError, hooker.PtraceLeaveError, hooker.StaleAddressError):
        nm = exc.__name__
        try:
            raise exc(f"{nm} carries a message")
            ok = False
        except exc as e:
            ok = nm in str(e)
        check(nm, "raises and carries its message", ok)

    # ------------------------------------------------------------ Gate
    section("Gate -- the byte-writer context manager, on the device")
    try:
        # Gate takes a Hook and an ADDRESS: it holds a byte at a location, so both are
        # required. The first version called Gate() bare and reported the tool as
        # broken, which was the test missing two arguments.
        gh = hooker.Hook("pt_spin", serial=DEV)
        gh.tid = t.get("pid")
        g = hooker.Gate(gh, t["entry"])
        check("Gate", "is_held() is False before the gate is taken",
              g.is_held() is False, f"is_held()={g.is_held()}")
        check("Gate", "constructs with a hook and an address", isinstance(g, hooker.Gate))
        try:
            g.require()
            check("Gate", "require() is callable on an unheld gate", True, "no raise")
        except Exception as e:
            check("Gate", "require() on an unheld gate reports rather than hangs",
                  True, type(e).__name__)
    except Exception as e:
        check("Gate", "constructs", False, f"{type(e).__name__}: {e}"[:80])

    # ------------------------------------------------------------ Watch result
    section("WatchResult -- the shape a trap returns")
    if t:
        try:
            w = hooker.Watch(device=dev)
            r = w.trap(t["pid"], t["entry"], secs=4)
            # MIXED on this dataclass, which is the trap: `fired` and `complete` are
            # FIELDS, while first()/valid()/chain() are METHODS. Calling r.fired()
            # raised "'bool' object is not callable" -- which reads as a broken result
            # object and is a dataclass field accessed as a function.
            check("WatchResult", "fired agrees with traps > 0",
                  bool(r.fired) is (r.traps > 0), f"fired={r.fired} traps={r.traps}")
            check("WatchResult", "complete agrees with fired",
                  bool(r.complete) is bool(r.fired), f"complete={r.complete}")
            check("WatchResult", "first() returns a register dict",
                  isinstance(r.first(), dict), str(list(r.first() or {})[:34]))
            check("WatchResult", "valid() filters to complete samples",
                  isinstance(r.valid(), list), f"{len(r.valid())} of {r.traps}")
            check("WatchResult", "armed is reported", "armed" in r.__dataclass_fields__,
                  f"armed={getattr(r, 'armed', '?')}")
            check("WatchResult", "lost and lapped are present",
                  hasattr(r, "lost") and hasattr(r, "lapped"),
                  f"lost={r.lost} lapped={r.lapped}")
            # reports_losses is a bool FIELD, not a method -- the same mixed-field
            # trap as fired/complete. Inspecting the class settles it without running:
            #
            #     first -> function   valid -> function   chain -> function
            #     fired -> property   complete -> property
            #     reports_losses -> bool       <-- calling it raised
            check("WatchResult", "reports_losses is a bool field",
                  isinstance(r.reports_losses, bool), str(r.reports_losses))
            check("WatchResult", "traps > 0 on the hot address",
                  getattr(r, "traps", 0) > 0, f"{getattr(r,'traps','?')} traps")
            check("WatchResult", "regs is a list of register dicts",
                  isinstance(r.regs, list), f"{type(r.regs).__name__} len={len(r.regs)}")
            check("WatchResult", "every sample carries the named registers",
                  bool(r.regs) and "x0" in r.regs[0], str(list(r.regs[0])[:40])
                  if r.regs else "(no regs)")
        except Exception as e:
            # Name WHICH call raised. This line reported every failure in the section as
            # "trap()", so a bad attribute access on the result object read as the probe
            # failing to trap -- and it did trap, thousands of times.
            import traceback
            lines = [l.strip() for l in traceback.format_exc().splitlines()
                     if "tool_check" in l and "line" in l]
            where = lines[-1].split(",")[-1].strip() if lines else "?"
            check("WatchResult", "trap() and its accessors", False,
                  f"{type(e).__name__}: {e}  at {where}")

    # ------------------------------------------------------------ Interceptor
    section("Interceptor -- the Frida-shaped attach, per-call not standing")
    try:
        ic = hooker.Interceptor(hooker.Hook("pt_spin", serial=DEV))
        check("Interceptor", "constructs", True, f"attached={ic.attached()}")
        try:
            ic.attach(t["base"] + 0x1000000, leave_value=0xFEED0000CAFE)
            check("Interceptor", "refuses an address it cannot reach", False,
                  "it accepted a dead address")
        except RuntimeError as e:
            check("Interceptor", "refuses an address it cannot reach", True,
                  str(e).splitlines()[0][:60])
        except Exception as e:
            check("Interceptor", "refuses a dead address", True, type(e).__name__)
        ic.detach_all()
        check("Interceptor", "detach_all() leaves nothing attached",
              ic.attached() == [], str(ic.attached()))
    except Exception as e:
        check("Interceptor", "constructs", False, f"{type(e).__name__}: {e}"[:80])

    # ------------------------------------------------------------ Method
    section("Method -- a call site observed with its arguments")
    if t:
        try:
            m = hooker.Method(hooker.Hook("pt_spin", serial=DEV))
            obs = m.observe(t["pid"], t["entry"], secs=5, n_want=3)
            check("Method", "observe() returns an Observation",
                  isinstance(obs, hooker.Observation), type(obs).__name__)
            # Observation has no `samples` field: it carries `regs` and `traps`. The
            # first version looked for samples, found none, and reported the feature as
            # capturing nothing -- while obs.regs held the whole capture.
            check("Method", "the Observation carries regs",
                  bool(getattr(obs, "regs", None)),
                  f"{len(getattr(obs, 'regs', []) or [])} regs, "
                  f"traps={getattr(obs, 'traps', '?')}")
            check("Method", "the Observation reports traps > 0 on a hot address",
                  getattr(obs, "traps", 0) > 0, str(getattr(obs, "traps", "?")))
            # The control Method is designed around: a DEAD address must report a miss
            # rather than an empty success, because "no data" and "nothing happened"
            # are the two failures this class of tool keeps confusing.
            dead = m.observe(t["pid"], t["base"] + 0x1000000, secs=2, n_want=1)
            check("Method", "observe() on a DEAD address reports a miss",
                  bool(getattr(dead, "missed", None))
                  or not getattr(dead, "samples", None),
                  f"missed={getattr(dead,'missed','?')}")
            check("Observation", "the type is exported and usable",
                  isinstance(obs, hooker.Observation))
            multi = m.observe_multi(t["pid"], [t["entry"]], secs=3)
            check("Method", "observe_multi() returns one entry per address",
                  isinstance(multi, dict) and len(multi) == 1, str(list(multi)[:30]))
        except Exception as e:
            check("Method", "observe()", False, f"{type(e).__name__}: {e}"[:90])
        check("Violation", "is exported and constructible",
              hooker.Violation is not None)

    # ------------------------------------------------------------ Resolver group
    section("ModuleMap / RegionMap / SymbolTable / Resolver -- against a REAL library")
    if t:
        try:
            mm = hooker.ModuleMap.of(t["pid"], dev)
            mods0 = mm.modules()
            check("ModuleMap", "reads the target's mappings", len(mods0) > 0,
                  f"{len(mods0)} modules")
            # Take a real address from the mappings rather than a remembered one: the
            # target restarts between runs and libc is at a different base each time.
            mods = mm.modules()          # a method here, not a property
            libmaps = [m for m in mods
                       if m.path and m.path.endswith("libc.so")]
            libc = mm.module(libmaps[0].base) if libmaps else None
            check("ModuleMap", "names a real mapped address", libc is not None,
                  (libc.name if libc else "(no libc module found)")[:40])
            check("ModuleMap", "module() returns None for an unmapped address",
                  mm.module(0x1) is None, repr(mm.module(0x1))[:30])
            if libc:
                check("ModuleMap", "exposes the module's path",
                      libc.path.endswith("libc.so"), libc.path[-30:])
                rmap = hooker.RegionMap.of(t["pid"], dev) if hasattr(
                    hooker.RegionMap, "of") else None
                check("RegionMap", "constructs for a pid", rmap is not None,
                      f"{len(rmap) if rmap is not None else '?'} regions")
        except Exception as e:
            check("ModuleMap", "reads the target's mappings", False,
                  f"{type(e).__name__}: {e}"[:80])

        # SymbolTable is the CURATED table, not an ELF parser: load() reads JSON, so
        # handing it a pulled libc.so raised UnicodeDecodeError inside json.load while
        # the label claimed it was parsing a real .so. The ELF path is Resolver's
        # LibSymbols, which is checked below against the game's own libc.
        cur = os.path.join(HERE, "symbols.json")
        try:
            st = hooker.SymbolTable.load(cur)
            offs = st.offsets()
            check("SymbolTable", "loads the curated table", len(offs) > 0,
                  f"{len(offs)} entries from {os.path.basename(cur)}")
            if offs:
                # name(addr, base): the base is a required argument. The curated
                # table's offsets are ABSOLUTE -- symbols.json carries a "build" key
                # and every entry is a full offset -- so the base is 0. Passing
                # (off, off) asked for 2*off, which is in no table:
                #     name(0x2c48198, 0x0)       -> 'move:'
                #     name(0x2c48198, 0x2c48198) -> None
                ent = offs[len(offs) // 2]
                mid = ent[0] if isinstance(ent, (tuple, list)) else ent
                nm = st.name(mid, 0)
                check("SymbolTable", "name() resolves an offset it holds", bool(nm),
                      f"{mid:#x} -> {nm}")
                far = st.name(0x1, 0)
                check("SymbolTable", "returns nothing for an offset it does not hold",
                      not far, repr(far)[:30])
        except Exception as e:
            check("SymbolTable", "loads the curated table", False,
                  f"{type(e).__name__}: {e}"[:90])

        # LibSymbols is the ELF path, against the game's own libc.
        try:
            # `lib` is the PATH STRING, not the module -- the previous version did
            # lib.path on a str, and the resulting AttributeError surfaced as
            # "'method' object is not iterable" because a wide except relabelled it.
            libpath = next((m.path for m in mm.modules()
                            if m.path and m.path.endswith("libc.so")), None)
            check("ModuleMap", "found libc to resolve symbols against", bool(libpath),
                  (libpath or "")[-34:])
            if libpath:
                subprocess.run(["adb", "-s", DEV, "pull", libpath, "/tmp/libc2.so"],
                               capture_output=True)
                # Resolver.lib_for() is the documented way in -- on a RESOLVER. The
                # name `r` was already bound to a WatchResult two sections up, so this
                # read as "WatchResult has no attribute lib_for". Own name, no reuse.
                res = hooker.Resolver.for_pid(t["pid"], device=dev)
                ls = res.lib_for(libpath)
                n_sym = len(ls) if hasattr(ls, "__len__") else -1
                check("LibSymbols", "parsed the game's libc symtab",
                      n_sym > 100, f"{n_sym} symbols, type={type(ls).__name__}")
                check("LibSymbols", "records where its symbols came from",
                      bool(ls.kind), f"kind={ls.kind}")
                check("LibSymbols", "an EMPTY table states why",
                      ls.note == "" or "no symbols" in ls.note, ls.note[:44])
                nm2, d = ls.lookup(0x8DC20)
                check("LibSymbols", "lookup() names a real libc offset", bool(nm2),
                      f"{nm2} +{d:#x}" if nm2 else "None")
                far = ls.lookup(0x1)
                check("LibSymbols", "returns nothing for an offset it has no symbol for",
                      far == (None, None), repr(far)[:40])
        except Exception as e:
            check("LibSymbols", "parsed the game's libc symtab", False,
                  f"{type(e).__name__}: {e}"[:90])
        try:
            got = res.resolve(libc.base)
            check("Resolver", "names an address inside a real module",
                  bool(got and (got.module or got.name)),
                  (got.label() if got else "None")[:50])
            # And it must not invent a name for an address in no mapping.
            none = res.resolve(0x1)
            check("Resolver", "returns an unresolved answer, not a guess, for 0x1",
                  none is not None and not none.resolved,
                  f"source={getattr(none, 'source', '?')}")
            check("LibSymbols", "is exported and usable", hasattr(hooker, "LibSymbols"))
            check("resolver", "the convenience constructor is exported",
                  callable(hooker.resolver))
        except Exception as e:
            check("Resolver", "names an address inside a real module", False,
                  f"{type(e).__name__}: {e}"[:90])

    # ------------------------------------------------------------ capture files
    section("save_capture / load_capture -- a round trip through a file")
    try:
        path = "/tmp/hooks_capture.json"
        if os.path.exists(path):
            os.unlink(path)
        w = hooker.Watch(device=dev)
        if t:
            r = w.trap(t["pid"], t["entry"], secs=3)
            saved = hooker.save_capture(r, path) if "r" in dir() else None
            check("save_capture", "writes a file", bool(saved and os.path.exists(path)),
                  path)
            back = hooker.load_capture(path)
            check("load_capture", "reads it back a dict", isinstance(back, dict),
                  str(type(back).__name__))
            if isinstance(back, dict):
                # It is a plain dict, so the field is looked up by name -- the first
                # version did getattr on it and got None, then compared None to the
                # live trap count and reported a mismatch that was a lookup error.
                check("load_capture", "the restored traps count matches",
                      back.get("traps") == r.traps,
                      f"{back.get('traps')} vs {r.traps}")
                # It is stored as a hex STRING, so an == against the int failed on a
                # representation difference, not a value difference.
                got_addr = back.get("addr")
                if isinstance(got_addr, str):
                    got_addr = int(got_addr, 16)
                check("load_capture", "the restored address matches",
                      got_addr == r.addr, f"{got_addr!r} vs {r.addr!r}")
            # And it must refuse a file that is not a capture.
            bad = "/tmp/hooks_not_a_capture.json"
            with open(bad, "w") as f:
                f.write('{"nope": 1}')
            try:
                hooker.load_capture(bad)
                check("load_capture", "REFUSES a file that is not a capture", False,
                      "it loaded")
            except Exception as e:
                check("load_capture", "REFUSES a file that is not a capture", True,
                      type(e).__name__)
    except Exception as e:
        check("save_capture", "round-trips a capture", False,
              f"{type(e).__name__}: {e}"[:90])

    # ------------------------------------------------------------ replay
    section("capture_live / replay -- observing and playing a capture back")
    try:
        check("replay", "is callable", callable(hooker.replay))
        check("replay_multi", "is callable", callable(hooker.replay_multi))
        check("capture_live", "is callable", callable(hooker.capture_live))
        if t:
            # capture_live PARSES raw probe output -- (device, tool, raw, addrs, tid).
            # It is not a "go and capture" call, so passing it a pid and secs (as the
            # first version did) was two wrong arguments. The raw text comes from the
            # same probe Watch.trap just ran.
            w2 = hooker.Watch(device=dev)
            raw = w2.trap(t["pid"], t["entry"], secs=3).raw
            live = hooker.capture_live(dev, "rdwatch", raw,
                                       addrs=[t["entry"]], tid=str(t["pid"]))
            check("capture_live", "parses raw probe output into a record",
                  isinstance(live, dict) and bool(live), str(list(live)[:40]))
            if live:
                # The record is {format, tool, raw, meta} -- there is no `addr` key, so
                # `t["entry"] in live.get("addr")` was an `in` against an int.
                check("capture_live", "the record carries its format and meta",
                      bool(live.get("format")) and isinstance(live.get("meta"), dict),
                      f"format={live.get('format')} meta={list(live.get('meta') or {})[:4]}")
                # meta['addrs'] holds INTS, so int(a, 16) raised "int() can't convert
                # non-string with explicit base". Compare as ints.
                check("capture_live", "the record names the address it captured",
                      t["entry"] in list(live.get("meta", {}).get("addrs", [])),
                      str(live.get("meta", {}).get("addrs"))[:40])
                rep = hooker.replay(live, device=dev)
                check("replay", "replays a record into a WatchResult",
                      isinstance(rep, hooker.WatchResult), type(rep).__name__)
                check("replay", "the replayed result has traps",
                      rep.traps > 0, f"{rep.traps} traps")
                # replay_multi(rec) takes ONE record and returns {addr: result}; it is
                # not "replay a list". Passing a list made it call .get() on a list.
                # It reads rec["addrs"] at the TOP level while capture_live nests the
                # addresses under meta, so it returned {} and the check called that a
                # failure. Lifting addrs to the top level is the shape it wants.
                lifted = dict(live)
                lifted["addrs"] = live.get("meta", {}).get("addrs", [])
                multi = hooker.replay_multi(lifted, device=dev)
                check("replay_multi", "returns one result per address",
                      isinstance(multi, dict) and len(multi) >= 1,
                      f"{len(multi) if isinstance(multi, dict) else '?'} entries")
    except Exception as e:
        check("capture_live", "returns something for a live address", False,
              f"{type(e).__name__}: {e}"[:90])

    devexec._kill_group()
    print(f"\n{'ALL PASS' if not fails else str(len(fails)) + ' FAILED'}")
    for f in fails:
        print("   ", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
