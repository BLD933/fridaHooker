"""Record and replay device output, so the analysis can be tested without a device.

WHAT THIS IS FOR. The parser, the frame-chain extraction, the multi-site block splitter,
the ball validator -- all of it can be exercised against captured output with no phone
and no claim that anything ran. The tests already do this with hand-typed strings; making
them recordings means they are replayed through the real parse path rather than asserted
against directly, and that a fixture cannot drift from what the tool actually prints.

WHAT THIS IS NOT. A replay is not a measurement and must never be reported as one.

    Every conclusion in this project came from a LIVE control run in the same window as
    the target. Method.observe() arms the control first and refuses to report when it is
    silent -- that check is what separates "this code does not run" from "this probe was
    broken". A recording cannot be checked that way. It says only that these bytes came
    out of a tool once; it does not say the gate was held, the tid was right, or the
    physics was running at the time.

    So a replayed WatchResult carries replay=True, and the code that would misuse one is
    expected to check it. There is deliberately no "replay this and give me the answer"
    entry point.

WHY THE RAW TEXT IS STORED, NOT THE PARSED FIELDS. A recording that stored parsed fields
would test the serialiser. The thing worth testing is the parse: so the recording keeps
the tool's output verbatim and replay() runs it back through _parse(). The parsed fields
are stored alongside only so a test can assert the replay matched what the original parse
produced -- that is the round-trip property, and it is what makes a parser change
detectable.

THE FORMAT IS PLAIN JSON. It has to be readable by a human when a test fails, diffable
when a tool's output changes, and writable without this module. Anything cleverer would
make the fixture harder to inspect than the output it came from.
"""
import json
import os

from .device import Device
from .watch import Watch, WatchResult

# Bumped when the on-disk shape changes in a way an older reader cannot handle. A replay
# refuses to guess: reading a recording it does not understand would produce a confident
# wrong answer, which is the specific failure this module exists to prevent.
FORMAT = 1


def capture_raw(tool: str, out: str, meta: dict = None) -> dict:
    """Build a recording from raw tool output. `tool` names which binary produced it.

    Kept separate from capture() so a caller can record output it already has -- from a
    pasted log, a CI artifact, an earlier session -- without having had a WatchResult.
    """
    return {"format": FORMAT, "tool": tool, "raw": out, "meta": meta or {}}


def save(rec: dict, path: str) -> str:
    """Write a recording to disk. Returns the path, for chaining in a test."""
    d = os.path.dirname(os.path.abspath(path))
    if d:
        os.makedirs(d, exist_ok=True)
    with open(path, "w") as f:
        json.dump(rec, f, indent=2, sort_keys=True)
        f.write("\n")
    return path


def load(path: str) -> dict:
    """Read a recording. Raises on anything it does not understand.

    Deliberately loud. A recording that cannot be read is a test that would otherwise
    pass against nothing, and a quiet fallback here is how a fixture starts lying.
    """
    with open(path) as f:
        rec = json.load(f)
    if not isinstance(rec, dict):
        raise ValueError(f"{path}: not a recording")
    fmt = rec.get("format")
    if fmt != FORMAT:
        raise ValueError(
            f"{path}: recording format {fmt!r}, this build reads {FORMAT}. Re-capture "
            f"it -- a recording that cannot be understood must not be guessed at.")
    if not isinstance(rec.get("raw"), str):
        raise ValueError(f"{path}: recording has no raw output to replay")
    return rec


def _replayable(res: WatchResult) -> WatchResult:
    """Mark a result as replayed. The single place the flag is ever set."""
    res.replay = True
    return res


def replay(rec, device=None) -> WatchResult:
    """Replay a single-site recording through the real parser.

    `rec` is a dict or a path. The returned result is parsed from the recorded raw
    output by exactly the code a live run uses, so a parser change shows up here rather
    than only against a live device.
    """
    if isinstance(rec, str):
        rec = load(rec)
    dev = device or Device()
    return _replayable(Watch(dev)._parse(rec["raw"], rec.get("tid", "0"),
                                       rec.get("addr", 0)))


def replay_multi(rec, device=None) -> dict:
    """Replay a multi-site recording through the real block splitter.

    Same contract as replay(): the recorded raw output is re-split and re-parsed, not
    restored from stored fields.
    """
    if isinstance(rec, str):
        rec = load(rec)
    dev = device or Device()
    # A multi-site recording without an address list cannot be replayed, and the old
    # `rec.get("addrs") or []` returned {} -- which reads as "the recording contains no
    # sites", the same answer as a recording whose sites all failed to parse. Two very
    # different things about two different recordings, reported identically.
    #
    # The key is also stored as hex STRINGS by save_capture (`addr` is f"{addr:#x}"), so
    # a list that arrived intact still has to be converted before it can key a dict.
    if "addrs" not in rec or not rec["addrs"]:
        raise ValueError(
            f"this recording has no 'addrs' list, so its per-site blocks cannot be "
            f"matched to the addresses they describe. replay_multi() needs one; "
            f"replay() is for single-site recordings. Keys present: "
            f"{sorted(rec)}.")
    addrs = [int(a, 16) if isinstance(a, str) else int(a) for a in rec["addrs"]]
    return {a: _replayable(r)
            for a, r in Watch(dev)._parse_multi(rec["raw"], rec.get("tid", "0"),
                                                addrs).items()}


def capture_live(device: Device, tool: str, raw: str, addrs=None,
                 tid="0", meta: dict = None) -> dict:
    """Record the output of a tool run that just happened.

    Takes the raw string rather than the command, so it works for any tool -- rdwatch,
    rdmulti, rdbt, tidscan -- without this module needing to know their argument shapes.
    Wrapping Device.sh to capture everything automatically was considered and rejected:
    it would silently record reads too, and a fixture that captures its own inputs is a
    fixture nobody can trust.
    """
    m = dict(meta or {})
    if addrs:
        m["addrs"] = list(addrs)
    m["tid"] = str(tid)
    return capture_raw(tool, raw, m)