"""Persist a capture to disk, when asked.

Every result is parseable for about two minutes before the moment is gone: the ball has
moved, the thread is somewhere else, the gate is restored. A conclusion drawn from a
capture that cannot be re-examined is a conclusion nobody can check.

OPT-IN, DELIBERATELY. `save=True` on a capture writes a file; nothing else does. This
looks like a missing feature and is not: recording every trap changes what a run leaves
behind, accumulates without bound, and keeps process memory around longer than the
question it answered. A flag means the disk grows only when that was the intent.

WHAT IS WRITTEN, AND WHY NOT JUST THE PARSED FIELDS. A file holding parsed fields would
test the serialiser. The thing worth keeping is the raw tool output, because that is what
a future change to the parser has to stay compatible with -- so the raw text is the
payload and the parsed summary rides alongside for a human. A capture you cannot
replay against the real parse path is a note, not a capture.

THIS IS NOT A MEASUREMENT. A recording proves only that these bytes came out of a tool
once. It does not say the gate was held, the tid was right, or the physics was running at
the time -- which is precisely what Method.observe's control-first rule establishes, and
what no amount of stored bytes can establish afterwards. So a loaded capture is marked
replay=True and the file records that it is one.

THE FORMAT IS PLAIN JSON. It has to be readable when something fails, diffable when the
tool's output changes, and writable by hand when a log is pasted in from elsewhere.
"""
import json
import os
import time

FORMAT = 1


def save_capture(result, path=None, meta=None) -> str:
    """Write one WatchResult to disk. Returns the path.

    Named by pid/tid/address and a timestamp rather than a counter, because the point is
    to find a capture again after the fact, and "the third one" does not survive a week.
    """
    name = (f"{result.tid or 'tid'}_{result.addr:08x}_"
            f"{time.strftime('%Y%m%d-%H%M%S')}.json")
    full = path or os.path.join("captures", name)
    os.makedirs(os.path.dirname(os.path.abspath(full)) or ".", exist_ok=True)

    doc = {
        "format": FORMAT,
        # Stated in the file, not only in the docstring: a capture found on disk a week
        # later has no surrounding conversation to say what it is.
        "replay": True,
        "note": "raw tool output. Proves only that these bytes came out of a tool once "
                "-- NOT that the gate was held, the tid was right, or the target was "
                "running. Re-verify before drawing a conclusion from it.",
        "when": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "addr": f"{result.addr:#x}",
        "tid": result.tid,
        "traps": result.traps,
        "armed": result.armed,
        "raw": result.raw,
        "parsed": {
            "slot_order": result.slot_order,
            "frames": [[f"{fp:#x}", f"{ret:#x}"] for fp, ret in result.frames],
            "rejected": [[f"{fp:#x}", f"{ret:#x}", why] for fp, ret, why in result.rejected],
            "chase": [[reg, f"{ptr:#x}"] for reg, ptr, _ in result.chase],
            # The validity verdict is stored with the capture, so a later reader sees
            # what the tool thought of it AT THE TIME rather than re-deriving it from a
            # parser that may since have changed.
            "valid_problems": result.valid() if hasattr(result, "valid") else [],
        },
        "meta": meta or {},
    }
    with open(full, "w") as f:
        json.dump(doc, f, indent=2)
    return full


def load_capture(path):
    """Read a capture back. Refuses a format it does not understand.

    Guessing at an unfamiliar shape would produce a confident wrong answer, which is the
    specific failure this module exists to prevent -- so an unknown format version is an
    error, not something to read as best it can.
    """
    with open(path) as f:
        doc = json.load(f)
    if doc.get("format") != FORMAT:
        raise ValueError(
            f"{path} is format {doc.get('format')!r}, this reader understands "
            f"{FORMAT}. Reading it anyway would produce a plausible wrong answer.")
    return doc