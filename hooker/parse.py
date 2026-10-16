"""ParseError: a device tool said something this package does not understand.

THE RULE THIS EXISTS TO ENFORCE. A run that reports zero hits and a run whose output
could not be parsed are different findings, and they must never be reported the same
way. The first is a fact about the target's code; the second is a fact about the
harness. Conflating them is how this project manufactured its worst conclusions -- a
66MB engine reported as "does not execute" when the probe in fact had never armed, and
that number came from a leaked probe's `NOT ARMED` line being parsed as `traps=0`.

So a parser that does not find what it requires does not default. It raises, and it
raises carrying the raw text, because the raw text is the only thing that can say
WHICH of the several possible failures happened.

WHAT ENDS UP HERE, in practice, and each is a real occurrence in this project rather
than a hypothetical:

  * the run never reached the tool's terminal summary -- `timeout` killed it, the
    binary was the wrong architecture, or it crashed;
  * the tool refused the site (`site 0x... NOT ARMED: perf_event_open: No space left
    on device`), which arrives on stderr and is interleaved out of order;
  * the address was outside every mapping, so the tool refused to arm at all;
  * the tool answered with a grammar this package has not been taught.

WHAT IS NOT HERE, deliberately. `WatchResult.traps == -1` still means "the site never
appeared in the output", which is a real, distinguishable answer about a specific
address and is what `trap_multi` returns per site. And a tool that prints its terminal
summary with `traps=0` is a legitimate measurement of zero. Neither is a parse failure,
and raising on either would make the tool refuse to report the thing it exists to
report.
"""


class ParseError(RuntimeError):
    """A device tool's output did not match the grammar required to read it.

    Carries the unparsed text verbatim. `raw` is the whole captured output rather than
    the offending line, because the offending line is often not where the problem is:
    a probe killed at a timeout has no offending line at all, and a refusal interleaved
    out of order reads as belonging to a different site than the one that failed.
    """

    def __init__(self, what: str, raw: str, expected: str = "", got: str = ""):
        self.what = what
        self.raw = raw
        self.expected = expected
        self.got = got
        parts = [
            f"{what}: the device output does not match the grammar this reader requires.",
            "",
            f"  required: {expected}" if expected else "",
            f"  found:    {got!r}" if got else "  found:    (nothing -- no output at all)",
        ]
        parts = [p for p in parts if p != ""]
        text = "\n".join(parts)
        text += (
            "\n\nThis is NOT a statement about the target: the measurement was never "
            "read.\nA zero here would have meant 'nothing happened'; it means 'the probe "
            "never\nfinished, never armed, or answered in a shape this reader does not "
            "know'. The\nraw output follows, unedited:"
            f"\n---\n{raw or '(empty)'}\n---")
        super().__init__(text)


def require(marker: str, out: str, what: str, expected: str) -> None:
    """Raise unless `marker` is in `out`. The completion-marker gate.

    Every tool here prints exactly one terminal line when it finishes, and that line is
    the only evidence that it finished. Without this gate, every early exit -- a timeout,
    a crash, a refusal on stderr, a wrong-architecture binary -- is indistinguishable
    from a clean run that found nothing, which is the same defect the default-to-zero
    parse had, reached one level up.
    """
    if marker not in out:
        raise ParseError(what, out, expected=expected,
                         got=f"no {marker!r} marker anywhere in the output")
