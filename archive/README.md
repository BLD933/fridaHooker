# Archive

One-off experiment scripts, kept for the record. They are not part of the working API and
nothing imports them.

Each was written to answer one question, and most re-implemented the same
arm-poll-parse loop that `hooker/watch.py` now provides once. Their measured results are
consolidated in [`../docs/CONSOLIDATED.md`](../docs/CONSOLIDATED.md), and the
retractions are recorded there too, so the findings survive without the scripts.

Read these rather than running them: several encode a belief that was later disproved,
and the reasoning is worth keeping precisely because it was wrong. `verifyvel.py`, for
instance, is the run that contradicted "BALL_VEL is an output" -- which is still
genuinely open.

Groups, roughly:

| group | what they were after |
|---|---|
| `aim*.py`, `pocket*.py`, `reach.py`, `bounce.py` | finding where the aim lives; none succeeded |
| `vel*.py`, `signflip.py`, `findlaunch.py` | establishing whether velocity is an input; still open |
| `commit_*.py`, `state_hold.py`, `unpocket*.py` | what the engine will accept as a committed rack |
| `*probe*.py`, `hookaim.py`, `whichfield.py` | trapping addresses to see if this build runs them |
| `scan_live_chain.py`, `analysesw*.py` | re-deriving the call tree and snapshot diffs from raw bytes |
| `gatewriter.py`, `devwatch.py`, `frozenstick.py`, `now.py` | gate and device-watch diagnostics |

Not here, because they are in use: the C tools (`rdwatch.c`, `holdbyte.c`,
`shotwatch.c`), `probesites.sh`, and the three working entry points (`predict_shot.py`,
`predict_open.py`, `wait_and_predict.py`).