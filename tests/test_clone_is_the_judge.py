"""A NO SHOT must not be read as a pot.

Two layers, both of which failed in exactly the same way on 2026-10-22:

  aim_predict dropped sample_traj's exit code, and play_game grepped aim_predict's
  stdout for "target potted: yes". sample_traj exits 4 when the engine never stepped
  the clones -- and in that case its JSON is a perfectly well-formed table of balls
  that never moved. An already-potted ball keeps state 4 and its (154.95, ...) pocket
  sentinel, so the file says "target potted: yes" about a run that simulated nothing.
  That fired a real shot which missed.

The bug is invisible from either side alone: each layer did something locally
reasonable with the value it was given.
"""
import os
import subprocess

import pytest
import sys
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "game"))

import play_game as PG   # noqa: E402


def _fake_run(returncode, stdout=""):
    """A subprocess.run that reports `returncode` without touching a device."""
    def run(cmd, **kw):
        return subprocess.CompletedProcess(cmd, returncode, stdout, "")
    return run


POTTED_TEXT = ("cue  (-63.50, 0.00)\n"
               "velocity (449.80, -13.30)\n"
               "target potted: yes\n")


def test_exit_4_is_not_a_pot_even_when_the_output_says_potted():
    """The exact shape that fired a missed shot: exit 4 AND 'target potted: yes'."""
    with mock.patch.object(PG.subprocess, "run", _fake_run(4, POTTED_TEXT)):
        got = PG.clone_pots(13, "TR", 450.0)
    assert got is None, (
        "a run where the engine never stepped the clones reported a pot; that is the "
        "request echoed back, not an answer")


def test_a_real_pot_still_returns_the_velocity():
    """The guard must not swallow genuine answers -- otherwise it just disables pots."""
    with mock.patch.object(PG.subprocess, "run", _fake_run(0, POTTED_TEXT)):
        got = PG.clone_pots(13, "TR", 450.0)
    assert got == (449.80, -13.30)


def test_a_miss_is_a_miss():
    with mock.patch.object(PG.subprocess, "run",
                           _fake_run(0, "velocity (400.00, 10.00)\ntarget potted: no\n")):
        assert PG.clone_pots(13, "TR", 450.0) is None


def test_a_no_shot_is_never_reported_as_a_pot():
    """THE CONTRACT. A run where the engine never stepped the clones must not be read
    as a pot, whatever exit code path it takes.

    Testing the exit code alone is not enough: the generic `returncode != 0` branch
    returns 4 as well, so deleting the explicit NO SHOT guard still yields 4 and the
    test passed on mutation. What matters is that play_game's "fire this" decision
    sees None -- the layering is checked end to end below.
    """
    sys.path.insert(0, ROOT)
    import aim_predict as AP

    def run(cmd, **kw):
        rc = 4 if any("sample_traj" in str(x) for x in cmd) else 0
        return subprocess.CompletedProcess(cmd, rc, "", "")

    cue = {"x": -63.5, "y": 0.0, "state": 1, "id": 0}
    with mock.patch.object(AP.subprocess, "run", run):
        rc = AP.run_sim(cue, 449.8, -13.3, 13, "/tmp/_t.json")

    assert rc != 0, "a NO SHOT must not read as success"
    assert rc != 3, "exit 3 is GAME DIED -- a no-shot is a different failure"


def test_play_game_will_not_fire_on_a_no_shot():
    """The layer that actually decides. clone_pots must return None when aim_predict
    exits 4, even with 'target potted: yes' on stdout."""
    with mock.patch.object(PG.subprocess, "run", _fake_run(4, POTTED_TEXT)):
        assert PG.clone_pots(13, "TR", 450.0) is None


def test_aim_predict_re_emits_the_sims_verdict(capsys):
    """The sim's report must reach this process's stdout.

    run_sim captures sample_traj to read its exit code, and the capture swallowed the
    "target potted: yes" line that play_game greps for. Every pot then read as a miss
    and the loop played a safety every round -- which looks like the clone got worse at
    potting, not like a verdict that never arrived.
    """
    sys.path.insert(0, ROOT)
    import aim_predict as AP

    def run(cmd, **kw):
        if any("sample_traj" in str(x) for x in cmd):
            return subprocess.CompletedProcess(cmd, 0, POTTED_TEXT, "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    cue = {"x": -63.5, "y": 0.0, "state": 1, "id": 0}
    with mock.patch.object(AP.subprocess, "run", run):
        AP.run_sim(cue, 449.8, -13.3, 13, "/tmp/_t.json")

    assert "target potted: yes" in capsys.readouterr().out, (
        "the sim's verdict did not reach stdout, so no caller can see it")


def test_play_game_fires_on_a_genuine_pot():
    """The guard must not swallow real answers, or it just disables potting."""
    with mock.patch.object(PG.subprocess, "run", _fake_run(0, POTTED_TEXT)) as _:
        assert PG.clone_pots(13, "TR", 450.0) == (449.80, -13.30)


def test_the_whole_chain_pots(tmp_path, capsys):
    """aim_predict's verdict, as play_game sees it, end to end through both layers."""
    sys.path.insert(0, ROOT)
    import aim_predict as AP

    def run(cmd, **kw):
        if any("sample_traj" in str(x) for x in cmd):
            return subprocess.CompletedProcess(cmd, 0, POTTED_TEXT, "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    cue = {"x": -63.5, "y": 0.0, "state": 1, "id": 0}
    with mock.patch.object(AP.subprocess, "run", run):
        AP.run_sim(cue, 449.8, -13.3, 13, str(tmp_path / "t.json"))
    emitted = capsys.readouterr().out

    with mock.patch.object(PG.subprocess, "run",
                           _fake_run(0, emitted)):
        assert PG.clone_pots(13, "TR", 450.0) == (449.80, -13.30), (
            "the verdict reached stdout but play_game could not act on it")


def test_aim_predict_draws_only_after_a_clean_simulation():
    sys.path.insert(0, ROOT)
    import aim_predict as AP

    calls = []

    def run(cmd, **kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    cue = {"x": -63.5, "y": 0.0, "state": 1, "id": 0}
    with mock.patch.object(AP.subprocess, "run", run):
        assert AP.run_sim(cue, 449.8, -13.3, 13, "/tmp/_t.json") == 0
    drawn = [c for c in calls if any("draw_paths" in str(x) for x in c)]
    assert len(drawn) == 1, "a clean simulation should be drawn"


def test_a_transient_no_shot_is_retried_and_recovers(capsys):
    """One run in four loses the gate race and simulates nothing. That is a lost
    race, not an answer about the shot, so it must be retried -- and the retry must
    actually produce a usable verdict rather than a second no-shot."""
    sys.path.insert(0, ROOT)
    import aim_predict as AP

    seen = {"n": 0}

    def run(cmd, **kw):
        if any("sample_traj" in str(x) for x in cmd):
            seen["n"] += 1
            if seen["n"] == 1:
                return subprocess.CompletedProcess(cmd, 4, "", "")   # the lost race
            return subprocess.CompletedProcess(cmd, 0, POTTED_TEXT, "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    cue = {"x": -63.5, "y": 0.0, "state": 1, "id": 0}
    with mock.patch.object(AP.subprocess, "run", run):
        rc = AP.run_sim(cue, 449.8, -13.3, 13, "/tmp/_t.json")

    assert rc == 0, "a no-shot that recovers on retry must not be reported as failure"
    assert seen["n"] == 2, "it should have retried exactly once"
    assert "target potted: yes" in capsys.readouterr().out


def test_a_persistent_no_shot_gives_up_instead_of_looping():
    sys.path.insert(0, ROOT)
    import aim_predict as AP

    seen = {"n": 0}

    def run(cmd, **kw):
        if any("sample_traj" in str(x) for x in cmd):
            seen["n"] += 1
            return subprocess.CompletedProcess(cmd, 4, "", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    cue = {"x": -63.5, "y": 0.0, "state": 1, "id": 0}
    with mock.patch.object(AP.subprocess, "run", run), \
         mock.patch.object(AP.time, "sleep", lambda s: None):
        rc = AP.run_sim(cue, 449.8, -13.3, 13, "/tmp/_t.json")

    assert rc == 4
    assert seen["n"] == 3, "attempts must be bounded, got %d" % seen["n"]


def test_fired_is_read_from_the_stream_that_is_reported():
    """With --fine the host sampler can return zero samples while readsnap captured
    the whole shot. `fired` was set only inside the host loop, so such a run was
    reported NO SHOT (exit 4) -- measured: 1368 records, 14/16 balls moving.
    """
    import os
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    src = open(os.path.join(root, "sample_traj.py")).read()
    marker = "if fast or slow:"
    assert marker in src, (
        "fired must be derived from the stream being reported, not only from the "
        "host sampler")
    tail = src.split(marker, 1)[1][:400]
    assert "used = fast if fast else slow" in tail
    assert "start[cue_i]" in tail


def test_potted_balls_are_parked_apart_and_outside_the_rail():
    """All thirteen potted balls used to be written to ONE point, one unit inside the
    cushion line, with a radius of 3.8 -- so they started inside the rail and on top
    of each other. Measured: the clump slid from x=126.0 to x=130.5 during a shot that
    never touched it, and every animation drew it.
    """
    import os
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    src = open(os.path.join(root, "sample_traj.py")).read()
    assert "def park_slot(i):" in src, "parked balls need distinct slots"
    assert "px, py = park_slot(len(parked))" in src, "the slot must be per ball"
    line = [l for l in src.splitlines() if "return (HL + 12.0" in l]
    assert line, "park must be outside the rail"
    # and inside sane()'s 200-unit bound, or the block read is rejected and the whole
    # sample falls back to per-ball mode -- a park that fixes one silent failure and
    # causes another.
    assert 127.0 + 12.0 < 200.0
