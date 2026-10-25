"""Post-shot verdicts for the live HUD (game/live_radar.py).

state 4 is OFF THE TABLE -- a potted ball keeps its pocket-line velocity, so
the verdict is a state-transition diff, never a rest test. These tests pin the
cases that matter: pot, miss, scratch, an unpredicted pot, and dropped reads.
"""
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from game.live_radar import coalesce_ptrs, summarize_shot, ShotTracker


def ball(bid, x=0.0, y=0.0, state=1, vx=0.0, vy=0.0):
    return {"id": bid, "x": x, "y": y, "vx": vx, "vy": vy, "state": state}


def rack(*balls):
    return {b["id"]: b for b in balls}


PRED_POT = {"hit_type": "ball", "target_ball": 4, "pocket": "BM", "potted": True}
PRED_MISS = dict(PRED_POT, potted=False)


def test_predicted_pot_confirmed():
    before = rack(ball(0, -20, 0), ball(4, 10, 0))
    after = rack(ball(0, -15, 3), ball(4, 10, 0, state=4))

    out = summarize_shot(before, after, PRED_POT, angle=46.0, power=600)

    assert out["verdict"] == "pot"
    assert out["potted"] == [4]
    assert out["moved"] == [0]
    assert "POTTED: 4" in out["text"]
    assert "predicted ball 4 -> BM" in out["text"]


def test_predicted_pot_missed():
    before = rack(ball(0, -20, 0), ball(4, 10, 0))
    after = rack(ball(0, -15, 3), ball(4, 12, 1))

    out = summarize_shot(before, after, PRED_POT)

    assert out["verdict"] == "miss"
    assert "MISS: ball 4 stayed up (aimed BM)" in out["text"]
    assert out["potted"] == []


def test_scratch_with_a_pot():
    before = rack(ball(0, -20, 0), ball(3, 10, 0))
    after = rack(ball(0, 0, -40, state=4), ball(3, 10, 0, state=4))
    pred = {"hit_type": "ball", "target_ball": 3, "pocket": "TR", "potted": True}

    out = summarize_shot(before, after, pred)

    assert out["verdict"] == "scratch"
    assert out["potted"] == [0, 3]
    assert "SCRATCH (cue ball)" in out["text"]
    assert "POTTED: 3" in out["text"]


def test_unpredicted_pot_is_reported_with_the_miss():
    before = rack(ball(0, -20, 0), ball(4, 10, 0), ball(7, 20, 5))
    after = rack(ball(0, -15, 3), ball(4, 12, 1), ball(7, 20, 5, state=4))

    out = summarize_shot(before, after, PRED_POT)

    assert out["verdict"] == "pot"
    assert out["potted"] == [7]
    assert "POTTED: 7" in out["text"]
    assert "MISS: ball 4 stayed up (aimed BM)" in out["text"]


def test_predicted_miss_and_nothing_dropped():
    before = rack(ball(0, -20, 0), ball(4, 10, 0))
    after = rack(ball(0, -15, 3), ball(4, 12, 1))

    out = summarize_shot(before, after, PRED_MISS)

    assert out["verdict"] == "no_pot"
    assert out["text"] == "NO POT"
    assert out["moved"] == [0, 4]


def test_nothing_moved_is_not_a_pot():
    before = rack(ball(0, -20, 0), ball(4, 10, 0))

    out = summarize_shot(before, before, None)

    assert out["verdict"] == "nothing"
    assert out["text"] == "NO SHOT DETECTED"


def test_ball_already_off_the_table_is_not_recounted():
    before = rack(ball(0, -20, 0), ball(2, 10, 0, state=4))
    after = rack(ball(0, -20, 0), ball(2, 10, 0, state=4))

    out = summarize_shot(before, after, None)

    assert out["potted"] == []
    assert out["verdict"] == "nothing"


def test_dropped_read_is_ignored():
    before = rack(ball(0, -20, 0), ball(4, 10, 0), ball(5, 30, 0))
    after = rack(ball(0, -20, 0), ball(4, 10, 0))

    out = summarize_shot(before, after, None)

    assert out["potted"] == []
    assert out["moved"] == []
    assert out["verdict"] == "nothing"


def test_shot_tracker_settles_into_a_verdict():
    tr = ShotTracker()
    start = rack(ball(0, 0, 0), ball(4, 10, 0))
    tr.update(start, 0.0, 600.0, now=0.0)
    assert not tr.in_shot

    rolling = rack(ball(0, 1, 0, vx=60.0), ball(4, 10, 0))
    tr.update(rolling, 0.0, 600.0, now=1.0)
    assert tr.in_shot
    assert tr.shot_angle == 0.0

    settled = rack(ball(0, 30, 0), ball(4, 10, 0, state=4))
    tr.update(settled, 0.0, 600.0, now=2.0)
    assert tr.in_shot, "one at-rest read is not a settled table"

    tr.update(settled, 0.0, 600.0, now=2.3)
    assert not tr.in_shot
    assert tr.shots == 1
    assert tr.outcome["potted"] == [4]
    assert tr.baseline == settled


def test_shot_tracker_started_mid_shot_counts_only_new_pots():
    tr = ShotTracker()
    rolling = rack(ball(0, 0, 0, vx=60.0), ball(4, 10, 0, state=4), ball(7, 20, 0))
    tr.update(rolling, 0.0, 600.0, now=0.0)
    assert tr.in_shot

    settled = rack(ball(0, 30, 0), ball(4, 10, 0, state=4), ball(7, 20, 0, state=4))
    tr.update(settled, 0.0, 600.0, now=1.0)
    tr.update(settled, 0.0, 600.0, now=1.4)

    assert tr.outcome["potted"] == [7]


def test_coalesce_ptrs_merges_contiguous_balls_only():
    ptrs = [0x1000, 0x1180, 0x1300, 0x5000]

    spans = coalesce_ptrs(ptrs)

    assert len(spans) == 2
    assert [i for _, i in spans[0][2]] == [0, 1, 2]
    assert spans[0][0] == 0x1000
    assert spans[0][1] == 0x1480
    assert spans[1][2] == [(0x5000, 3)]
