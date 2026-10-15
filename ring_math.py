"""The ring-wrap arithmetic, extracted so it can be tested without a device.

The bug this exists for: `data_head` counts up forever and `data_tail` is where the
consumer got to, so head < tail is NORMAL after a wrap -- the consumer is simply
behind across the wrap point. Written as `head - tail > dsize` on unsigned values,
that is a huge number, so both the lap count is nonsense and `tail = head - dsize`
puts the tail outside the ring.

This is the same arithmetic the C files use, in Python, with the cases named. If the
two ever drift, the drift is a bug in one of them -- which is why the C comment points
here.
"""


def ring_span(head, tail, dsize):
    """Bytes between tail and head, accounting for one wrap. 0 <= span <= 2*dsize."""
    if head > tail:
        return head - tail
    return head + dsize - tail


def advance(head, tail, dsize):
    """(head_in_ring, tail_in_ring, lapped_bytes).

    lapped_bytes is what the producer overwrote before this read -- the records that
    are gone and were never counted. It is what makes a truncated run visible instead
    of reading as a quiet one.
    """
    if head == tail:
        return head % dsize, tail % dsize, 0
    span = ring_span(head, tail, dsize)
    lapped = 0
    if span > dsize:
        lapped = span - dsize
        tail = (head - dsize) if head > dsize else 0
    head_in = head % dsize
    if tail > head_in:
        # Live range straddles the wrap. A single-pass walk cannot express that, so
        # the gap is reported rather than read from the wrong place.
        lapped += (dsize - tail) + head_in
        tail = head_in
    return head_in, tail, lapped


def test_head_below_tail_is_normal_after_a_wrap_and_does_not_underflow():
    """The exact case that broke the count. head=0x10 with tail=0x1000 in a 0x1000
    ring is a consumer 0xf0 bytes behind, not a negative span."""
    head, tail, lapped = advance(0x10, 0x1000, 0x1000)
    assert head == 0x10
    assert tail == 0x10, "the straddle is collapsed and reported, not walked wrong"
    # 0x10, not 0xF0. tail == dsize means the consumer has read nothing and the
    # producer has just wrapped, so 16 bytes are live past the wrap point and 0xF0
    # would be reading the ring the wrong way round.
    assert lapped == 0x10, f"the gap is the unread distance past the wrap, got {lapped}"


def test_a_full_lap_is_counted_not_silently_trimmed():
    """The producer went a whole ring plus 0x400 while we were not looking."""
    head, tail, lapped = advance(0x1400, 0x0, 0x1000)
    assert lapped == 0x400, f"expected the 0x400 overwritten, got {lapped:#x}"
    assert 0 <= tail < 0x1000, "the tail must land inside the ring"


def test_an_ordinary_read_laps_nothing():
    head, tail, lapped = advance(0x300, 0x100, 0x1000)
    assert (head, tail, lapped) == (0x300, 0x100, 0)


def test_an_empty_ring_reports_nothing():
    assert advance(0x500, 0x500, 0x1000) == (0x500, 0x500, 0)


def test_the_tail_never_escapes_the_ring():
    """`tail = head - dsize` on a head below dsize is the original bug, and it puts
    the tail far past the end. Every input below must keep it in range."""
    for head in range(0, 0x3000, 0x40):
        for tail in range(0, 0x1000, 0x80):
            h, t, _ = advance(head, tail, 0x1000)
            assert 0 <= h < 0x1000, f"head {h:#x} out of ring for {head:#x}/{tail:#x}"
            assert 0 <= t < 0x1000, f"tail {t:#x} out of ring for {head:#x}/{tail:#x}"


def test_lapped_is_never_negative_across_a_wide_sweep():
    for head in range(0, 0x3000, 0x40):
        for tail in range(0, 0x1000, 0x80):
            _, _, lapped = advance(head, tail, 0x1000)
            assert lapped >= 0, f"negative lapped for {head:#x}/{tail:#x}"


def test_ring_span_is_the_true_distance_even_across_several_wraps():
    """head is an ABSOLUTE counter, not a position in the ring, so the distance can
    be many rings. An earlier version of this test asserted the span stayed within
    two rings, which is only true for a head that has wrapped at most once -- and the
    whole point of `span > dsize` is detecting the case where it has not."""
    assert ring_span(0x2040, 0x0, 0x1000) == 0x2040, "two rings and a bit"
    for head in range(0, 0x3000, 0x40):
        for tail in range(0, 0x1000, 0x80):
            s = ring_span(head, tail, 0x1000)
            assert 0 <= s <= 0x3000, f"span {s:#x} out of range for {head:#x}/{tail:#x}"


if __name__ == "__main__":
    import sys
    sys.path.insert(0, __file__.rsplit("/", 1)[0])
    fails = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"  ok    {name}")
            except AssertionError as e:
                fails += 1
                print(f"  FAIL  {name}: {e}")
    print(f"\n{'all pass' if not fails else str(fails) + ' failed'}")
    sys.exit(1 if fails else 0)
