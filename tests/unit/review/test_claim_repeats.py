"""Which claims of the club count as one before the paid verification."""
from __future__ import annotations

from itertools import permutations

import pytest

from appsec_review.review.claim_repeats import PlacedClaim, join_repeats, named_lines

SAID = "read_frame copies size bytes from the packet into the fixed header buffer without a length check"
AGAIN = "read_frame copies packet bytes into the fixed header buffer and never compares size with its length"
OTHER = "read_frame trusts the count of records in the trailer and indexes the table past its end"


def _claim(text: str = SAID, *, predicate: str = "memory_write", places: str = "symbol:read", lines: str = "a.cpp:10") -> PlacedClaim:
    return PlacedClaim((f"claim:{text}", text), predicate, frozenset(places.split()), named_lines(lines.split()))


@pytest.mark.parametrize(("other", "same"), [
    (_claim(AGAIN), True),
    (_claim(AGAIN, lines="a.cpp:12"), True),
    (_claim(AGAIN, places="symbol:read asr:entry_point:net"), True),        # how input gets there is no other place
    (_claim(AGAIN, lines="a.cpp:13"), False),
    (_claim(AGAIN, lines="b.cpp:10"), False),
    (_claim(AGAIN, predicate="memory_read"), False),
    (_claim(AGAIN, places="symbol:write"), False),
    (_claim(AGAIN, places="symbol:read symbol:write"), False),              # has a place that the first one lacks
    (_claim(OTHER), False),
], ids=["words", "near_line", "entry_point", "far_line", "file", "predicate", "place", "more_places", "fault"])
def test_only_the_same_fault_at_the_same_place_is_joined(other: PlacedClaim, same: bool) -> None:
    assert join_repeats([_claim(), other]) == ({1: 0} if same else {})


@pytest.mark.parametrize(("name", "other", "same"), [
    ("Frame::read", "Trailer::read", False),
    ("read_frame", "read_trailer", False),
    ("Frame::read", "Frame::read of Trailer::read", True),      # the second only says more
    ("Frame::read", "The function", True),
])
def test_alike_statements_about_two_functions_are_two_claims(name: str, other: str, same: bool) -> None:
    said = "{} copies size bytes of the packet into the fixed header buffer and has no check of the length before that"
    claims = [_claim(said.format(text)) for text in (name, other)]
    assert claims[0].likeness(claims[1]) > 0.6
    assert join_repeats(claims) == ({1: 0} if same else {})


def test_a_claim_is_only_joined_to_one_that_it_is_like_itself() -> None:
    middle = _claim("one two three four five six", lines="")
    ends = _claim("one two three four", lines=""), _claim("three four five six", lines="")
    assert join_repeats([middle, *ends]) == {1: 0, 2: 0}
    assert ends[0].likeness(ends[1]) < 0.4
    for order in permutations((ends[0], middle, ends[1])):
        joined = join_repeats(order)
        assert all(order[place].is_said_by(order[other]) and other not in joined for place, other in joined.items())
