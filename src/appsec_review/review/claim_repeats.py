"""Claims of the review club that say the same about the same place in other words.

A lead that answers an area again may state a fault anew, and two areas may find one fault. Two claims count as one only
if they name the same kind of fault and share a place, one has all the places of the other, and their words are alike.
A claim that is joined wrongly is a lost finding, one that is missed only costs a second check, so every doubt keeps two
claims apart. ``docs/architecture/filtered-issue-stream.md`` has the rule and what it was measured on.
"""
from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

# Two wordings of one claim share from 30 % of their words; two claims about one place share up to 39 %.
# Below this the words alone don't say which it is.
SAME_WORDING = 0.4
# Enough if the ratings of both claims name the same line. Different faults with a common line shared up to 23 %.
SAME_WORDING_AT_ONE_LINE = 0.3
# Two named lines this close are one.
_NEAR_LINES = 2
_WORD_RE = re.compile(r"[a-z0-9_]+")
_MIXED_CASE_RE = re.compile(r"[a-z][A-Z]")
_NAME_RE = re.compile(r"\w+(?:::~?\w+)*")
_LINE_RE = re.compile(r"(.+):(\d+)(?:-\d+)?")
_ENTRY_POINT = "asr:entry_point:"


@dataclass(frozen=True, slots=True)
class PlacedClaim:
    """What identifies a claim of the lead: its identity and statement, the kind of fault, and the functions or sinks.

    ``lines`` are the source lines that its rating names. A claim that isn't rated has none.
    """

    key: tuple[str, str]
    predicate: str
    places: frozenset[str]
    lines: frozenset[tuple[str, int]] = frozenset()

    def likeness(self, other: PlacedClaim) -> float:
        """1 for the same claim, 0 for another place or kind of fault, otherwise the share of common words."""
        if self.key == other.key:
            return 1.0
        if self.predicate != other.predicate or not self.places & other.places:
            return 0.0
        mine, theirs = (set(_WORD_RE.findall(claim.key[1].lower())) for claim in (self, other))
        return len(mine & theirs) / max(1, len(mine | theirs))

    @property
    def code(self) -> frozenset[str]:
        """The places without the entry points, which say how input gets there, unless there is nothing else."""
        return frozenset(place for place in self.places if not place.startswith(_ENTRY_POINT)) or self.places

    def _is_about_another_name(self, other: PlacedClaim) -> bool:
        """Whether each statement names a function that the other doesn't, as those on two alike handlers do."""
        return _not_named_in(self.key[1], other.key[1]) and _not_named_in(other.key[1], self.key[1])

    def is_said_by(self, other: PlacedClaim) -> bool:
        """Whether a check of ``other`` is one of this claim too."""
        if self.key == other.key:
            return True
        if not self.code or not self.code <= other.code or self._is_about_another_name(other):
            return False
        if not (self.lines and other.lines):
            return self.likeness(other) >= SAME_WORDING
        at_one_line = any(path == there and abs(line - at) <= _NEAR_LINES
                          for path, line in self.lines for there, at in other.lines)
        return at_one_line and self.likeness(other) >= SAME_WORDING_AT_ONE_LINE


def _not_named_in(text: str, other: str) -> bool:
    """Whether ``other`` lacks the first name from the code that ``text`` has, or one with its class or namespace."""
    names = [name for name in _NAME_RE.findall(text) if "_" in name.strip("_") or "::" in name or _MIXED_CASE_RE.search(name)]
    words = set(_WORD_RE.findall(other.lower()))
    return any(not set(_WORD_RE.findall(name.lower())) <= words
               for place, name in enumerate(names) if not place or "::" in name)


def named_lines(texts: Sequence[str]) -> frozenset[tuple[str, int]]:
    """The lines of a rating (``path:line``) as ``PlacedClaim`` has them."""
    return frozenset((found[1], int(found[2])) for found in map(_LINE_RE.fullmatch, texts) if found)


def said_by(claim: PlacedClaim, others: Sequence[PlacedClaim]) -> int | None:
    """The place in ``others`` of the claim that says the same, the most alike one, or None."""
    found = [place for place, other in enumerate(others) if claim.is_said_by(other)]
    return max(found, key=lambda place: (claim.likeness(others[place]), -place), default=None)


def join_repeats(claims: Sequence[PlacedClaim]) -> dict[int, int]:
    """Which of ``claims``, given best first, another one stands for: the place of each, with that of the other.

    Each says the same as the one that stands for it. That another joined claim is like it isn't enough.
    """
    joined: dict[int, int] = {}
    standing: list[int] = []
    for place, claim in enumerate(claims):
        found = said_by(claim, [claims[other] for other in standing])
        if found is None:
            standing.append(place)
        else:
            joined[place] = standing[found]
    return joined
