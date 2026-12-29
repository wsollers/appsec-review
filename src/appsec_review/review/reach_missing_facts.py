"""Which functions of a program stay unknown because a named fact is missing (``reachability.unknowns``).

Finding that out reads a whole program, so it is done once per program, and only one byte per function is kept.
"""
from __future__ import annotations

from appsec_review.reachability.query import BASES
from appsec_review.reachability.store import Program
from appsec_review.reachability.sweep import Sweep
from appsec_review.reachability.unknowns import FACTS, unknowns

GOES_ON = "goes_on"                         # input leads to the function, or a path exists that lacks no fact
_NOTHING, _GOES_ON, _FIRST = 0, 1, 2
_NAMES = tuple(FACTS)


class MissingFacts:
    def __init__(self) -> None:
        self._codes: dict[str, bytes] = {}

    def add(self, program: Program, found: Sweep) -> None:
        """Split the unknown functions of a program. ``found`` is its pass without a model's judgments."""
        if program.sha256 in self._codes:
            return
        split = unknowns(program, found)
        codes = bytearray(len(split.unknown))
        for number, unknown in enumerate(split.unknown):
            if not unknown:
                codes[number] = _GOES_ON if found.order[number] in BASES else _NOTHING
            elif number not in split.bodyless:      # its source is in no build, which is no fact about a path
                state, fact = split.of(number)
                codes[number] = _FIRST + _NAMES.index(fact) if state == "missing_fact" else _GOES_ON
        self._codes[program.sha256] = bytes(codes)

    def of(self, program: Program, function: int) -> str | None:
        """The fact that every path to the function lacks, ``GOES_ON``, or None if the function says nothing."""
        code = self._codes[program.sha256][function]
        return None if code == _NOTHING else GOES_ON if code == _GOES_ON else _NAMES[code - _FIRST]
